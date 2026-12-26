package dynamodb

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	ddb "github.com/aws/aws-sdk-go-v2/service/dynamodb"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/s3"
)

// noPolicy is the revision that PutResourcePolicy takes when the table is
// expected to have no policy.
const noPolicy = "NO_POLICY"

type changer struct {
	s    *session
	scan connector.Config
}

// OpenChanger implements connector.ChangeOpener. The keys for changes are never
// those that scan.
func (*conn) OpenChanger(ctx context.Context, cfg connector.Config) (connector.Changer, error) {
	set, err := parseSettings(cfg)
	if err != nil {
		return nil, fmt.Errorf("dynamodb: %w", err)
	}
	if set.changeKey == "" || set.changeKey == set.signIn.AccessKeyID {
		return nil, errors.New("dynamodb: an access key for changes other than the one that scans is needed")
	}
	own := cfg
	own.Secrets = func(ctx context.Context, key string) (string, error) {
		if key != "secret_access_key" || cfg.Secrets == nil {
			return "", errors.New("dynamodb: no such secret for changes")
		}
		return cfg.Secrets(ctx, "change_secret_access_key")
	}
	changed := set
	changed.signIn.Mode, changed.signIn.AccessKeyID, changed.signIn.RoleARN = s3.ModeStatic, set.changeKey, ""
	s, err := openSession(ctx, own, changed)
	if err != nil {
		return nil, err
	}
	return &changer{s: s, scan: cfg}, nil
}

func (c *changer) Close() error { return c.s.Close() }

// Identity proves that the changes are made by another identity than the scans.
func (c *changer) Identity(ctx context.Context) (string, error) {
	set, err := parseSettings(c.scan)
	if err != nil {
		return "", err
	}
	scanner, err := openSession(ctx, c.scan, set)
	if err != nil {
		return "", err
	}
	defer func() { _ = scanner.Close() }()
	if scanner.arn == c.s.arn {
		return "", fmt.Errorf("%w: the key for changes belongs to the identity that scans", connector.ErrDenied)
	}
	if scanner.account != c.s.account {
		return "", fmt.Errorf("%w: the key for changes belongs to another account", connector.ErrDenied)
	}
	return c.s.arn, nil
}

type target struct{ region, arn, table, sid string }

func (c *changer) parse(ref string) (target, error) {
	bad := fmt.Errorf("%w: not a change reference of this connector", connector.ErrImpossible)
	rest, ok := strings.CutPrefix(ref, refPrefix)
	arn, sid, found := strings.Cut(rest, "#")
	parts := strings.SplitN(arn, ":", 6)
	if !ok || !found || sid == "" || len(parts) != 6 || parts[2] != "dynamodb" || parts[4] != c.s.account || !slices.Contains(c.s.set.regions, parts[3]) {
		return target{}, bad
	}
	name, ok := strings.CutPrefix(parts[5], "table/")
	if !ok || strings.Contains(name, "/") {
		return target{}, bad
	}
	return target{parts[3], arn, name, sid}, nil
}

type state struct {
	doc      map[string]any
	list     []map[string]any
	revision string
	at       int // the statement, or -1
}

func (c *changer) read(ctx context.Context, t target) (state, error) {
	out := state{at: -1, revision: noPolicy, doc: map[string]any{"Version": "2012-10-17"}}
	text, revision, err := c.s.policy(ctx, t.region, t.arn)
	if err != nil || text == "" {
		return out, err
	}
	out.revision = revision
	if out.doc, out.list, err = statements(text); err != nil {
		return out, fmt.Errorf("%w: %w", connector.ErrImpossible, err)
	}
	for i, st := range out.list {
		if st["Sid"] == t.sid {
			if out.at >= 0 {
				return out, fmt.Errorf("%w: two statements have this Sid", connector.ErrImpossible)
			}
			out.at = i
		}
	}
	return out, nil
}

// Inspect reads the live policy. Its revision is the version.
func (c *changer) Inspect(ctx context.Context, ref string) (connector.Target, error) {
	t, err := c.parse(ref)
	if err != nil {
		return connector.Target{}, err
	}
	st, err := c.read(ctx, t)
	if err != nil {
		return connector.Target{}, err
	}
	out := connector.Target{Applied: st.at < 0, Version: st.revision,
		Text:      fmt.Sprintf("the statement %s of the resource policy of the table %s in %s, for everybody it names", t.sid, t.table, t.region),
		Statement: "PutResourcePolicy without the statement " + t.sid + " (DeleteResourcePolicy when it is the only one), with the expected revision",
		Undo:      "PutResourcePolicy with the statement " + t.sid + " added again"}
	if st.at >= 0 {
		b, err := json.Marshal(st.list[st.at])
		if err != nil {
			return out, errors.New("dynamodb: the statement cannot be encoded")
		}
		out.Detail = map[string]string{"statement": string(b)}
	}
	return out, nil
}

// put writes the statements if the policy still has the expected revision.
func (c *changer) put(ctx context.Context, t target, st state, list []map[string]any) error {
	db := c.s.tables(t.region)
	var err error
	if len(list) == 0 {
		_, err = db.DeleteResourcePolicy(ctx, &ddb.DeleteResourcePolicyInput{ResourceArn: &t.arn, ExpectedRevisionId: aws.String(st.revision)})
	} else {
		st.doc["Statement"] = list
		b, merr := json.Marshal(st.doc)
		if merr != nil {
			return errors.New("dynamodb: the policy cannot be encoded")
		}
		_, err = db.PutResourcePolicy(ctx, &ddb.PutResourcePolicyInput{ResourceArn: &t.arn, Policy: aws.String(string(b)), ExpectedRevisionId: aws.String(st.revision)})
	}
	switch {
	case err == nil:
		return nil
	case hasCode(err, "PolicyNotFoundException"):
		return connector.ErrConflict
	}
	e := fail("dynamodb:PutResourcePolicy", err)
	var refused *awsError
	if errors.As(e, &refused) && refused.code != "InternalServerError" {
		return e
	}
	return fmt.Errorf("%w: %w", connector.ErrUncertain, e)
}

// Apply removes the statement from the reviewed revision.
func (c *changer) Apply(ctx context.Context, ref string, expect connector.Target) error {
	t, err := c.parse(ref)
	if err != nil {
		return err
	}
	st, err := c.read(ctx, t)
	if err != nil {
		return err
	}
	if st.revision != expect.Version || st.at < 0 {
		return connector.ErrConflict
	}
	return c.put(ctx, t, st, slices.Delete(slices.Clone(st.list), st.at, st.at+1))
}

// Revert adds the statement again when no statement has taken its Sid.
func (c *changer) Revert(ctx context.Context, ref string, was connector.Target) error {
	t, err := c.parse(ref)
	if err != nil {
		return err
	}
	var statement map[string]any
	if json.Unmarshal([]byte(was.Detail["statement"]), &statement) != nil || statement["Sid"] != t.sid {
		return fmt.Errorf("%w: the removed statement is not on record", connector.ErrImpossible)
	}
	st, err := c.read(ctx, t)
	if err != nil {
		return err
	}
	if st.at >= 0 {
		return connector.ErrConflict
	}
	return c.put(ctx, t, st, append(slices.Clone(st.list), statement))
}

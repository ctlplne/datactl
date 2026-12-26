package kafka

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/twmb/franz-go/pkg/kmsg"

	"github.com/ctlplne/datactl/internal/connector"
)

func bindingRef(b binding) string {
	out, err := json.Marshal(b)
	if err != nil {
		return ""
	}
	return string(out)
}

type changer struct {
	s    *session
	scan string // the user that scans
}

// OpenChanger implements connector.ChangeOpener. The user for changes is never
// the one that scans.
func (*conn) OpenChanger(ctx context.Context, cfg connector.Config) (connector.Changer, error) {
	set, err := parseSettings(cfg)
	if err != nil {
		return nil, fmt.Errorf("kafka: %w", err)
	}
	if set.changeUser == "" || set.changeUser == set.user {
		return nil, errors.New("kafka: a user for changes other than the one that scans is needed")
	}
	if set.mechanism == "OAUTHBEARER" || set.mechanism == "none" {
		set.mechanism = "SCRAM-SHA-512"
	}
	// The certificate of the scanning identity is not used for changes.
	set.certFile, set.keyFile, set.registry = "", "", nil
	s, err := openAs(ctx, cfg, set, set.changeUser, "change_password")
	if err != nil {
		return nil, err
	}
	return &changer{s: s, scan: set.user}, nil
}

func (c *changer) Close() error { return c.s.Close() }

// Identity names the user for changes. That it signed in is proven by the
// session, which the brokers refuse otherwise.
func (c *changer) Identity(ctx context.Context) (string, error) {
	if _, err := c.s.metadata(ctx, []string{}); err != nil {
		return "", err
	}
	return c.s.set.changeUser, nil
}

func (c *changer) parse(ref string) (binding, error) {
	var b binding
	if json.Unmarshal([]byte(ref), &b) != nil || b.Name == "" || b.Principal == "" || b.Host == "" ||
		b.Permission != kmsg.ACLPermissionTypeAllow ||
		b.ResourceType != kmsg.ACLResourceTypeTopic && b.ResourceType != kmsg.ACLResourceTypeCluster ||
		b.Pattern != kmsg.ACLResourcePatternTypeLiteral && b.Pattern != kmsg.ACLResourcePatternTypePrefixed || b.Operation <= kmsg.ACLOperationAny {
		return b, fmt.Errorf("%w: not a change reference of this connector", connector.ErrImpossible)
	}
	return b, nil
}

// read returns whether the ACL is there, and a digest of all ACLs of its
// resource.
func (c *changer) read(ctx context.Context, b binding) (bool, string, error) {
	list, secured, err := c.s.acls(ctx)
	if err != nil {
		return false, "", err
	}
	if !secured {
		return false, "", fmt.Errorf("%w: the brokers have no authorizer", connector.ErrImpossible)
	}
	var same []string
	for _, x := range list {
		if x.ResourceType == b.ResourceType && x.Name == b.Name && x.Pattern == b.Pattern {
			same = append(same, bindingRef(x))
		}
	}
	return slices.Contains(same, bindingRef(b)), digest(same...), nil
}

func describe(b binding) string {
	return fmt.Sprintf("allow %s to %s on the %s %s (%s) from the host %s", b.Principal, b.Operation, b.ResourceType, b.Name, b.Pattern, b.Host)
}

// Inspect reads the live ACLs of the resource.
func (c *changer) Inspect(ctx context.Context, ref string) (connector.Target, error) {
	b, err := c.parse(ref)
	if err != nil {
		return connector.Target{}, err
	}
	there, version, err := c.read(ctx, b)
	if err != nil {
		return connector.Target{}, err
	}
	// Kafka has no condition on a write of ACLs.
	return connector.Target{Applied: !there, Version: version,
		Text:      "the ACL: " + describe(b) + ". An ACL of this resource that somebody else changes in the same second as this change is not noticed before it",
		Statement: "DeleteAcls with exactly this ACL: " + describe(b),
		Undo:      "CreateAcls: " + describe(b)}, nil
}

// Apply deletes exactly this ACL when the ACLs of the resource are those that
// were reviewed, and looks again.
func (c *changer) Apply(ctx context.Context, ref string, expect connector.Target) error {
	b, err := c.parse(ref)
	if err != nil {
		return err
	}
	there, version, err := c.read(ctx, b)
	if err != nil {
		return err
	}
	if !there || version != expect.Version {
		return connector.ErrConflict
	}
	req := kmsg.NewPtrDeleteACLsRequest()
	f := kmsg.NewDeleteACLsRequestFilter()
	f.ResourceType, f.ResourceName, f.ResourcePatternType = b.ResourceType, &b.Name, b.Pattern
	f.Principal, f.Host, f.Operation, f.PermissionType = &b.Principal, &b.Host, b.Operation, b.Permission
	req.Filters = append(req.Filters, f)
	resp, err := req.RequestWith(ctx, c.s.c)
	if err != nil {
		return fmt.Errorf("%w: %w", connector.ErrUncertain, fail("delete the ACL", err))
	}
	for _, r := range resp.Results {
		if err := code(r.ErrorCode); err != nil {
			return fail("delete the ACL", err)
		}
	}
	return c.look(ctx, b, false)
}

func (c *changer) look(ctx context.Context, b binding, present bool) error {
	there, _, err := c.read(ctx, b)
	if err != nil || there != present {
		return fmt.Errorf("%w: the ACLs do not show the change", connector.ErrUncertain)
	}
	return nil
}

// Revert creates the ACL again when it is not there.
func (c *changer) Revert(ctx context.Context, ref string, _ connector.Target) error {
	b, err := c.parse(ref)
	if err != nil {
		return err
	}
	there, _, err := c.read(ctx, b)
	if err != nil {
		return err
	}
	if there {
		return connector.ErrConflict
	}
	req := kmsg.NewPtrCreateACLsRequest()
	x := kmsg.NewCreateACLsRequestCreation()
	x.ResourceType, x.ResourceName, x.ResourcePatternType = b.ResourceType, b.Name, b.Pattern
	x.Principal, x.Host, x.Operation, x.PermissionType = b.Principal, b.Host, b.Operation, b.Permission
	req.Creations = append(req.Creations, x)
	resp, err := req.RequestWith(ctx, c.s.c)
	if err != nil {
		return fmt.Errorf("%w: %w", connector.ErrUncertain, fail("create the ACL", err))
	}
	for _, r := range resp.Results {
		if err := code(r.ErrorCode); err != nil {
			return fail("create the ACL", err)
		}
	}
	return c.look(ctx, b, true)
}

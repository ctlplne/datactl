package redshift

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/credentials/ec2rolecreds"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/feature/ec2/imds"
	"github.com/aws/aws-sdk-go-v2/service/redshiftdata"
	"github.com/aws/aws-sdk-go-v2/service/redshiftdata/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/ctlplne/datactl/internal/connector"
)

// Errors a caller can test for. None repeats a message of the service or of
// the database, which can quote names and values.
var (
	ErrCredential = errors.New("redshift: the credential was rejected")
	ErrThrottled  = errors.New("redshift: the service is refusing for load")
	ErrTimeout    = fmt.Errorf("redshift: the statement exceeded its timeout: %w", context.DeadlineExceeded)
	ErrFailed     = errors.New("redshift: the statement failed")
)

const maxRows = 1_000_000

// record is one row: the lower-cased column names and their values as text.
// Fixed width text is trimmed.
type record map[string]string

func (r record) num(c string) int64 { n, _ := strconv.ParseInt(r[c], 10, 64); return n }

func (r record) yes(c string) bool {
	v := strings.ToLower(r[c])
	return v == "t" || v == "true" || v == "1" || v == "yes"
}

// runner runs statements as one database user. Parameters are written :p1,
// :p2 and so on and are never put into the text.
type runner interface {
	// query calls each with every row; null columns are absent. values holds
	// the columns in order, nil for null.
	query(ctx context.Context, sql string, params []string, each func(record, []*string) error) error
	// write runs one statement that changes something.
	write(ctx context.Context, sql string) error
	close()
}

// databaseError turns the text of a database error into a kind of error.
func databaseError(text string) error {
	t := strings.ToLower(text)
	switch {
	case strings.Contains(t, "permission denied") || strings.Contains(t, "must be superuser") || strings.Contains(t, "must be owner"):
		return connector.ErrDenied
	case strings.Contains(t, "does not exist"):
		return connector.ErrNotFound
	case strings.Contains(t, "statement timeout") || strings.Contains(t, "cancelled on user's request"):
		return ErrTimeout
	}
	return ErrFailed
}

func open(ctx context.Context, cfg connector.Config, set *settings, who identity) (runner, error) {
	if set.transport == TransportWire {
		return openWire(ctx, cfg, set, who)
	}
	return openAPI(ctx, cfg, set, who)
}

func secret(ctx context.Context, cfg connector.Config, key string) (string, error) {
	if cfg.Secrets == nil {
		return "", fmt.Errorf("redshift: secret %s is not available", key)
	}
	v, err := cfg.Secrets(ctx, key)
	if err != nil {
		return "", fmt.Errorf("redshift: resolve secret %s: %w", key, err)
	}
	if v == "" {
		return "", fmt.Errorf("redshift: secret %s is empty", key)
	}
	return v, nil
}

// Data API ---------------------------------------------------------------------

// pollFirst is the first wait for a statement that runs. Tests shorten it.
var pollFirst = 300 * time.Millisecond

type apiRunner struct {
	set    *settings
	who    identity
	source string
	client *redshiftdata.Client
	hc     *http.Client
}

func credentialsFor(ctx context.Context, cfg connector.Config, set *settings, hc *http.Client) (aws.CredentialsProvider, error) {
	static := func() (aws.CredentialsProvider, error) {
		key, err := secret(ctx, cfg, "secret_access_key")
		if err != nil {
			return nil, err
		}
		token := ""
		if set.mode == ModeStatic && cfg.Secrets != nil {
			token, _ = cfg.Secrets(ctx, "session_token")
		}
		return credentials.NewStaticCredentialsProvider(set.accessKey, key, token), nil
	}
	switch set.mode {
	case ModeStatic:
		return static()
	case ModeAssumeRole:
		base, err := static()
		if err != nil {
			return nil, err
		}
		client := sts.New(sts.Options{Region: set.region, Credentials: base, HTTPClient: hc, BaseEndpoint: aws.String(set.sts.String())})
		return stscreds.NewAssumeRoleProvider(client, set.roleARN, func(o *stscreds.AssumeRoleOptions) {
			o.RoleSessionName = "datactl"
			if set.externalID != "" {
				o.ExternalID = aws.String(set.externalID)
			}
		}), nil
	case ModeInstanceRole:
		client := imds.New(imds.Options{HTTPClient: hc, ClientEnableState: imds.ClientEnabled})
		return ec2rolecreds.New(func(o *ec2rolecreds.Options) { o.Client = client }), nil
	}
	return nil, errors.New("redshift: no credential mode")
}

func openAPI(ctx context.Context, cfg connector.Config, set *settings, who identity) (runner, error) {
	tr := cfg.Net.Transport()
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	hc := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	creds, err := credentialsFor(ctx, cfg, set, hc)
	if err != nil {
		return nil, err
	}
	return &apiRunner{set: set, who: who, source: cfg.SourceID, hc: hc, client: redshiftdata.New(redshiftdata.Options{Region: set.region, Credentials: aws.NewCredentialsCache(creds),
		HTTPClient: hc, BaseEndpoint: aws.String(set.api.String()), Retryer: retry.NewStandard(func(o *retry.StandardOptions) {
			o.MaxAttempts = 5
			o.MaxBackoff = 20 * time.Second
		})})}, nil
}

func apiError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	var e smithy.APIError
	if !errors.As(err, &e) {
		var ue *url.Error
		if errors.As(err, &ue) {
			return fmt.Errorf("redshift: the Data API did not answer: %w", ue.Err)
		}
		return errors.New("redshift: the Data API did not answer or could not be signed in to")
	}
	code := e.ErrorCode()
	kind := ErrFailed
	switch code {
	case "AccessDeniedException":
		kind = connector.ErrDenied
	case "UnrecognizedClientException", "InvalidSignatureException", "ExpiredTokenException", "InvalidClientTokenId":
		kind = ErrCredential
	case "ThrottlingException", "ActiveStatementsExceededException", "ActiveSessionsExceededException":
		kind = ErrThrottled
	case "ResourceNotFoundException":
		kind = connector.ErrNotFound
	}
	return fmt.Errorf("%w (%s)", kind, code)
}

func (a *apiRunner) close() { a.hc.CloseIdleConnections() }

// run submits a statement and waits for it. It returns the ID and whether
// there are rows.
func (a *apiRunner) run(ctx context.Context, sql string, params []string) (string, bool, error) {
	in := &redshiftdata.ExecuteStatementInput{Sql: aws.String(sql), Database: aws.String(a.set.database), StatementName: aws.String("datactl:" + a.source)}
	if a.set.cluster != "" {
		in.ClusterIdentifier = aws.String(a.set.cluster)
	} else {
		in.WorkgroupName = aws.String(a.set.workgroup)
	}
	switch {
	case a.who.secretARN != "":
		in.SecretArn = aws.String(a.who.secretARN)
	case a.who.user != "":
		in.DbUser = aws.String(a.who.user)
	}
	for i, p := range params {
		in.Parameters = append(in.Parameters, types.SqlParameter{Name: aws.String("p" + strconv.Itoa(i+1)), Value: aws.String(p)})
	}
	out, err := a.client.ExecuteStatement(ctx, in)
	if err != nil {
		return "", false, apiError(err)
	}
	id := aws.ToString(out.Id)
	cancel := func() {
		c, stop := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer stop()
		_, _ = a.client.CancelStatement(c, &redshiftdata.CancelStatementInput{Id: aws.String(id)})
	}
	wait, delay := time.Now().Add(time.Duration(a.set.timeout)*time.Second), pollFirst
	for {
		d, err := a.client.DescribeStatement(ctx, &redshiftdata.DescribeStatementInput{Id: aws.String(id)})
		if err != nil {
			cancel()
			return id, false, apiError(err)
		}
		switch d.Status {
		case types.StatusStringFinished:
			return id, aws.ToBool(d.HasResultSet), nil
		case types.StatusStringFailed:
			return id, false, databaseError(aws.ToString(d.Error))
		case types.StatusStringAborted:
			return id, false, ErrTimeout
		}
		if time.Now().After(wait) {
			cancel()
			return id, false, ErrTimeout
		}
		t := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			t.Stop()
			cancel()
			return id, false, ctx.Err()
		case <-t.C:
		}
		delay = min(2*delay, 5*time.Second)
	}
}

func fieldText(f types.Field) *string {
	var s string
	switch v := f.(type) {
	case *types.FieldMemberIsNull:
		return nil
	case *types.FieldMemberStringValue:
		s = v.Value
	case *types.FieldMemberLongValue:
		s = strconv.FormatInt(v.Value, 10)
	case *types.FieldMemberDoubleValue:
		s = strconv.FormatFloat(v.Value, 'f', -1, 64)
	case *types.FieldMemberBooleanValue:
		s = strconv.FormatBool(v.Value)
	default:
		return nil // binary values are not read
	}
	return &s
}

func (a *apiRunner) query(ctx context.Context, sql string, params []string, each func(record, []*string) error) error {
	id, rows, err := a.run(ctx, sql, params)
	if err != nil || !rows {
		return err
	}
	var next *string
	n := 0
	for {
		out, err := a.client.GetStatementResult(ctx, &redshiftdata.GetStatementResultInput{Id: aws.String(id), NextToken: next})
		if err != nil {
			return apiError(err)
		}
		for _, fields := range out.Records {
			if len(fields) != len(out.ColumnMetadata) {
				return errors.New("redshift: a row does not match the result description")
			}
			if n++; n > maxRows {
				return fmt.Errorf("%w: a result is larger than %d rows", connector.ErrIncomplete, maxRows)
			}
			r, values := record{}, make([]*string, len(fields))
			for i, f := range fields {
				values[i] = fieldText(f)
				if values[i] != nil {
					r[strings.ToLower(aws.ToString(out.ColumnMetadata[i].Name))] = strings.TrimRight(*values[i], " ")
				}
			}
			if err := each(r, values); err != nil {
				return err
			}
		}
		if out.NextToken == nil || *out.NextToken == "" || next != nil && *out.NextToken == *next {
			return nil
		}
		next = out.NextToken
	}
}

func (a *apiRunner) write(ctx context.Context, sql string) error {
	_, _, err := a.run(ctx, sql, nil)
	if err != nil && !errors.Is(err, connector.ErrDenied) && !errors.Is(err, connector.ErrNotFound) && !errors.Is(err, ErrFailed) && !errors.Is(err, ErrCredential) {
		return fmt.Errorf("%w: %w", connector.ErrUncertain, err)
	}
	return err
}

// PostgreSQL protocol ----------------------------------------------------------

type wireRunner struct {
	set *settings
	cc  *pgx.ConnConfig
	c   *pgx.Conn
}

func openWire(ctx context.Context, cfg connector.Config, set *settings, who identity) (runner, error) {
	u := url.URL{Scheme: "postgres", Host: net.JoinHostPort(set.host, strconv.Itoa(set.port)), Path: "/" + set.database, User: url.User(who.user), RawQuery: "sslmode=disable"}
	cc, err := pgx.ParseConfig(u.String())
	if err != nil {
		return nil, errors.New("redshift: the connection settings cannot be used")
	}
	password, err := secret(ctx, cfg, who.passwordKey)
	if err != nil {
		return nil, err
	}
	cc.User, cc.Password, cc.Fallbacks = who.user, password, nil
	// Nothing comes from the environment or from files of the server.
	cc.RuntimeParams = map[string]string{"application_name": "datactl"}
	cc.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
	cc.StatementCacheCapacity, cc.DescriptionCacheCapacity = 0, 0
	if !testPlain {
		t := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: set.host}
		if set.caFile != "" {
			if t.RootCAs, err = cfg.Authorities(ctx, set.caFile); err != nil {
				return nil, fmt.Errorf("redshift: ca_file: %w", err)
			}
		}
		cc.TLSConfig = t
	}
	cc.DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return cfg.Net.DialContext(ctx, network, addr)
	}
	cc.LookupFunc = func(_ context.Context, host string) ([]string, error) { return []string{host}, nil }
	return &wireRunner{set: set, cc: cc}, nil
}

var wireParam = regexp.MustCompile(`:p(\d+)`)

func wireError(err error) error {
	if err == nil {
		return nil
	}
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		switch {
		case strings.HasPrefix(pg.Code, "28"):
			return ErrCredential
		case pg.Code == "42501":
			return connector.ErrDenied
		case pg.Code == "42P01" || pg.Code == "3F000" || pg.Code == "42704":
			return connector.ErrNotFound
		case pg.Code == "57014":
			return ErrTimeout
		}
		return databaseError(pg.Message)
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return errors.New("redshift: the connection to the warehouse failed")
}

func (w *wireRunner) conn(ctx context.Context) (*pgx.Conn, error) {
	if w.c != nil && !w.c.IsClosed() {
		return w.c, nil
	}
	c, err := pgx.ConnectConfig(ctx, w.cc)
	if err != nil {
		return nil, wireError(err)
	}
	if _, err := c.Exec(ctx, "SET statement_timeout TO "+strconv.Itoa(w.set.timeout*1000)); err != nil {
		_ = c.Close(ctx)
		return nil, wireError(err)
	}
	w.c = c
	return c, nil
}

func (w *wireRunner) close() {
	if w.c != nil {
		ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_ = w.c.Close(ctx)
	}
}

func (w *wireRunner) query(ctx context.Context, sql string, params []string, each func(record, []*string) error) error {
	c, err := w.conn(ctx)
	if err != nil {
		return err
	}
	// Every read runs in a read only transaction.
	if _, err := c.Exec(ctx, "BEGIN READ ONLY"); err != nil {
		return wireError(err)
	}
	defer func() { _, _ = c.Exec(context.WithoutCancel(ctx), "ROLLBACK") }()
	args := make([]any, len(params))
	for i, p := range params {
		args[i] = p
	}
	rows, err := c.Query(ctx, wireParam.ReplaceAllString(sql, `$$$1`), args...)
	if err != nil {
		return wireError(err)
	}
	defer rows.Close()
	fields := rows.FieldDescriptions()
	n := 0
	for rows.Next() {
		if n++; n > maxRows {
			return fmt.Errorf("%w: a result is larger than %d rows", connector.ErrIncomplete, maxRows)
		}
		r, values := record{}, make([]*string, len(fields))
		for i, raw := range rows.RawValues() {
			if raw == nil {
				continue
			}
			v := string(raw)
			values[i] = &v
			r[strings.ToLower(fields[i].Name)] = strings.TrimRight(v, " ")
		}
		if err := each(r, values); err != nil {
			return err
		}
	}
	return wireError(rows.Err())
}

func (w *wireRunner) write(ctx context.Context, sql string) error {
	c, err := w.conn(ctx)
	if err != nil {
		return err
	}
	_, err = c.Exec(ctx, sql)
	if err == nil {
		return nil
	}
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		return wireError(err)
	}
	return fmt.Errorf("%w: %w", connector.ErrUncertain, wireError(err))
}

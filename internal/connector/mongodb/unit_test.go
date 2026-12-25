package mongodb

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/netx"
)

func mustRaw(t *testing.T, v any) bson.Raw {
	t.Helper()
	b, err := bson.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func flat(t *testing.T, doc bson.Raw) (map[string][]string, *flatStats) {
	t.Helper()
	out := map[string][]string{}
	var st flatStats
	flatten(doc, &st, func(l leaf) {
		if l.skip == skipNone {
			out[l.path] = append(out[l.path], l.text)
		} else {
			out[l.path] = append(out[l.path], "<"+l.typ+">")
		}
	})
	return out, &st
}

func TestNestedDocumentsAndArraysBecomeFieldPaths(t *testing.T) {
	doc := mustRaw(t, bson.D{
		{Key: "customer", Value: bson.D{
			{Key: "name", Value: "Nora Quill"},
			{Key: "addresses", Value: bson.A{
				bson.D{{Key: "street", Value: "1 Test Lane"}, {Key: "zip", Value: int32(12345)}},
				bson.D{{Key: "street", Value: "2 Sample Road"}},
			}},
		}},
		{Key: "tags", Value: bson.A{"a", "b"}},
		{Key: "matrix", Value: bson.A{bson.A{int64(1), int64(2)}, bson.A{int64(3)}}},
		{Key: "odd.key[0]", Value: true},
		{Key: "empty", Value: bson.D{}},
		{Key: "none", Value: nil},
		{Key: "when", Value: bson.NewDateTimeFromTime(mustTime())},
	})
	got, st := flat(t, doc)
	want := map[string][]string{
		"customer.name":               {"Nora Quill"},
		"customer.addresses[].street": {"1 Test Lane", "2 Sample Road"},
		"customer.addresses[].zip":    {"12345"},
		"tags[]":                      {"a", "b"},
		"matrix[][]":                  {"1", "2", "3"},
		`odd\.key\[0\]`:               {"true"},
		"empty":                       {"<document>"},
		"none":                        {"<null>"},
		"when":                        {"2026-01-02T03:04:05Z"},
	}
	for k, v := range want {
		if !slices.Equal(got[k], v) {
			t.Errorf("path %q = %q, want %q", k, got[k], v)
		}
	}
	if len(got) != len(want) {
		t.Errorf("paths = %v", got)
	}
	if st.docsCut != 0 {
		t.Error("nothing should have been cut")
	}
}

func TestEncryptedAndBinaryValuesAreNeverText(t *testing.T) {
	secret := "ciphertext-of-a-card-number"
	doc := mustRaw(t, bson.D{
		{Key: "card", Value: bson.Binary{Subtype: bson.TypeBinaryEncrypted, Data: []byte(secret)}},
		{Key: "blob", Value: bson.Binary{Subtype: 0, Data: []byte("raw bytes")}},
		{Key: "id", Value: bson.Binary{Subtype: bson.TypeBinaryUUID, Data: []byte("0123456789abcdef")}},
	})
	got, st := flat(t, doc)
	if got["card"][0] != "<encrypted>" || got["blob"][0] != "<binary>" || got["id"][0] == "<binary>" {
		t.Errorf("flattened = %v", got)
	}
	for _, v := range got {
		if strings.Contains(strings.Join(v, ""), secret) {
			t.Error("ciphertext reached the text")
		}
	}
	if st.encrypted != 1 || st.binary != 1 {
		t.Errorf("counts encrypted=%d binary=%d", st.encrypted, st.binary)
	}
	sc := newSchema()
	sc.add(doc)
	cols, _ := sc.columns()
	byName := map[string]connector.Column{}
	for _, c := range cols {
		byName[c.Name] = c
	}
	if byName["card"].Type != "encrypted" || byName["card"].Masked == "" || byName["blob"].Masked == "" || byName["id"].Masked != "" {
		t.Errorf("columns = %+v", cols)
	}
}

func TestLimitsStopHostileDocuments(t *testing.T) {
	// A document nested deeper than the limit keeps its tail as one value.
	var v any = "deep value"
	for range maxDepth + 5 {
		v = bson.D{{Key: "n", Value: v}}
	}
	got, st := flat(t, mustRaw(t, bson.D{{Key: "root", Value: v}}))
	if st.deep != 1 {
		t.Errorf("deep subtrees = %d", st.deep)
	}
	found := false
	for _, vals := range got {
		for _, x := range vals {
			found = found || strings.Contains(x, "deep value")
		}
	}
	if !found {
		t.Error("the value below the depth limit was lost")
	}
	// Too many values: flattening stops and says so.
	arr := make(bson.A, maxLeaves+10)
	for i := range arr {
		arr[i] = int32(i)
	}
	_, st = flat(t, mustRaw(t, bson.D{{Key: "a", Value: arr}}))
	if st.docsCut != 1 {
		t.Errorf("docsCut = %d", st.docsCut)
	}
	// A very long string is cut and counted.
	_, st = flat(t, mustRaw(t, bson.D{{Key: "s", Value: strings.Repeat("x", maxCellText+10)}}))
	if st.truncated != 1 {
		t.Errorf("truncated = %d", st.truncated)
	}
}

func TestInvalidUTF8IsRepairedAndCounted(t *testing.T) {
	// BSON strings are length-prefixed, so bytes that are not UTF-8 survive a
	// round trip through the driver's raw types.
	bad := "caf\xe9 au lait"
	var st flatStats
	l := scalar("s", bsonValue(bad), &st)
	if !strings.Contains(l.text, "�") || st.invalidUTF8 != 1 {
		t.Errorf("text %q invalid=%d", l.text, st.invalidUTF8)
	}
}

func TestSchemaKeepsMixedTypesAndSparseFields(t *testing.T) {
	sc := newSchema()
	sc.add(mustRaw(t, bson.D{{Key: "a", Value: "x"}, {Key: "b", Value: int32(1)}}))
	sc.add(mustRaw(t, bson.D{{Key: "a", Value: int64(5)}}))
	sc.add(mustRaw(t, bson.D{{Key: "a", Value: nil}, {Key: "c", Value: bson.D{{Key: "d", Value: true}}}}))
	cols, dropped := sc.columns()
	if dropped != 0 {
		t.Fatal("dropped")
	}
	var names []string
	for _, c := range cols {
		names = append(names, c.Name+":"+c.Type+fmt.Sprint(c.Nullable))
	}
	want := []string{"a:long|null|stringtrue", "b:inttrue", "c.d:booltrue"}
	if !slices.Equal(names, want) {
		t.Errorf("columns = %v, want %v", names, want)
	}
}

func TestColumnsAreBounded(t *testing.T) {
	sc := newSchema()
	d := bson.D{}
	for i := range 3 * maxColumns {
		d = append(d, bson.E{Key: fmt.Sprintf("k%05d", i), Value: int32(1)})
	}
	sc.add(mustRaw(t, d))
	cols, dropped := sc.columns()
	if len(cols) != maxColumns || dropped != 2*maxColumns {
		t.Errorf("columns %d dropped %d", len(cols), dropped)
	}
	if !slices.IsSortedFunc(cols, func(a, b connector.Column) int { return strings.Compare(a.Name, b.Name) }) {
		t.Error("columns are not in path order")
	}
}

func TestOnlyReadCommandsPassTheGuard(t *testing.T) {
	for _, name := range []string{"insert", "update", "delete", "drop", "dropDatabase", "createUser", "createIndexes", "findAndModify", "eval", "renameCollection", "shutdown", "killOp", "setParameter", "configureFailPoint"} {
		if err := guard(bson.D{{Key: name, Value: "x"}}); err == nil {
			t.Errorf("%s passed the guard", name)
		}
	}
	for _, stage := range []string{"$out", "$merge", "$function", "$accumulator", "$unionWith", "$lookup", "$currentOp", "$listSessions"} {
		cmd := bson.D{{Key: "aggregate", Value: "c"}, {Key: "pipeline", Value: bson.A{bson.D{{Key: stage, Value: "x"}}}}}
		if err := guard(cmd); err == nil {
			t.Errorf("stage %s passed the guard", stage)
		}
	}
	two := bson.D{{Key: "aggregate", Value: "c"}, {Key: "pipeline", Value: bson.A{bson.D{{Key: "$match", Value: bson.D{}}, {Key: "$out", Value: "x"}}}}}
	if guard(two) == nil {
		t.Error("a stage with two operators passed")
	}
	if err := guard(bson.D{{Key: "find", Value: "c"}}); err != nil {
		t.Error(err)
	}
	if err := guard(bson.D{{Key: "aggregate", Value: "c"}, {Key: "pipeline", Value: bson.A{bson.D{{Key: "$sample", Value: bson.D{{Key: "size", Value: 1}}}}}}}); err != nil {
		t.Error(err)
	}
	// Nothing the connector may send is a command that changes anything.
	for name := range readCommands {
		if slices.Contains([]string{"insert", "update", "delete", "createUser", "drop"}, name) {
			t.Errorf("%s is on the list", name)
		}
	}
}

func cfgWith(settings map[string]string) connector.Config {
	return connector.Config{Settings: settings, Net: netx.NewPolicy()}
}

func TestSettingsAreValidatedWithSpecificMessages(t *testing.T) {
	good := map[string]string{"hosts": "a.example:27018,b.example", "databases": "app,billing", "user": "u"}
	st, err := parseSettings(cfgWith(good))
	if err != nil {
		t.Fatal(err)
	}
	if len(st.hosts) != 2 || st.hosts[0].port != 27018 || st.hosts[1].port != 27017 || st.tlsMode != tlsVerifyFull || st.readPref != "secondary-preferred" || st.schemaDocs != 500 {
		t.Errorf("settings = %+v", st)
	}
	cases := []struct {
		name string
		set  map[string]string
		want string
	}{
		{"no host", map[string]string{"databases": "a"}, "hosts or srv is required"},
		{"both", map[string]string{"hosts": "a", "srv": "x.example.net", "databases": "a"}, "either hosts or srv"},
		{"uri", map[string]string{"hosts": "mongodb://u:p@h/db", "databases": "a"}, "connection string"},
		{"socket", map[string]string{"hosts": "/tmp/mongodb-27017.sock", "databases": "a"}, "unix socket"},
		{"no databases", map[string]string{"hosts": "a"}, "databases is required"},
		{"system db", map[string]string{"hosts": "a", "databases": "admin"}, "system database"},
		{"bad db", map[string]string{"hosts": "a", "databases": "a.b"}, "does not allow"},
		{"tls mode", map[string]string{"hosts": "a", "databases": "a", "tls_mode": "maybe"}, "tls_mode"},
		{"cert alone", map[string]string{"hosts": "a", "databases": "a", "tls_cert": "/x"}, "together"},
		{"disable with ca", map[string]string{"hosts": "a", "databases": "a", "tls_mode": "disable", "tls_ca": "/x"}, "no effect"},
		{"x509 without cert", map[string]string{"hosts": "a", "databases": "a", "auth_mechanism": "MONGODB-X509", "user": "CN=x"}, "tls_cert"},
		{"srv short", map[string]string{"srv": "example.net", "databases": "a"}, "three labels"},
		{"pref", map[string]string{"hosts": "a", "databases": "a", "read_preference": "any"}, "read_preference"},
		{"docs", map[string]string{"hosts": "a", "databases": "a", "schema_documents": "9000"}, "schema_documents"},
		{"port", map[string]string{"hosts": "a", "databases": "a", "port": "0"}, "port"},
	}
	for _, c := range cases {
		_, err := parseSettings(cfgWith(c.set))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %v, want text %q", c.name, err, c.want)
		}
	}
	for _, s := range descriptor.Settings {
		if s.Help == "" && s.Key != "port" && s.Key != "user" && s.Key != "password" && s.Key != "tls_mode" {
			t.Logf("setting %s has no help", s.Key)
		}
	}
}

func TestEndpointsAreExactlyTheConfiguredHosts(t *testing.T) {
	rules, err := New().Endpoints(cfgWith(map[string]string{"hosts": "a.example,b.example:1", "databases": "x"}))
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 2 || rules[0].Host != "a.example" || rules[0].Port != 27017 || rules[1].Port != 1 {
		t.Errorf("rules = %+v", rules)
	}
}

func TestTheSeedListIsCheckedBeforeAnyTargetIsDialled(t *testing.T) {
	oldSRV, oldTXT := lookupSRV, lookupTXT
	t.Cleanup(func() { lookupSRV, lookupTXT = oldSRV, oldTXT })
	var targets []string
	lookupSRV = func(context.Context, string) ([]*netSRV, error) {
		var out []*netSRV
		for _, h := range targets {
			out = append(out, &netSRV{Target: h + ".", Port: 27017})
		}
		return out, nil
	}
	lookupTXT = func(context.Context, string) ([]string, error) {
		return []string{"authSource=admin&replicaSet=rs0"}, nil
	}
	cfg := cfgWith(map[string]string{"srv": "cluster0.example.net", "databases": "a"})

	targets = []string{"shard-00.cluster0.example.net", "shard-01.cluster0.example.net"}
	rules, err := New().Endpoints(cfg)
	if err != nil || len(rules) != 2 || rules[0].Host != "shard-00.cluster0.example.net" {
		t.Fatalf("rules %+v err %v", rules, err)
	}
	sl, err := resolveSeedList(context.Background(), "cluster0.example.net")
	if err != nil || sl.replicaSet != "rs0" || sl.authSource != "admin" {
		t.Errorf("seed list %+v err %v", sl, err)
	}

	targets = []string{"shard-00.cluster0.example.net", "evil.attacker.example"}
	_, err = New().Endpoints(cfg)
	if KindOf(err) != ErrSeedList || !strings.Contains(err.Error(), "outside example.net") {
		t.Errorf("a target outside the parent domain was accepted: %v", err)
	}

	targets = nil
	if _, err = New().Endpoints(cfg); KindOf(err) != ErrSeedList {
		t.Errorf("an empty answer: %v", err)
	}
	targets = []string{"a.cluster0.example.net"}
	lookupTXT = func(context.Context, string) ([]string, error) {
		return []string{"authSource=admin&tlsInsecure=true"}, nil
	}
	if _, err = New().Endpoints(cfg); KindOf(err) != ErrSeedList || !strings.Contains(err.Error(), "tlsInsecure") {
		t.Errorf("a TXT record that weakens TLS was accepted: %v", err)
	}
}

func TestErrorsNeverCarryDriverText(t *testing.T) {
	secret := "4111111111111111"
	for _, in := range []error{
		errors.New("server selection error: dial tcp 10.0.0.1:27017: connect: connection refused value=" + secret),
		errors.New("connection() error occurred during connection handshake: auth error: sasl conversation error: unable to authenticate using mechanism \"SCRAM-SHA-256\": (AuthenticationFailed) " + secret),
		errors.New("x509: certificate signed by unknown authority " + secret),
		fmt.Errorf("wrapped: %w", netx.ErrNotAllowed),
		mongoCommandError(13, "Unauthorized", "not authorized on app to execute command { find: \"c\", filter: { ssn: \""+secret+"\" } }"),
		mongoCommandError(11601, "Interrupted", "operation was interrupted "+secret),
		mongoCommandError(50, "MaxTimeMSExpired", "operation exceeded time limit "+secret),
		mongoCommandError(189, "PrimarySteppedDown", "stepped down "+secret),
		mongoCommandError(1234, "Weird", "weird "+secret),
	} {
		out := classify(in)
		var e *Error
		if !errors.As(out, &e) {
			t.Errorf("%v was not classified", in)
			continue
		}
		if strings.Contains(e.Error(), secret) || strings.Contains(e.Message, "10.0.0.1") {
			t.Errorf("the error text leaks: %q", e.Error())
		}
	}
	checks := []struct {
		in   error
		kind ErrorKind
		is   error
	}{
		{mongoCommandError(13, "Unauthorized", "x"), ErrPermission, connector.ErrDenied},
		{mongoCommandError(18, "AuthenticationFailed", "x"), ErrAuth, connector.ErrDenied},
		{mongoCommandError(26, "NamespaceNotFound", "x"), ErrNotFound, connector.ErrNotFound},
		{mongoCommandError(50, "MaxTimeMSExpired", "x"), ErrTimeout, context.DeadlineExceeded},
		{mongoCommandError(11601, "Interrupted", "x"), ErrQueryKilled, nil},
		{mongoCommandError(189, "PrimarySteppedDown", "x"), ErrFailover, nil},
		{errors.New("x509: certificate has expired or is not yet valid"), ErrTLS, nil},
		{fmt.Errorf("a: %w", netx.ErrNotAllowed), ErrEgress, netx.ErrNotAllowed},
	}
	for _, c := range checks {
		out := classify(c.in)
		if KindOf(out) != c.kind {
			t.Errorf("%v classified as %s, want %s", c.in, KindOf(out), c.kind)
		}
		if c.is != nil && !errors.Is(out, c.is) {
			t.Errorf("%s does not unwrap to %v", c.kind, c.is)
		}
	}
	if !errors.Is(classify(context.Canceled), context.Canceled) || KindOf(classify(context.Canceled)) != "" {
		t.Error("cancellation must pass through")
	}
}

func TestPrivilegesFollowTheServersResourceRules(t *testing.T) {
	ps := privilegeSet{list: []privilege{
		{db: "app", actions: []string{"find"}},                       // every collection of app
		{db: "", coll: "audit", actions: []string{"insert"}},         // audit in every database
		{db: "billing", coll: "invoices", actions: []string{"find"}}, // one collection
		{db: "", coll: "", actions: []string{"listCollections"}},     // any database
		{db: "app", coll: "system.js", actions: []string{"find"}},    // named system collection
		{cluster: true, actions: []string{"listDatabases"}},
	}}
	cases := []struct {
		act, db, coll string
		want          bool
	}{
		{"find", "app", "users", true}, {"find", "app", "system.views", false}, {"find", "app", "system.js", true},
		{"find", "billing", "invoices", true}, {"find", "billing", "other", false}, {"insert", "x", "audit", true},
		{"insert", "x", "users", false}, {"listCollections", "zzz", "", true}, {"find", "zzz", "c", false},
	}
	for _, c := range cases {
		if got := ps.can(c.act, c.db, c.coll); got != c.want {
			t.Errorf("can(%s, %s.%s) = %v, want %v", c.act, c.db, c.coll, got, c.want)
		}
	}
	if !ps.canCluster("listDatabases") || ps.canCluster("serverStatus") {
		t.Error("cluster actions")
	}
	root := privilegeSet{list: []privilege{{anything: true, actions: []string{"anyAction"}}}}
	if !root.can("find", "x", "y") || !root.canCluster("anything") {
		t.Error("anyResource with anyAction allows everything")
	}
	if got := normalise([]string{"find", "insert", "remove", "dropCollection", "collStats"}); !slices.Equal(got, []string{"read", "write", "delete", "admin"}) {
		t.Errorf("normalise = %v", got)
	}
	if got := normalise([]string{"anyAction"}); len(got) != 5 {
		t.Errorf("anyAction = %v", got)
	}
	ex := excessActions(ps.list)
	if len(ex["every database"]) != 0 || !slices.Contains(ex["collection audit in every database"], "insert") {
		t.Errorf("excess = %v", ex)
	}
}

func TestRegisteredDescriptorIsComplete(t *testing.T) {
	d := New().Descriptor()
	if d.Kind != "mongodb" || d.Family != "document" || !d.Supports("discover") || !d.Supports("sample") || !d.Supports("full_read") || !d.Supports("permissions") || d.Supports("activity") {
		t.Errorf("descriptor = %+v", d)
	}
	for _, p := range d.Permissions {
		if p.Grant == "" || p.Why == "" || p.Revoke == "" {
			t.Errorf("permission %s is incomplete", p.Operation)
		}
	}
	var _ connector.TableReader = (*session)(nil)
	var _ connector.AccessReader = (*session)(nil)
}

func TestTheResumeTokenBelongsToOneCollection(t *testing.T) {
	r := &reader{e: collEntry{db: "app", name: "c", uuid: "11111111-2222-3333-4444-555555555555"}}
	r.last = bson.RawValue{Type: bson.TypeInt32, Value: []byte{7, 0, 0, 0}}
	r.haveLast, r.number = true, 41
	tok := r.token()
	key, rows, ok, err := r.parseToken(tok)
	if err != nil || !ok || rows != 41 || key.Type != bson.TypeInt32 || key.Int32() != 7 {
		t.Fatalf("key %v rows %d ok %v err %v", key, rows, ok, err)
	}
	other := &reader{e: collEntry{db: "app", name: "c", uuid: "99999999-2222-3333-4444-555555555555"}}
	if _, _, ok, err := other.parseToken(tok); ok || err != nil {
		t.Errorf("a token of another generation: ok=%v err=%v", ok, err)
	}
	if _, _, _, err := r.parseToken("not a token"); err == nil {
		t.Error("garbage accepted")
	}
}

func TestPacerSlowsRequestsAndBytes(t *testing.T) {
	p := &pacer{rps: 50, bps: 1000}
	start := mustNow()
	for range 5 {
		if err := p.request(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if d := mustNow().Sub(start); d < 70*ms {
		t.Errorf("5 requests at 50 per second took %s", d)
	}
	start = mustNow()
	if err := p.bytes(context.Background(), 100); err != nil {
		t.Fatal(err)
	}
	if d := mustNow().Sub(start); d < 80*ms {
		t.Errorf("100 bytes at 1000 per second took %s", d)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := (&pacer{bps: 1}).bytes(ctx, 100); err == nil {
		t.Error("a cancelled wait did not stop")
	}
}

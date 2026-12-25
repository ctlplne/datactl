package load

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/datactl/lab/dataset/synth"
)

// The company's database: an online shop with its support desk and payroll.

type column struct {
	name, typ string
	class     string // the judged class that every value holds, or empty
	value     func(r *synth.Rand, k int) any
}

type table struct {
	name  string // schema.table
	share int    // rows per ten thousand of the total
	cols  []column
}

func serial() column {
	return column{name: "id", typ: "bigint PRIMARY KEY", value: func(_ *synth.Rand, k int) any { return int64(k) }}
}

func ref(name string) column {
	return column{name: name, typ: "bigint", value: func(r *synth.Rand, _ int) any { return int64(r.Range(1, 50_000)) }}
}

func pick(name string, choices ...string) column {
	return column{name: name, typ: "text", value: func(r *synth.Rand, _ int) any { return synth.Pick(r, choices) }}
}

func amount(name string) column {
	return column{name: name, typ: "integer", value: func(r *synth.Rand, _ int) any { return int32(r.Range(1, 90)) * 100 }} //nolint:gosec // small
}

func when(name string) column {
	return column{name: name, typ: "timestamptz", value: func(r *synth.Rand, _ int) any {
		return time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(r.Intn(600*24*3600)) * time.Second)
	}}
}

func prose(name string) column {
	return column{name: name, typ: "text", value: func(r *synth.Rand, _ int) any { return (&writer{r: r}).sentence() }}
}

func email(name string) column {
	return column{name: name, typ: "text", class: "personal.email", value: func(r *synth.Rand, _ int) any { return synth.Email(r, synth.Intl(r), "people.example") }}
}

func ssn(name string) column {
	return column{name: name, typ: "text", class: "personal.gov_id.us_ssn", value: func(r *synth.Rand, _ int) any {
		v := synth.SSN(r)
		return v[:3] + "-" + v[3:5] + "-" + v[5:]
	}}
}

func iban(name string) column {
	return column{name: name, typ: "text", class: "financial.iban", value: func(r *synth.Rand, _ int) any { return synth.IBAN(r, synth.Pick(r, []string{"DE", "FR", "GB", "NL"})) }}
}

var tables = []table{
	{"shop.customers", 1000, []column{serial(),
		{name: "full_name", typ: "text", value: func(r *synth.Rand, _ int) any { return synth.Intl(r).Display }},
		email("email"),
		{name: "phone", typ: "text", class: "personal.phone", value: func(r *synth.Rand, _ int) any { return synth.Phone(r, synth.Pick(r, synth.Regions), r.Intn(2)) }},
		ssn("ssn"), when("created_at")}},
	{"shop.addresses", 500, []column{serial(), ref("customer_id"), pick("city", "Berlin", "Lyon", "Leeds", "Utrecht", "Porto"), pick("country", "DE", "FR", "GB", "NL", "PT")}},
	{"shop.products", 20, []column{serial(), prose("description"), amount("price_cents")}},
	{"shop.orders", 2000, []column{serial(), ref("customer_id"), pick("status", "new", "paid", "shipped", "returned"), amount("total_cents"),
		{name: "metadata", typ: "jsonb", value: func(r *synth.Rand, _ int) any {
			b, _ := json.Marshal(map[string]any{"channel": synth.Pick(r, []string{"web", "shop", "phone"}), "gift": r.Chance(1, 9)})
			return string(b)
		}}, when("placed_at")}},
	{"shop.order_items", 3500, []column{serial(), ref("order_id"), ref("product_id"), amount("quantity"), amount("price_cents")}},
	{"shop.payments", 1200, []column{serial(), ref("order_id"),
		{name: "card_number", typ: "text", class: "payment.pan", value: func(r *synth.Rand, _ int) any { return synth.PAN(r, synth.Pick(r, []string{"visa", "mastercard"})) }},
		iban("refund_iban"), amount("amount_cents"), when("paid_at")}},
	{"shop.shipments", 578, []column{serial(), ref("order_id"), pick("carrier", "parcel", "freight", "courier"), when("shipped_at")}},
	{"shop.reviews", 200, []column{serial(), ref("product_id"), amount("stars"), prose("body")}},
	{"support.tickets", 300, []column{serial(), ref("customer_id"), email("contact_email"), prose("subject"), when("opened_at")}},
	{"support.ticket_messages", 500, []column{serial(), ref("ticket_id"), prose("body"), when("sent_at")}},
	{"hr.employees", 20, []column{serial(), prose("title"), email("work_email"), ssn("tax_number"), iban("salary_iban")}},
	{"hr.salaries", 20, []column{serial(), ref("employee_id"), amount("monthly_cents")}},
	{"hr.leave_requests", 80, []column{serial(), ref("employee_id"), pick("kind", "holiday", "training", "unpaid"), when("starts_at")}},
	{"ops.events", 82, []column{serial(), pick("kind", "start", "stop", "deploy"), when("at")}},
}

// dbRoles are the group roles and what each may read. A pattern names a table
// or every table of a schema.
var dbRoles = []struct {
	name string
	read []string
}{
	{"shop_readers", []string{"shop.*"}},
	{"finance", []string{"shop.payments", "hr.salaries", "hr.employees"}},
	{"support_desk", []string{"support.*", "shop.customers"}},
	{"people_team", []string{"hr.*"}},
}

const dbUsers = 40

func dbUser(i int) string { return fmt.Sprintf("u_clerk_%02d", i) }

// Table is what the harness knows about one table.
type Table struct {
	Name    string              `json:"name"`
	Rows    int                 `json:"rows"`
	Columns map[string][]string `json:"columns"` // column to the judged classes it holds
	Readers []string            `json:"readers"` // logins that may read it
}

func matches(pattern, name string) bool {
	if s, ok := strings.CutSuffix(pattern, "*"); ok {
		return strings.HasPrefix(name, s)
	}
	return pattern == name
}

// Tables returns the truth of the database for a total number of rows.
func Tables(rows int) []Table {
	var out []Table
	for _, t := range tables {
		x := Table{Name: t.name, Rows: max(1, rows*t.share/10_000), Columns: map[string][]string{}}
		for _, c := range t.cols {
			x.Columns[c.name] = []string{}
			if c.class != "" {
				x.Columns[c.name] = []string{c.class}
			}
		}
		for i := range dbUsers {
			role := dbRoles[i%len(dbRoles)]
			if slices.ContainsFunc(role.read, func(p string) bool { return matches(p, t.name) }) {
				x.Readers = append(x.Readers, dbUser(i))
			}
		}
		out = append(out, x)
	}
	return out
}

// scanLogin is the account that datactl is given: it reads and does nothing
// else.
const scanLogin = "datactl_scan"

// loadDatabase writes the schema, the rows and the accounts. Rows are streamed
// into COPY, so memory does not grow with their number.
func loadDatabase(ctx context.Context, conn *pgx.Conn, seed uint64, rows int, scanPassword string) error {
	exec := func(sql string) error {
		_, err := conn.Exec(ctx, sql)
		return err
	}
	for _, s := range []string{"shop", "support", "hr", "ops"} {
		if err := exec("CREATE SCHEMA " + s); err != nil {
			return err
		}
	}
	for _, t := range Tables(rows) {
		def := tables[slices.IndexFunc(tables, func(x table) bool { return x.name == t.Name })]
		cols := make([]string, len(def.cols))
		names := make([]string, len(def.cols))
		for i, c := range def.cols {
			cols[i], names[i] = c.name+" "+c.typ, c.name
		}
		if err := exec("CREATE TABLE " + t.Name + " (" + strings.Join(cols, ", ") + ")"); err != nil {
			return err
		}
		r := synth.New(seed, "load/table/"+t.Name)
		schema, name, _ := strings.Cut(t.Name, ".")
		values := make([]any, len(def.cols))
		if _, err := conn.CopyFrom(ctx, pgx.Identifier{schema, name}, names, pgx.CopyFromSlice(t.Rows, func(k int) ([]any, error) {
			for i, c := range def.cols {
				values[i] = c.value(r, k+1)
			}
			return values, nil
		})); err != nil {
			return fmt.Errorf("rows of %s: %w", t.Name, err)
		}
	}
	// The password is made of letters and digits by the harness.
	if err := exec("CREATE ROLE " + scanLogin + " LOGIN PASSWORD '" + scanPassword + "'"); err != nil {
		return err
	}
	for _, role := range dbRoles {
		if err := exec("CREATE ROLE " + role.name + " NOLOGIN"); err != nil {
			return err
		}
	}
	for i := range dbUsers {
		if err := exec("CREATE ROLE " + dbUser(i) + " LOGIN IN ROLE " + dbRoles[i%len(dbRoles)].name); err != nil {
			return err
		}
	}
	for _, s := range []string{"shop", "support", "hr", "ops"} {
		if err := exec("GRANT USAGE ON SCHEMA " + s + " TO " + scanLogin); err != nil {
			return err
		}
		if err := exec("GRANT SELECT ON ALL TABLES IN SCHEMA " + s + " TO " + scanLogin); err != nil {
			return err
		}
	}
	for _, role := range dbRoles {
		for _, t := range tables {
			if !slices.ContainsFunc(role.read, func(p string) bool { return matches(p, t.name) }) {
				continue
			}
			schema, _, _ := strings.Cut(t.name, ".")
			if err := exec("GRANT USAGE ON SCHEMA " + schema + " TO " + role.name); err != nil {
				return err
			}
			if err := exec("GRANT SELECT ON " + t.name + " TO " + role.name); err != nil {
				return err
			}
		}
	}
	return exec("ANALYZE")
}

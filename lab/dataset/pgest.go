package dataset

import (
	"fmt"
	"strings"

	"github.com/ctlplne/datactl/internal/taxonomy"
	"github.com/ctlplne/datactl/lab/dataset/synth"
)

// lookalike lists classes that numbers named like order numbers, SKUs, build
// numbers and timestamps must never be reported as.
var lookalike = []string{"payment.pan", "personal.gov_id.us_ssn", "personal.gov_id.ca_sin", "personal.gov_id.au_tfn", "personal.gov_id.nl_bsn",
	"personal.gov_id.de_tax_id", "personal.gov_id.fr_nir", "personal.gov_id.in_aadhaar", "personal.gov_id.jp_my_number", "personal.gov_id.kr_rrn",
	"personal.dob", "personal.phone", "financial.bank_account", "financial.iban", "financial.us_routing"}

var publicMust = []string{"payment.pan", "personal.email", "personal.phone", "personal.address", "personal.gov_id.us_ssn", "credential.generic_secret"}

const pgNull = "\\N"

type cell struct {
	v     string
	class string
}

func c(v string) cell          { return cell{v: v} }
func ck(v, class string) cell  { return cell{v: v, class: class} }
func null() cell               { return cell{v: pgNull} }
func ckn(v, class string) cell { return cell{v: v, class: class} }
func itoa(n int) string        { return fmt.Sprint(n) }
func sqlQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
func copyEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, "\t", `\t`, "\n", `\n`, "\r", `\r`).Replace(s)
}

type pgCol struct {
	name, typ, treatment, note string
	mustNot                    []string
}

type pgTable struct {
	name, comment, owner string
	defaultTier          taxonomy.Tier
	cols                 []pgCol
	tally                []Tally
	rows                 [][]string
}

func newTable(name, comment string, tier taxonomy.Tier, cols ...pgCol) *pgTable {
	t := &pgTable{name: name, comment: comment, owner: "appdb_owner", defaultTier: tier, cols: cols}
	for range cols {
		t.tally = append(t.tally, Tally{})
	}
	return t
}

func (t *pgTable) add(cells ...cell) {
	if len(cells) != len(t.cols) {
		panic("pgest: row width mismatch in " + t.name)
	}
	row := make([]string, len(cells))
	for i, ce := range cells {
		row[i] = ce.v
		if ce.class != "" && ce.v != pgNull {
			t.tally[i][ce.class]++
		}
	}
	t.rows = append(t.rows, row)
}

func (t *pgTable) ddl() string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "CREATE TABLE public.%s (\n", t.name)
	for i, col := range t.cols {
		sep := ","
		if i == len(t.cols)-1 {
			sep = ""
		}
		fmt.Fprintf(&sb, "    %s %s%s\n", col.name, col.typ, sep)
	}
	sb.WriteString(");\n")
	fmt.Fprintf(&sb, "COMMENT ON TABLE public.%s IS %s;\n\n", t.name, sqlQuote(t.comment))
	return sb.String()
}

func (t *pgTable) data() string {
	var sb strings.Builder
	names := make([]string, len(t.cols))
	for i, col := range t.cols {
		names[i] = col.name
	}
	fmt.Fprintf(&sb, "COPY public.%s (%s) FROM stdin;\n", t.name, strings.Join(names, ", "))
	for _, row := range t.rows {
		esc := make([]string, len(row))
		for i, v := range row {
			if v == pgNull {
				esc[i] = v
			} else {
				esc[i] = copyEscape(v)
			}
		}
		sb.WriteString(strings.Join(esc, "\t") + "\n")
	}
	sb.WriteString("\\.\n\n")
	return sb.String()
}

func (t *pgTable) fact() TableFact {
	tf := TableFact{Schema: "public", Name: t.name, Rows: len(t.rows), Owner: t.owner, ExpectedTier: t.defaultTier}
	for i, col := range t.cols {
		tier := taxonomy.MaxTier(t.defaultTier, t.tally[i].Tier())
		tf.ExpectedTier = taxonomy.MaxTier(tf.ExpectedTier, tier)
		must := col.mustNot
		if must == nil {
			must = []string{}
		}
		tf.Columns = append(tf.Columns, ColumnFact{Name: col.name, Type: col.typ, Treatment: orDefault(col.treatment, "clear"),
			Expected: orEmpty(t.tally[i].Counts()), MustNotReport: must, ExpectedTier: tier, Note: col.note})
	}
	return tf
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

func orEmpty(c []ClassCount) []ClassCount {
	if c == nil {
		return []ClassCount{}
	}
	return c
}

// pgEstate is everything the PostgreSQL side of a tenant produces.
type pgEstate struct {
	files    map[string]string
	facts    []TableFact
	password string
	tables   []string
}

func buildPG(seed uint64, t Tenant, emps, custs []Person) pgEstate {
	r := synth.New(seed, t.ID+"/pg")
	notesPhone := []string{"Call back on %s after 5pm.", "Alternate contact number %s.", "Driver may ring %s on arrival."}
	notesEmail := []string{"Send receipts to %s.", "Billing contact %s."}

	products := newTable("products", "public catalogue; owner: merchandising@"+t.Domain, taxonomy.TierPublic,
		pgCol{name: "product_id", typ: "integer PRIMARY KEY"}, pgCol{name: "sku", typ: "text NOT NULL", mustNot: lookalike},
		pgCol{name: "name", typ: "text NOT NULL"}, pgCol{name: "description", typ: "text NOT NULL", mustNot: publicMust},
		pgCol{name: "price_cents", typ: "integer NOT NULL"}, pgCol{name: "category", typ: "text NOT NULL"})
	type prod struct {
		id, price int
		sku       string
	}
	var plist []prod
	for i, name := range t.Products {
		sku := fmt.Sprintf("%s-%03d-%04d", t.Prefix, i+1, r.Range(1000, 9999))
		price := r.Range(1500, 89900)
		plist = append(plist, prod{i + 1, price, sku})
		products.add(c(itoa(i+1)), c(sku), c(name), c(name+": a standard catalogue item, listed publicly with full specifications on the website."), c(itoa(price)), c(synth.Pick(r, []string{"core", "seasonal", "service"})))
	}

	customers := newTable("customers", "customer master; owner: customer-care@"+t.Domain, taxonomy.TierInternal,
		pgCol{name: "customer_id", typ: "integer PRIMARY KEY", mustNot: lookalike}, pgCol{name: "full_name", typ: "text NOT NULL"},
		pgCol{name: "email", typ: "text NOT NULL"}, pgCol{name: "phone", typ: "text"}, pgCol{name: "street_address", typ: "text NOT NULL"},
		pgCol{name: "date_of_birth", typ: "date"}, pgCol{name: "national_id", typ: "text"}, pgCol{name: "card_number", typ: "text"},
		pgCol{name: "card_expiry", typ: "text"}, pgCol{name: "loyalty_tier", typ: "text NOT NULL"}, pgCol{name: "notes", typ: "text", note: "free text; a few rows hold a phone number or email address inside the sentence"})
	for i, p := range custs {
		nat, card, exp := null(), null(), null()
		if p.NatID != "" {
			nat = ck(p.NatID, t.NatID)
		}
		if p.Card != "" {
			card, exp = ck(p.Card, "payment.pan"), ck(p.Expiry, "payment.expiry")
		}
		note := null()
		switch r.Intn(6) {
		case 0:
			note = ck(fmt.Sprintf(synth.Pick(r, notesPhone), synth.Phone(r, t.Region, r.Intn(4))), "personal.phone")
		case 1:
			note = ck(fmt.Sprintf(synth.Pick(r, notesEmail), strings.Replace(synth.Email(r, synth.Intl(r), t.Domain), "@", "+billing@", 1)), "personal.email")
		case 2:
			note = c("Prefers delivery to the side gate.")
		}
		customers.add(c(itoa(i+1)), ck(p.Name.Display, "personal.name"), ck(p.Email, "personal.email"), ck(p.Phone, "personal.phone"),
			ck(p.addressLine(t), "personal.address"), ck(isoDate(p.DOB), "personal.dob"), nat, card, exp,
			c(synth.Pick(r, []string{"bronze", "silver", "gold"})), note)
	}

	orders := newTable("orders", "orders; owner: operations@"+t.Domain, taxonomy.TierInternal,
		pgCol{name: "order_id", typ: "integer PRIMARY KEY", mustNot: lookalike}, pgCol{name: "order_number", typ: "text NOT NULL", mustNot: lookalike},
		pgCol{name: "customer_id", typ: "integer NOT NULL REFERENCES public.customers(customer_id)", mustNot: lookalike},
		pgCol{name: "product_id", typ: "integer NOT NULL REFERENCES public.products(product_id)"}, pgCol{name: "product_sku", typ: "text NOT NULL", mustNot: lookalike},
		pgCol{name: "order_status", typ: "text NOT NULL"}, pgCol{name: "shipment_window", typ: "daterange", mustNot: []string{"personal.dob"}},
		pgCol{name: "total_cents", typ: "integer NOT NULL"})
	for i := 0; i < 300; i++ {
		pr := plist[r.Intn(len(plist))]
		d := r.Range(1, 24)
		m := r.Range(1, 9)
		orders.add(c(itoa(i+1)), c(fmt.Sprintf("%s-2025-%06d", t.Prefix, 100000+i*3+r.Intn(3))), c(itoa(r.Range(1, len(custs)))), c(itoa(pr.id)), c(pr.sku),
			c(synth.Pick(r, []string{"pending", "packed", "shipped", "delivered", "delivered", "cancelled", "returned"})),
			c(fmt.Sprintf("[2025-%02d-%02d,2025-%02d-%02d)", m, d, m, d+r.Range(2, 4))), c(itoa(pr.price*r.Range(1, 3))))
	}

	employees := newTable("employees", "staff directory; owner: people@"+t.Domain, taxonomy.TierInternal,
		pgCol{name: "employee_id", typ: "text PRIMARY KEY"}, pgCol{name: "full_name", typ: "text NOT NULL"}, pgCol{name: "work_email", typ: "text NOT NULL"},
		pgCol{name: "department", typ: "text NOT NULL"}, pgCol{name: "job_title", typ: "text NOT NULL"}, pgCol{name: "hire_date", typ: "date NOT NULL", mustNot: []string{"personal.dob"}},
		pgCol{name: "manager_id", typ: "text", note: "a reference to another employee row; no class is asserted either way"})
	payroll := newTable("payroll", "payroll, restricted; owner: payroll@"+t.Domain, taxonomy.TierRestricted,
		pgCol{name: "employee_id", typ: "text NOT NULL REFERENCES public.employees(employee_id)"}, pgCol{name: "iban", typ: "text NOT NULL"},
		pgCol{name: "salary_cents", typ: "bigint NOT NULL"}, pgCol{name: "bonus_cents", typ: "bigint NOT NULL"},
		pgCol{name: "tax_id", typ: "text NOT NULL"}, pgCol{name: "pay_period", typ: "text NOT NULL", mustNot: []string{"personal.dob"}})
	for i, e := range emps {
		mgr := null()
		if i > 3 {
			mgr = c(emps[i%4].EmpID)
		}
		employees.add(ck(e.EmpID, "employment.employee_id"), ck(e.Name.Display, "personal.name"), ck(e.Email, "personal.email"), c(e.Dept), c(e.Title), c(e.HireDate), mgr)
		payroll.add(c(e.EmpID), ck(e.IBAN, "financial.iban"), ck(itoa(e.Salary), "employment.compensation"), ck(itoa(e.Bonus), "employment.compensation"), ck(e.NatID, t.NatID), c("2025-09"))
	}

	refs := newTable("reference_numbers", "operational numbers that only look sensitive; owner: engineering@"+t.Domain, taxonomy.TierInternal,
		pgCol{name: "ref_id", typ: "integer PRIMARY KEY", mustNot: lookalike},
		pgCol{name: "order_ref", typ: "text NOT NULL", mustNot: lookalike, note: "nine digit order numbers; roughly one in ten satisfies a nine digit checksum by chance"},
		pgCol{name: "sku_code", typ: "text NOT NULL", mustNot: lookalike},
		pgCol{name: "build_number", typ: "text NOT NULL", mustNot: lookalike},
		pgCol{name: "event_epoch", typ: "bigint NOT NULL", mustNot: lookalike, note: "unix seconds"},
		pgCol{name: "tracking_number", typ: "text NOT NULL", mustNot: lookalike, note: "sixteen digits starting with 9, which no card issuer uses; about one in ten passes the Luhn test by chance"},
		pgCol{name: "invoice_serial", typ: "text NOT NULL", mustNot: lookalike},
		pgCol{name: "shipment_ts", typ: "timestamptz NOT NULL", mustNot: lookalike})
	for i := 0; i < 200; i++ {
		refs.add(c(itoa(i+1)), c(r.Digits(9)), c(r.Digits(9)), c(fmt.Sprintf("2025%02d%02d.%d", r.Range(1, 9), r.Range(1, 28), r.Range(1, 400))),
			c(itoa(1735689600+r.Intn(20000000))), c("9"+r.Digits(15)), c(r.Digits(11)),
			c(fmt.Sprintf("2025-%02d-%02d %02d:%02d:%02d+00", r.Range(1, 9), r.Range(1, 28), r.Intn(24), r.Intn(60), r.Intn(60))))
	}

	pm := newTable("payment_methods", "card on file for recurring orders; owner: payments@"+t.Domain, taxonomy.TierInternal,
		pgCol{name: "customer_id", typ: "integer NOT NULL REFERENCES public.customers(customer_id)", mustNot: lookalike},
		pgCol{name: "card_masked", typ: "text NOT NULL", treatment: "masked", mustNot: []string{"payment.pan"}, note: "first digits replaced with asterisks; only the last four remain"},
		pgCol{name: "card_token", typ: "text NOT NULL", treatment: "tokenised", mustNot: []string{"payment.pan", "credential.generic_secret"}, note: "vault surrogate with no relation to the card number"},
		pgCol{name: "brand", typ: "text NOT NULL"})
	for i, p := range custs {
		if p.Card == "" {
			continue
		}
		brand := map[byte]string{'4': "visa", '5': "mastercard", '3': "amex", '6': "discover"}[p.Card[0]]
		pm.add(c(itoa(i+1)), c("**** **** **** "+p.Card[len(p.Card)-4:]), c("tok_"+r.Chars(24, synth.Lower+synth.Num)), c(brand))
	}

	tables := []*pgTable{products, customers, orders, employees, payroll, refs, pm}
	out := pgEstate{files: map[string]string{}, password: r.Chars(24, synth.Base62)}
	var data, schema strings.Builder
	schema.WriteString("-- " + t.Name + " application database (fictional). Load into an empty database named appdb.\n")
	schema.WriteString("SET client_encoding = 'UTF8';\n\n")
	data.WriteString("SET client_encoding = 'UTF8';\n\n")
	for _, tb := range tables {
		schema.WriteString(tb.ddl())
		data.WriteString(tb.data())
		out.facts = append(out.facts, tb.fact())
		out.tables = append(out.tables, tb.name)
	}
	out.files["02_schema.sql"] = schema.String()
	out.files["03_data.sql"] = data.String()
	out.files["01_roles.sql"] = rolesSQL()
	out.files["04_grants.sql"] = grantsSQL(tables)
	out.files["05_scanner.sql"] = scannerSQL(out.password, out.tables)
	return out
}

func rolesSQL() string {
	var sb strings.Builder
	sb.WriteString("-- Roles are created only when absent, so the file can be run again. Roles are cluster wide.\nDO $$\nBEGIN\n")
	for _, r := range PGRoles() {
		login := "NOLOGIN"
		if r.Login {
			login = "LOGIN"
		}
		fmt.Fprintf(&sb, "  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '%s') THEN CREATE ROLE %s %s NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS; END IF;\n", r.Name, r.Name, login)
	}
	sb.WriteString("END $$;\n")
	for _, r := range PGRoles() {
		fmt.Fprintf(&sb, "COMMENT ON ROLE %s IS %s;\n", r.Name, sqlQuote(r.Comment))
	}
	return sb.String()
}

func grantsSQL(tables []*pgTable) string {
	var sb strings.Builder
	sb.WriteString("REVOKE ALL ON SCHEMA public FROM PUBLIC;\nGRANT USAGE ON SCHEMA public TO PUBLIC;\n")
	for _, tb := range tables {
		fmt.Fprintf(&sb, "ALTER TABLE public.%s OWNER TO appdb_owner;\nREVOKE ALL ON public.%s FROM PUBLIC;\n", tb.name, tb.name)
	}
	sb.WriteString("\n-- table privileges\n")
	for _, r := range PGRoles() {
		if r.Name == "appdb_owner" || r.Name == "scanner_ro" {
			continue
		}
		for _, g := range r.Grants {
			fmt.Fprintf(&sb, "GRANT SELECT ON public.%s TO %s;\n", g, r.Name)
		}
	}
	sb.WriteString("\n-- group membership\n")
	for _, r := range PGRoles() {
		for _, m := range append(append([]string{}, r.Member...), r.Excess...) {
			fmt.Fprintf(&sb, "GRANT %s TO %s;\n", m, r.Name)
		}
	}
	return sb.String()
}

func scannerSQL(password string, tables []string) string {
	var sb strings.Builder
	sb.WriteString("-- Least privilege for the datactl scanner: login, read only, no membership in any group,\n-- no ownership, no ability to create objects, bounded sessions.\n")
	fmt.Fprintf(&sb, "ALTER ROLE scanner_ro LOGIN PASSWORD '%s' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 4;\n", password)
	sb.WriteString("ALTER ROLE scanner_ro SET default_transaction_read_only = on;\nALTER ROLE scanner_ro SET statement_timeout = '60s';\nALTER ROLE scanner_ro SET idle_in_transaction_session_timeout = '30s';\n")
	sb.WriteString("DO $$ BEGIN EXECUTE format('GRANT CONNECT ON DATABASE %I TO scanner_ro', current_database()); END $$;\n")
	sb.WriteString("GRANT USAGE ON SCHEMA public TO scanner_ro;\n")
	for _, t := range tables {
		fmt.Fprintf(&sb, "GRANT SELECT ON public.%s TO scanner_ro;\n", t)
	}
	return sb.String()
}

package parse

import (
	"bytes"
	"context"
	"testing"
)

type sqlCell struct{ field, text string }

func sqlCells(t *testing.T, name, src string) (cells []sqlCell, code string) {
	t.Helper()
	_, err := Parse(context.Background(), name, bytes.NewReader([]byte(src)), DefaultLimits(), func(s Segment) error {
		if s.Kind == KindCell {
			cells = append(cells, sqlCell{s.Field, s.Text})
		} else {
			code += s.Text
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return
}

func wantCell(t *testing.T, cells []sqlCell, field, text string) {
	t.Helper()
	for _, c := range cells {
		if c.field == field && c.text == text {
			return
		}
	}
	t.Errorf("no cell %s = %q in %v", field, text, cells)
}

func TestSQLValuesKeepTheirColumns(t *testing.T) {
	cells, code := sqlCells(t, "dump.sql", "-- dump\nCREATE TABLE members (id int, full_name text, email text);\n"+
		"INSERT INTO members VALUES (1, 'Anna O''Neil', 'anna@example.org'),(2, 'Ben, Jr.', NULL);\n")
	wantCell(t, cells, "full_name", "Anna O'Neil")
	wantCell(t, cells, "email", "anna@example.org")
	wantCell(t, cells, "full_name", "Ben, Jr.")
	if len(cells) != 5 {
		t.Errorf("%d cells, want 5 (NULL is no value)", len(cells))
	}
	if code == "" || !bytes.Contains([]byte(code), []byte("CREATE TABLE")) {
		t.Errorf("the statements that hold no data are lost: %q", code)
	}
}

func TestSQLMultiLineCreateAndInsertColumnList(t *testing.T) {
	cells, _ := sqlCells(t, "x.sql", "CREATE TABLE `cards` (\n  `Cardholder` varchar(255),\n  `CVV` varchar(255),\n  PRIMARY KEY (`CVV`)\n);\n"+
		"INSERT INTO `cards` VALUES ('Iván','997');\nINSERT INTO cards (cvv, cardholder) VALUES ('123','Lucía');\n")
	wantCell(t, cells, "Cardholder", "Iván")
	wantCell(t, cells, "CVV", "997")
	wantCell(t, cells, "cvv", "123")
	wantCell(t, cells, "cardholder", "Lucía")
}

func TestSQLCopyRows(t *testing.T) {
	cells, _ := sqlCells(t, "d.sql", "COPY staff (id, name, salary) FROM stdin;\n1\tChen Wei\t46,000\n2\tMia Roe\t\\N\n\\.\nSELECT 1;\n")
	wantCell(t, cells, "name", "Chen Wei")
	wantCell(t, cells, "salary", "46,000")
	if len(cells) != 5 {
		t.Errorf("%d cells, want 5", len(cells))
	}
}

func TestSQLWithoutColumnNamesUsesPositions(t *testing.T) {
	cells, _ := sqlCells(t, "e.sql", "INSERT INTO t VALUES (1,'x');\n")
	wantCell(t, cells, "column_2", "x")
}

// TestSQLRowsOverManyLines has the forms that dump programs write besides one
// statement per line. A value that is lost here would never be inspected.
func TestSQLRowsOverManyLines(t *testing.T) {
	src := "CREATE TABLE notes (id int, author text, body text);\n" +
		"INSERT INTO notes (id, author, body) VALUES\n(1, 'Anna Baker', 'first; with a semicolon'),\n\n(2,\n 'Ben Cole',\n 'line one\nline (two), it''s longer\n\nlast line')\nON CONFLICT DO NOTHING; INSERT INTO other VALUES (9);\n" +
		"INSERT INTO notes VALUES (3, 'Cleo Dunn', now()),(4, \"Dora \\\"D\\\" Eck\", (1+2)); SELECT 'after';\n"
	cells, code := sqlCells(t, "n.sql", src)
	wantCell(t, cells, "body", "first; with a semicolon")
	wantCell(t, cells, "author", "Ben Cole")
	wantCell(t, cells, "body", "line one\nline (two), it's longer\n\nlast line")
	wantCell(t, cells, "author", "Cleo Dunn")
	wantCell(t, cells, "body", "now()")
	wantCell(t, cells, "author", `Dora "D" Eck`)
	for _, want := range []string{"ON CONFLICT DO NOTHING", "INSERT INTO other VALUES (9)", "SELECT 'after'"} {
		if !bytes.Contains([]byte(code), []byte(want)) {
			t.Errorf("%q is neither a cell nor code: %q", want, code)
		}
	}
	if len(cells) != 12 {
		t.Errorf("%d cells, want 12: %v", len(cells), cells)
	}
}

func TestSQLDumpThatStopsInARow(t *testing.T) {
	var cells []sqlCell
	res, err := Parse(context.Background(), "cut.sql", bytes.NewReader([]byte("INSERT INTO people (name, card) VALUES ('Anna Baker', '1'),('Ben Cole', '42")), DefaultLimits(), func(s Segment) error {
		if s.Kind == KindCell {
			cells = append(cells, sqlCell{s.Field, s.Text})
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	wantCell(t, cells, "name", "Ben Cole")
	wantCell(t, cells, "card", "42")
	if res.Status == StatusComplete {
		t.Errorf("a dump that was cut off counts as complete: %+v", res)
	}
}

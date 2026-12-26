package parse

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"
)

func fieldsOf(t *testing.T, name, src string) (fields map[string]string, headers []string) {
	t.Helper()
	fields = map[string]string{}
	_, err := Parse(context.Background(), name, bytes.NewReader([]byte(src)), DefaultLimits(), func(s Segment) error {
		switch s.Kind {
		case KindHeader:
			headers = append(headers, s.Field)
		case KindCell:
			if _, ok := fields[s.Field]; !ok {
				fields[s.Field] = s.Text
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return
}

func TestTitleLinesAboveTheHeaderRow(t *testing.T) {
	for _, c := range []struct{ name, src string }{
		{"payroll.csv", "Payroll run - Example Ltd\nPrinted 02/12/2023 - confidential\nName;Employee ID;Gross\nAnna Baker;E-104233;4200,00\nBen Okafor;E-104234;3900,00\n"},
		{"stmt.csv", "Account statement\nBooking date,Details,Amount\n12.03.2023,Rent,950.00\n13.03.2023,Salary,3100.00\n"},
		{"list.csv", "Staff list 2024\n\nName,Employee ID,Gross\nAnna Baker,E-104233,4200\nBen Okafor,E-104234,3900\n"},
		{"review.csv", "Pay review 2025, draft\nEmployee number,Name,Grade,Current salary\nE-104233,Anna Baker,G4,\"4,200\"\nE-104234,Ben Okafor,G4,\"3,900\"\n"},
	} {
		f, h := fieldsOf(t, c.name, c.src)
		if len(h) < 3 {
			t.Errorf("%s: headers %v, want the three column names", c.name, h)
		}
		if f["name"] == "" && f["booking_date"] == "" && f["employee_number"] == "" {
			t.Errorf("%s: values are not under their column names: %v", c.name, f)
		}
	}
	// Rows of numbers have no header and no title.
	f, h := fieldsOf(t, "num.csv", "1;2;3\n4;5;6\n7;8;9\n")
	if len(h) != 0 || f["column_1"] != "1" {
		t.Errorf("rows of numbers were read with a header: headers %v fields %v", h, f)
	}
}

func TestSheetTitleRowAboveTheHeader(t *testing.T) {
	row := func(n int, cells ...string) string {
		var b strings.Builder
		for i, c := range cells {
			fmt.Fprintf(&b, `<c r="%c%d" t="inlineStr"><is><t>%s</t></is></c>`, 'A'+i, n, c)
		}
		return fmt.Sprintf(`<row r="%d">%s</row>`, n, b.String())
	}
	sheet := row(1, "Account statement - holder Anna Baker") + row(2, "Booking date", "Details", "Amount", "Balance") +
		row(3, "12.03.2023", "Rent", "950,00", "4800,10") + row(4, "13.03.2023", "Salary", "3100,00", "7900,10")
	data := xlsxOf(t, map[string]string{"S": sheet}, []string{"S"}, nil, nil, "")
	f, h := fieldsOf(t, "statement.xlsx", string(data))
	if len(h) != 4 || f["amount"] != "950,00" || f["balance"] == "" {
		t.Errorf("headers %v fields %v", h, f)
	}
	if f["column_a"] != "Account statement - holder Anna Baker" {
		t.Errorf("the title row was lost: %v", f)
	}
}

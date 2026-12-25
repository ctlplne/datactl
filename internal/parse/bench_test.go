package parse

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"
)

func benchParse(b *testing.B, name string, data []byte) {
	b.Helper()
	lim := DefaultLimits()
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var n int64
		res, err := Parse(context.Background(), name, bytes.NewReader(data), lim, func(s Segment) error { n += int64(len(s.Text)); return nil })
		if err != nil || res.Status != StatusComplete || n == 0 {
			b.Fatalf("status %s err %v", res.Status, err)
		}
	}
}

func BenchmarkText(b *testing.B) {
	benchParse(b, "x.txt", []byte(strings.Repeat("The quick brown fox jumps over the lazy dog 555-0100 alice@example.com\n", 150000)))
}

func BenchmarkCSV(b *testing.B) {
	var sb strings.Builder
	sb.WriteString("id,name,email,city,amount\n")
	for i := 0; i < 100000; i++ {
		fmt.Fprintf(&sb, "%d,Person %d,person%d@example.com,Lyon,%d.50\n", i, i, i, i%1000)
	}
	benchParse(b, "x.csv", []byte(sb.String()))
}

func BenchmarkJSON(b *testing.B) {
	var sb strings.Builder
	sb.WriteString("[")
	for i := 0; i < 60000; i++ {
		if i > 0 {
			sb.WriteString(",")
		}
		fmt.Fprintf(&sb, `{"id":%d,"customer":{"name":"Person %d","email":"person%d@example.com"},"tags":["a","b"]}`, i, i, i)
	}
	sb.WriteString("]")
	benchParse(b, "x.json", []byte(sb.String()))
}

func BenchmarkDOCX(b *testing.B) {
	benchParse(b, "x.docx", docxOf(b, strings.Repeat(para("The quick brown fox jumps over the lazy dog, paragraph of ordinary document text."), 40000)))
}

func BenchmarkPDF(b *testing.B) {
	lines := make([]string, 40)
	for i := range lines {
		lines[i] = "The quick brown fox jumps over the lazy dog, line of ordinary page text."
	}
	pages := make([][]string, 400)
	for i := range pages {
		pages[i] = lines
	}
	benchParse(b, "x.pdf", pdfOf(pages, true))
}

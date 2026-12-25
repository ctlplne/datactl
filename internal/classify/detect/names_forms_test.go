package detect

import (
	"testing"

	"github.com/ctlplne/datactl/internal/classify"
)

func TestPersonNameForms(t *testing.T) {
	pos := []genreCase{
		{"amounts", "Anna Baker: 120.00\nBen Okafor: 85.50\nCleo Dubois: 40.00"},
		{"bullets", "- Anna Baker\n- Ben Okafor\n- Cleo Dubois\n- Dev Patel"},
		{"bullets-role", "* Anna Baker (Finance)\n* Ben Okafor (Legal)"},
		{"numbered", "1. Maria Gonzalez\n2. Lukas Meyer\n3. Sofia Rossi"},
		{"signature", "Thanks for your help,\nAnna Baker"},
		{"signature", "Best regards\n\nBen Okafor\nSenior Engineer"},
		{"attendees", "Attendees: Anna Baker, Ben Okafor, Cleo Dubois and Dev Patel"},
		{"attendees-de", "Teilnehmer: Lukas Meyer, Sofia Rossi und Jonas Weber"},
		{"initials", "Present: A. Baker, B. Okafor, C. Dubois"},
		{"initials", "J. R. Smith signed; A.B. Carter witnessed."},
		{"particle", "Ludwig van Beethoven wrote to Maria de la Cruz"},
		{"particle", "Please forward this to Pieter van der Berg tomorrow."},
		{"double", "Anne-Marie Dupont, Hans-Peter Müller and Jean-Luc Picard"},
		{"title", "Dr. Priya Raman and Prof. Hans Weber arrived."},
		{"title", "Mr. Carlos Ruiz, Ms. Elena Petrova"},
		{"reversed", "Baker, Anna; Okafor, Ben"},
		{"reversed-cell", "Müller, Hans-Peter"},
		{"ja", "田中太郎、佐藤花子、鈴木一郎"},
		{"zh", "参加者：王伟、李娜、张强"},
		{"hi", "उपस्थित: राहुल शर्मा, प्रिया वर्मा, अमित पटेल"},
		{"label", "Contact: Fatima Al-Sayed, +44 20 7946 0958"},
	}
	neg := []genreCase{
		{"product", "Atlas Pro 500 and Falcon Max 300 are on sale"},
		{"project", "Project Falcon update"},
		{"company", "Acme Holdings Ltd and Birch Analytics Inc signed"},
		{"place", "Springfield Heights is near New York"},
		{"street", "Baker Street Station"},
		{"trek", "Mount Everest Base Camp Trek"},
		{"landmark", "Golden Gate Bridge"},
		{"collection", "Summer Collection Jacket"},
		{"todo", "- Install the update\n- Restart the server\n- Check the logs"},
		{"title", "Chapter One\nThe Long Road"},
		{"agenda", "Monday Meeting Agenda\nBudget Review\nHiring Plan"},
		{"places", "Rio de Janeiro and Palma de Mallorca are popular; so is Costa del Sol."},
		{"outline", "A. Introduction\nB. Background\nC. Results"},
		{"abbrev", "The U.S. Army and the U.K. Treasury agreed."},
		{"menu", "- Chicken Tikka\n- Lamb Rogan\n- Garden Salad"},
		{"zh-words", "方法、金额、高度"},
		{"models", "Falcon Max, Atlas Pro, Orion Lite and Vega Plus"},
		{"cities", "Santa Barbara, Palm Springs and Salt Lake City"},
	}
	for i, c := range pos {
		if m, ok := best(findAll(classify.Input{Text: c.text}), "personal.name"); !ok || m.Confidence < DefaultThreshold {
			t.Errorf("name positive %d (%s) %q: %.2f", i, c.lang, c.text, m.Confidence)
		}
	}
	for i, c := range neg {
		for _, m := range findAll(classify.Input{Text: c.text}) {
			if m.Class == "personal.name" && m.Confidence >= DefaultThreshold {
				t.Errorf("name negative %d (%s) %q reported at %.2f %v", i, c.lang, c.text, m.Confidence, m.Signals)
			}
		}
	}
	// A table without a header row still holds people.
	for _, v := range []string{"Anna Baker", "Ben Okafor", "Maria Gonzalez", "Lukas Meyer"} {
		if m, ok := best(findAll(classify.Input{Text: v, Kind: "cell"}), "personal.name"); !ok || m.Confidence < DefaultThreshold {
			t.Errorf("headerless cell %q: %.2f", v, m.Confidence)
		}
	}
	for _, v := range []string{"Atlas Pro 500", "Alpine Trek Jacket", "Springfield Heights", "Acme Holdings Ltd", "Golden Gate Bridge", "Project Falcon"} {
		for _, m := range findAll(classify.Input{Text: v, Kind: "cell"}) {
			if m.Class == "personal.name" && m.Confidence >= DefaultThreshold {
				t.Errorf("headerless cell %q reported as a person at %.2f", v, m.Confidence)
			}
		}
	}
	// A column of product names is not a column of people.
	for _, v := range []string{"Alpine Trek Jacket", "Aurora Desk Lamp", "Maple Leaf Cooler", "Anna Pro Kit", "Jordan Air Max"} {
		for _, f := range []string{"products", "product_name", "item", "sku_title"} {
			for _, m := range findAll(classify.Input{Field: f, Text: v, Kind: "cell"}) {
				if m.Class == "personal.name" && m.Confidence >= DefaultThreshold {
					t.Errorf("%s=%q reported as a person at %.2f", f, v, m.Confidence)
				}
			}
		}
	}
}

package detect

import (
	"testing"

	"github.com/ctlplne/datactl/internal/classify"
)

func TestPostalAddressForms(t *testing.T) {
	pos := []genreCase{
		{"us", "742 Evergreen Terrace, Springfield, IL 62704"},
		{"us", "Ship to: 1600 Pennsylvania Avenue NW, Washington, DC 20500, USA"},
		{"us", "Apt 4B, 88 Linden Road, Portland, OR 97201"},
		{"us", "350 5th Ave Suite 4100, New York, NY 10118"},
		{"us", "Please ship the order to 1 Infinite Loop, Cupertino CA 95014 by Monday."},
		{"us", "1234 N. Main St., Suite 200\nSpringfield, MO 65801"},
		{"us", "PO Box 4471, Dallas, TX 75201"},
		{"us", "123 Main St"},
		{"gb", "221B Baker Street, London NW1 6XE"},
		{"gb", "Please send the parcel to 14 Willow Lane, Bristol BS1 4DJ before Friday."},
		{"gb", "Flat 3, 27 Church Walk, Leeds LS1 5AB"},
		{"ca", "100 Queen St W, Toronto, ON M5H 2N2"},
		{"au", "4/12 Beach Road, Bondi NSW 2026"},
		{"fr", "12 Rue de la Paix, 75002 Paris, France"},
		{"fr", "Rue du Marché 8"},
		{"be", "Place de la Concorde 1, 1000 Bruxelles"},
		{"de", "Hauptstraße 12, 10115 Berlin"},
		{"de", "Musterstr. 5a\n80331 München\nGermany"},
		{"at", "Wiener Straße 45/3/12, 1020 Wien"},
		{"ch", "Bahnhofstrasse 21, 8001 Zürich"},
		{"es", "Calle Mayor 5, 3º B, 28013 Madrid"},
		{"es", "Passeig de Gràcia 92, 08008 Barcelona"},
		{"it", "Via Roma 10, 00184 Roma RM"},
		{"it", "Corso Vittorio Emanuele II 15, 20122 Milano MI"},
		{"pt", "Rua das Flores 25, 4050-262 Porto"},
		{"br", "Rua Augusta 1500, apto 72, 01304-001 São Paulo - SP"},
		{"br", "Avenida Paulista, 1578 - Bela Vista, São Paulo"},
		{"nl", "Kerkstraat 12, 1017 GR Amsterdam"},
		{"nl", "Prinsengracht 263-267, 1016 GV Amsterdam, Nederland"},
		{"pl", "ul. Długa 5/7 m. 3, 00-238 Warszawa"},
		{"se", "Storgatan 8 lgh 1102, 114 55 Stockholm"},
		{"dk", "Nørregade 10, 1165 København K"},
		{"no", "Torggata 5, 0181 Oslo"},
		{"jp", "〒100-0001 東京都千代田区千代田1-1"},
		{"cn", "北京市朝阳区建国路88号"},
	}
	neg := []genreCase{
		{"qty", "3 cups of flour and 2 eggs"},
		{"road", "Route 66 is closed on Sunday"},
		{"hotel", "The 5 Star Hotel"},
		{"project", "Project 12 Falcon"},
		{"shop", "We shipped 120 units to the Main Street Bakery"},
		{"version", "Version 2.4 Release Notes"},
		{"page", "Page 12 of 40"},
		{"order", "Order 4471 Delta Force"},
		{"street-name", "He lives on Elm Street."},
		{"film", "Elm Street is a horror film from 1984"},
		{"product", "The product line includes the Atlas 500 Series"},
		{"album", "Highway 61 Revisited"},
		{"chapter", "Chapter 5 The Long Road"},
		{"meet", "Meet at 10 Downing at noon"},
		{"ip", "10.20.30.40"},
		{"price", "Total 450 Euro, 12 Items, 3 Boxes"},
		{"office", "Visit us: our office is at 12 Market Street, Leeds LS1 4AB, five minutes from the station."},
		{"de-office", "Sie finden uns in der Bahnhofstraße 7, 30159 Hannover. Telefon Zentrale: 030 23125654."},
		{"fr-office", "Notre siège se trouve au 12 rue du Moulin, 69003 Lyon, à cinq minutes du métro."},
		{"date", "On 12 March 2024 the board met in Room 4"},
		{"de-text", "Wir treffen uns um 10 Uhr am Bahnhof und fahren dann weiter."},
		{"fr-text", "Il y a 12 raisons de visiter la Rue Principale pendant l'été."},
	}
	for i, c := range pos {
		ms := findAll(classify.Input{Text: c.text})
		if m, ok := best(ms, "personal.address"); !ok || m.Confidence < DefaultThreshold || m.State == classify.StateUnattributed {
			t.Errorf("address positive %d (%s) %q not found: %.2f", i, c.lang, c.text, m.Confidence)
		}
	}
	for i, c := range neg {
		for _, m := range findAll(classify.Input{Text: c.text}) {
			if m.Class == "personal.address" && m.Confidence >= DefaultThreshold && sensitive(m) {
				t.Errorf("address negative %d %q reported at %.2f %v", i, c.text, m.Confidence, m.Signals)
			}
		}
	}
	// The same forms in a column named for addresses.
	for i, c := range pos {
		ms := findAll(classify.Input{Text: c.text, Field: "address", Kind: "cell"})
		if m, ok := best(ms, "personal.address"); !ok || m.Confidence < DefaultThreshold {
			t.Errorf("address cell %d (%s) %q not found: %.2f", i, c.lang, c.text, m.Confidence)
		}
	}
}

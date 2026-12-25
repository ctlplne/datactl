package detect

import (
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/classify"
)

// pad makes a text long enough to say whose a contact point is, without saying
// anything about anybody.
var pad = "\n" + strings.Repeat("This page describes the arrangements for the coming season in plain words. ", 4)

func TestAContactOfAnOrganisationIsNotPersonal(t *testing.T) {
	phones := []classCase{
		{"en", "Bookings close 48 hours before sailing. Quay office: (020) 0854 2395." + pad},
		{"en", "Media enquiries: press@brightmill-9x2k.com, +44 20 0304 4909." + pad},
		{"nl", "Vragen: 020 0933236 of press@brightmill-9x2k.nl." + pad},
		{"es", "Reserve en el 076-131-101 o en privacy@brightmill-9x2k.es." + pad},
		{"de", "Besuchsadresse und Rückfragen: +49 (0)30 / 23125-573" + pad},
		{"fr", "Nos magasins sont ouverts. Service client : 01 99 00 10 58" + pad},
		{"ja", "お問い合わせ：03(0453)4048　privacy@brightmill-9x2k.jp" + pad},
		{"pt", "Loja: Alameda dos Ipês. Linha de apoio: +55 11 02789-6372" + pad},
	}
	checkClass(t, "personal.phone", classify.Input{}, nil, phones)
	addresses := []classCase{
		{"cy", "Allergen sheet\nOur shop is at 47 Fairfield Terrace, Cardiff CF5 9HU" + pad},
		{"nl", "Breng het terug naar Bloemstraat 102, 9212 ZL Eindhoven. U krijgt uw geld terug." + pad},
		{"en", "Deliveries are received at 163 Temple Street, Pune 411019 on working days." + pad},
		{"en", "The room is booked. Meet at 19:00 at 168 Willet Court, Columbus, OH 43270." + pad},
	}
	checkClass(t, "personal.address", classify.Input{}, nil, addresses)
}

func TestAPersonsContactAtACompanyStaysPersonal(t *testing.T) {
	phones := []classCase{
		{"de", "Mit freundlichen Grüßen\nLukas Büchner\nDunmarrow Advisory GmbH · Zentrale\nDurchwahl 030 23125278" + pad},
		{"fr", "Cordialement,\nLucas Fontaine\nService client de Brisk SAS\n01 99 00 35 91 — lfontaine@brightmill-9x2k.fr" + pad},
		{"en", "Please call me on +44 7700 900524 about the booking enquiries." + pad},
		{"es", "Para reservas, mi móvil es +34 612 345 678." + pad},
	}
	checkClass(t, "personal.phone", classify.Input{}, phones, nil)
	addresses := []classCase{
		{"en", "Customer Hannah Winslow, 80 Mill Lane, Bristol BS3 1TL, asked for a visit." + pad},
		{"es", "Estimado/a Noelia Quintana:\n\nAvenida de la Constitución 49, 46257 Madrid\n\nTiene cita el 20 de enero." + pad},
		{"en", "Please redirect post to 363 Birchwood Lane, Tucson, AZ 85722 from next month.\nDOB: 07/26/1980" + pad},
	}
	checkClass(t, "personal.address", classify.Input{}, addresses, nil)
}

func TestMailboxesOfRolesAndPlaceholdersAreNobody(t *testing.T) {
	neg := []classCase{
		{"en", "Write to returns@brightmill-9x2k.com"},
		{"en", "Send invoices to accounts.payable@brightmill-9x2k.com"},
		{"en", "Alerts go to ops-alerts@brightmill-9x2k.com"},
		{"de", "An alle: all@brightmill-9x2k.de"},
		{"en", "Teaching examples use first.last@brightmill-9x2k.com and name@brightmill-9x2k.com"},
	}
	pos := []classCase{
		{"en", "Write to anna.berger@brightmill-9x2k.com"},
		{"en", "Ask j.okafor@brightmill-9x2k.com"},
	}
	checkClass(t, "personal.email", classify.Input{}, pos, neg)
}

func TestPublishedPositionsAndAccounts(t *testing.T) {
	checkClass(t, "personal.geolocation", classify.Input{}, []classCase{
		{"en", "Driver Ben Okafor was last seen at 51.50735, -0.12776 at noon." + pad},
	}, []classCase{
		{"es", "Coordenadas del punto de encuentro: 41.49431, 22.12243" + pad},
		{"en", "Site position for couriers: 49.36401, 1.08481." + pad},
	})
	checkClass(t, "financial.iban", classify.Input{}, []classCase{
		{"en", "Please pay invoice 7 to DE89 3704 0044 0532 0130 00." + pad},
	}, []classCase{
		{"de", "Spendenkonto: DE89 3704 0044 0532 0130 00\nStichwort: Winterhilfe" + pad},
		{"en", "Donations are welcome. Bank transfers: DE89 3704 0044 0532 0130 00" + pad},
	})
}

func TestNumbersThatOnlyLookLikeCardsOrNationalNumbers(t *testing.T) {
	checkClass(t, "payment.pan", classify.Input{}, []classCase{
		{"en", "Card number 4532015112830366 was declined."},
	}, []classCase{
		{"en", "Online orders (numbers look like 9899982366953) are refunded to the card used."},
		{"en", "Item code 4061549810990 is recalled; keep your card receipt."},
	})
}

func TestSoftwareVersionsAreNotAddresses(t *testing.T) {
	for _, field := range []string{"software", "firmware_version", "device.build", "app"} {
		in := classify.Input{Text: "10.14.2.9", Field: field, Kind: "field"}
		for _, m := range findAll(in) {
			if m.Class == "network.private_ip" && m.Confidence >= DefaultThreshold {
				t.Errorf("a version under %q was reported: %.2f", field, m.Confidence)
			}
		}
	}
	checkClass(t, "network.private_ip", classify.Input{}, []classCase{
		{"en", "The server answers on 10.14.2.9 from the office."},
	}, nil)
}

func TestNamesThatAreThings(t *testing.T) {
	checkClass(t, "personal.name", classify.Input{}, []classCase{
		{"en", "Reporting party: Hannah Garrick."},
	}, []classCase{
		{"en", "Quoted by J. R. Ellery Ltd for the works."},
		{"en", "Bookings close before MV Eleanor Vance sails."},
		{"nl", "Van het product Tilda Noor armchair (artikelcode SE-8886, partij 809453125) kan de sluiting losraken."},
	})
}

func TestAgesHomeDirectoriesAndTemplates(t *testing.T) {
	checkClass(t, "personal.age", classify.Input{}, []classCase{
		{"en", "Subject Megan Garrick last seen near the station; approx 37 years."},
		{"en", "Mabel Roscoe, 46, has applied for the flat."},
	}, []classCase{{"en", "Invoice 12, 46, 2023 totals."}})
	checkClass(t, "personal.username", classify.Input{}, []classCase{
		{"en", "Found under /home/wwhitfield44/reports on the build host."},
	}, []classCase{
		{"en", "Found under /home/runner/work and /home/ubuntu on the build host."},
	})
	token := "iris-" + strings.Repeat("hD4u", 8) + "Zz9"
	checkClass(t, "personal.biometric", classify.Input{}, []classCase{{"en", "Template " + token + " was stored."}}, []classCase{{"en", "The iris-recognition door opens by itself."}})
}

// A field that a log line assigns is a value of a record, not a place that
// prose mentions.
func TestAssignedValuesStayPersonal(t *testing.T) {
	log := func(v string) string {
		return "2025-02-21T05:15:56Z WARN profile-svc msg=" + v + "\n2025-02-21T05:15:57Z INFO scheduler job=nightly-sync items=42 status=ok duration=340ms attempts=1 region=north\n2025-02-21T05:15:58Z INFO scheduler done"
	}
	checkClass(t, "personal.address", classify.Input{}, []classCase{{"nl", log(`"Berkenlaan 10, 0635 XT Wijnegem"`)}}, nil)
	checkClass(t, "personal.geolocation", classify.Input{}, []classCase{{"en", log("geo:-27.83075,75.28375")}}, nil)
}

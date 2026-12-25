package dataset

import (
	"fmt"
	"strings"

	"github.com/ctlplne/datactl/lab/dataset/synth"
)

// Tenant describes one fictional company. Everything about it is invented:
// the names do not belong to real organisations, every domain ends in
// .example, phone numbers come from ranges reserved for fiction, and public
// addresses come from the RFC 5737 documentation blocks.
type Tenant struct {
	ID       string // "tenant-a"
	Slug     string // "halden"
	Name     string
	Domain   string
	Region   string // phone region from synth.Regions
	NatID    string // class of the national identifier its customers carry
	IBANCC   string
	Prefix   string // order number prefix
	Codename string // acquisition project code name; also an ordinary word
	Meaning  string // the ordinary meaning used in the public article
	Vendor   string
	Cities   []string
	Streets  []string
	Products []string
	Depts    []string
}

// Tenants returns the two tenants. They share database, table, role and
// object-store layout and use the same private address plan, but no data.
func Tenants() []Tenant {
	return []Tenant{
		{ID: "tenant-a", Slug: "halden", Name: "Halden Outfitters", Domain: "halden-outfitters.example", Region: "US", NatID: "personal.gov_id.us_ssn", IBANCC: "DE",
			Prefix: "HO", Codename: "Larkspur", Meaning: "larkspur", Vendor: "Brightwater Packaging",
			Cities:   []string{"Alder Falls", "Stonebridge", "Pinecrest Hollow", "Marrow Creek", "Eastmere", "Copper Ridge"},
			Streets:  []string{"Fernhollow Lane", "Quarry Street", "Tamarack Drive", "Millrace Road", "Juniper Court", "Saltmarsh Avenue"},
			Products: []string{"Ridgeline 40L Pack", "Summit Down Jacket", "Trailhead Boots", "Camp Stove Duo", "Basecamp Tent 3P", "Cedar Trekking Poles", "Glacier Shell", "Merino Base Layer", "Headlamp 400", "Hydration Bladder 2L", "Alpine Sleeping Bag", "Fieldnotes Map Case"},
			Depts:    []string{"Retail Operations", "Merchandising", "Customer Care", "Finance", "People", "Engineering"}},
		{ID: "tenant-b", Slug: "marlowe", Name: "Marlowe Freight", Domain: "marlowe-freight.example", Region: "UK", NatID: "personal.gov_id.uk_nino", IBANCC: "GB",
			Prefix: "MF", Codename: "Ironwood", Meaning: "ironwood", Vendor: "Quillon Pallet Systems",
			Cities:   []string{"Wexcombe", "Harrowgate Quay", "Ludmoor", "Saltney Reach", "Brindle Cross", "Tarnbury"},
			Streets:  []string{"Wharf Road", "Signal Row", "Cooperage Lane", "Bascule Street", "Lantern Walk", "Tidemill Close"},
			Products: []string{"Pallet Move 1T", "Reefer Container 20ft", "Last Mile Parcel", "Cross-Dock Handling", "Customs Brokerage", "Bonded Storage Week", "Heavy Lift Survey", "Rail Freight Slot", "Express Courier Box", "Cold Chain Audit", "Fleet Telematics Tag", "Dock Door Booking"},
			Depts:    []string{"Operations", "Dispatch", "Customer Service", "Finance", "People", "Engineering"}},
	}
}

// Person is a generated individual.
type Person struct {
	Name     synth.Name
	Email    string
	Phone    string
	Street   string
	City     string
	Postal   string
	DOB      synth.Date
	NatID    string
	Card     string
	Expiry   string
	IBAN     string
	Salary   int
	Bonus    int
	Dept     string
	Title    string
	EmpID    string
	HireDate string
}

func (t Tenant) address(r *synth.Rand) (street, city, postal string) {
	street = fmt.Sprintf("%d %s", r.Range(2, 240), synth.Pick(r, t.Streets))
	city = synth.Pick(r, t.Cities)
	if t.Region == "UK" {
		postal = fmt.Sprintf("%s%d %d%s", synth.Pick(r, []string{"QX", "ZB", "WN", "RV"}), r.Range(1, 19), r.Range(1, 9), r.Chars(2, synth.Upper))
	} else {
		postal = r.Digits(5)
	}
	return
}

func (t Tenant) person(r *synth.Rand, withNat bool) Person {
	n := synth.Intl(r)
	p := Person{Name: n, Email: synth.Email(r, n, t.Domain), Phone: synth.Phone(r, t.Region, r.Intn(4)), DOB: synth.BirthDate(r)}
	p.Street, p.City, p.Postal = t.address(r)
	if withNat {
		if t.NatID == "personal.gov_id.uk_nino" {
			p.NatID = synth.NINO(r)
		} else {
			p.NatID = synth.SSN(r)
		}
	}
	return p
}

func isoDate(d synth.Date) string { return fmt.Sprintf("%04d-%02d-%02d", d.Y, d.M, d.D) }

func (p Person) addressLine(t Tenant) string {
	if t.Region == "UK" {
		return fmt.Sprintf("%s, %s %s", p.Street, p.City, p.Postal)
	}
	return fmt.Sprintf("%s, %s, %s", p.Street, p.City, p.Postal)
}

// employees builds the staff roster shared by the database and the payroll
// exports, so lineage between the two estates is real.
func (t Tenant) employees(seed uint64) []Person {
	r := synth.New(seed, t.ID+"/employees")
	titles := []string{"Analyst", "Associate", "Coordinator", "Specialist", "Lead", "Manager", "Engineer", "Buyer"}
	out := make([]Person, 24)
	for i := range out {
		p := t.person(r, true)
		p.EmpID = fmt.Sprintf("E%05d", 10100+i*7+r.Intn(5))
		p.IBAN = synth.IBAN(r, t.IBANCC)
		p.Salary = r.Range(3200, 9800) * 1000
		p.Bonus = r.Range(0, 120) * 10000
		p.Dept = synth.Pick(r, t.Depts)
		p.Title = synth.Pick(r, titles)
		p.HireDate = fmt.Sprintf("%04d-%02d-%02d", r.Range(2009, 2024), r.Range(1, 12), r.Range(1, 28))
		p.Email = strings.Replace(p.Email, "@"+t.Domain, "@staff."+t.Domain, 1)
		out[i] = p
	}
	return out
}

// customers builds the customer list shared by the database and the exports.
// About a third carry a national identifier and most have a card on file.
func (t Tenant) customers(seed uint64) []Person {
	r := synth.New(seed, t.ID+"/customers")
	out := make([]Person, 120)
	for i := range out {
		p := t.person(r, r.Chance(3, 10))
		if r.Chance(17, 20) {
			p.Card = synth.PAN(r, synth.Pick(r, []string{"visa", "visa", "mastercard", "amex", "discover"}))
			p.Expiry = fmt.Sprintf("%02d/%02d", r.Range(1, 12), r.Range(26, 30))
		}
		out[i] = p
	}
	return out
}

func (t Tenant) vendorSlug() string { return strings.ReplaceAll(synth.Slug(t.Vendor), ".", "-") }

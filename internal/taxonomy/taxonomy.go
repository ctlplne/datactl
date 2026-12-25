// Package taxonomy defines datactl's built-in data classes and sensitivity
// tiers. Class IDs are stable public identifiers: policies, findings, evidence
// and external label mappings refer to them, so an ID is never renamed or
// reused. New classes are appended and old ones are deprecated in place.
package taxonomy

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Tier is a sensitivity level. Tiers are ordered: comparing two tiers tells a
// policy which data deserves the stricter treatment.
type Tier string

const (
	TierPublic       Tier = "public"
	TierInternal     Tier = "internal"
	TierConfidential Tier = "confidential"
	TierRestricted   Tier = "restricted"
)

var tierRank = map[Tier]int{TierPublic: 0, TierInternal: 1, TierConfidential: 2, TierRestricted: 3}

// Rank returns the order of the tier, or -1 when the tier is unknown.
func (t Tier) Rank() int {
	if r, ok := tierRank[t]; ok {
		return r
	}
	return -1
}

// Valid reports whether t is one of the defined tiers.
func (t Tier) Valid() bool { return t.Rank() >= 0 }

// AtLeast reports whether t is as sensitive as, or more sensitive than, min.
// An unknown tier is treated as restricted so that a typo never lowers care.
func (t Tier) AtLeast(min Tier) bool {
	tr, mr := t.Rank(), min.Rank()
	if tr < 0 {
		tr = tierRank[TierRestricted]
	}
	return tr >= mr
}

// MaxTier returns the more sensitive of the two tiers.
func MaxTier(a, b Tier) Tier {
	if a.Rank() >= b.Rank() {
		return a
	}
	return b
}

// Tiers lists every tier from least to most sensitive.
func Tiers() []Tier {
	return []Tier{TierPublic, TierInternal, TierConfidential, TierRestricted}
}

// Class describes one kind of data.
type Class struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Family      string   `json:"family"`
	Tier        Tier     `json:"tier"`
	Description string   `json:"description"`
	Programs    []string `json:"programs,omitempty"` // regulatory or customer programmes this class commonly matters to
}

// CustomPrefix is reserved for tenant-defined classes.
const CustomPrefix = "custom."

var idPattern = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z0-9][a-z0-9_]*){1,3}$`)

// ValidID reports whether id has the canonical dotted lower-case form.
func ValidID(id string) bool { return len(id) <= 96 && idPattern.MatchString(id) }

// Family returns the leading component of a class ID.
func Family(id string) string {
	f, _, _ := strings.Cut(id, ".")
	return f
}

// Within reports whether class id equals pattern or sits below it. The pattern
// "personal.gov_id" therefore covers "personal.gov_id.us_ssn", and "*" covers
// everything.
func Within(id, pattern string) bool {
	if pattern == "*" || id == pattern {
		return true
	}
	return strings.HasPrefix(id, strings.TrimSuffix(pattern, ".*")+".")
}

var builtin = []Class{
	// Personal data.
	{"personal.name", "Personal name", "personal", TierInternal, "A natural person's name.", []string{"GDPR", "CCPA"}},
	{"personal.email", "Email address", "personal", TierInternal, "An email address that identifies or contacts a person.", []string{"GDPR", "CCPA"}},
	{"personal.phone", "Phone number", "personal", TierInternal, "A telephone number in international or national form.", []string{"GDPR", "CCPA"}},
	{"personal.address", "Postal address", "personal", TierConfidential, "A street or postal address of a person.", []string{"GDPR", "CCPA"}},
	{"personal.dob", "Date of birth", "personal", TierConfidential, "A person's date of birth.", []string{"GDPR", "CCPA", "HIPAA"}},
	{"personal.age", "Age", "personal", TierInternal, "A person's stated age.", []string{"GDPR"}},
	{"personal.nationality", "Nationality or ethnicity", "personal", TierConfidential, "Nationality, citizenship or ethnic origin of a person.", []string{"GDPR"}},
	{"personal.religion", "Religious belief", "personal", TierRestricted, "Religious or philosophical belief of a person.", []string{"GDPR"}},
	{"personal.political", "Political opinion", "personal", TierRestricted, "Political opinion or affiliation of a person.", []string{"GDPR"}},
	{"personal.orientation", "Sex life or orientation", "personal", TierRestricted, "Sexual orientation or sex life of a person.", []string{"GDPR"}},
	{"personal.biometric", "Biometric identifier", "personal", TierRestricted, "Fingerprint, face or voice template used to identify a person.", []string{"GDPR", "CCPA", "BIPA"}},
	{"personal.geolocation", "Precise location", "personal", TierConfidential, "Coordinates or a location trail tied to a person or device.", []string{"GDPR", "CCPA"}},
	{"personal.ip_address", "IP address", "personal", TierInternal, "An IP address that may identify a person or device.", []string{"GDPR"}},
	{"personal.device_id", "Device identifier", "personal", TierInternal, "Advertising, IMEI, MAC or similar device identifier.", []string{"GDPR", "CCPA"}},
	{"personal.username", "Account name", "personal", TierInternal, "A login or handle that identifies a person.", []string{"GDPR"}},
	{"personal.identity_bundle", "Identifying combination", "personal", TierRestricted, "Fields that are ordinary alone and identify a person together, such as name with date of birth and postcode.", []string{"GDPR", "CCPA", "HIPAA"}},
	{"personal.gov_id.us_ssn", "US Social Security number", "personal", TierRestricted, "A US Social Security number.", []string{"CCPA", "HIPAA", "GLBA"}},
	{"personal.gov_id.us_itin", "US ITIN", "personal", TierRestricted, "A US individual taxpayer identification number.", []string{"CCPA", "GLBA"}},
	{"personal.gov_id.us_ein", "US employer identification number", "personal", TierInternal, "A US employer identification number.", nil},
	{"personal.gov_id.us_drivers_license", "US driver's licence", "personal", TierRestricted, "A US state driver's licence number found with licence context.", []string{"CCPA"}},
	{"personal.gov_id.passport", "Passport number", "personal", TierRestricted, "A passport number, including the ICAO 9303 machine readable zone.", []string{"GDPR", "CCPA"}},
	{"personal.gov_id.uk_nino", "UK National Insurance number", "personal", TierRestricted, "A UK National Insurance number.", []string{"UK GDPR"}},
	{"personal.gov_id.uk_nhs", "UK NHS number", "personal", TierRestricted, "A UK NHS number with a valid check digit.", []string{"UK GDPR"}},
	{"personal.gov_id.ca_sin", "Canadian SIN", "personal", TierRestricted, "A Canadian Social Insurance Number with a valid check digit.", []string{"PIPEDA"}},
	{"personal.gov_id.au_tfn", "Australian TFN", "personal", TierRestricted, "An Australian tax file number with a valid checksum.", []string{"Privacy Act 1988"}},
	{"personal.gov_id.au_medicare", "Australian Medicare number", "personal", TierRestricted, "An Australian Medicare card number with a valid checksum.", []string{"Privacy Act 1988"}},
	{"personal.gov_id.in_aadhaar", "Indian Aadhaar", "personal", TierRestricted, "An Aadhaar number with a valid Verhoeff check digit.", []string{"DPDP Act"}},
	{"personal.gov_id.in_pan", "Indian PAN", "personal", TierRestricted, "An Indian permanent account number.", []string{"DPDP Act"}},
	{"personal.gov_id.sg_nric", "Singapore NRIC or FIN", "personal", TierRestricted, "A Singapore NRIC or FIN with a valid checksum letter.", []string{"PDPA"}},
	{"personal.gov_id.br_cpf", "Brazilian CPF", "personal", TierRestricted, "A Brazilian CPF with valid check digits.", []string{"LGPD"}},
	{"personal.gov_id.br_cnpj", "Brazilian CNPJ", "personal", TierInternal, "A Brazilian company registration number with valid check digits.", nil},
	{"personal.gov_id.mx_curp", "Mexican CURP", "personal", TierRestricted, "A Mexican CURP with a valid check digit.", []string{"LFPDPPP"}},
	{"personal.gov_id.de_tax_id", "German tax ID", "personal", TierRestricted, "A German Steuer-ID with a valid check digit.", []string{"GDPR"}},
	{"personal.gov_id.fr_nir", "French NIR", "personal", TierRestricted, "A French social security number with a valid key.", []string{"GDPR"}},
	{"personal.gov_id.es_dni", "Spanish DNI or NIE", "personal", TierRestricted, "A Spanish DNI or NIE with a valid control letter.", []string{"GDPR"}},
	{"personal.gov_id.it_cf", "Italian codice fiscale", "personal", TierRestricted, "An Italian tax code with a valid control character.", []string{"GDPR"}},
	{"personal.gov_id.nl_bsn", "Dutch BSN", "personal", TierRestricted, "A Dutch citizen service number that passes the 11 test.", []string{"GDPR"}},
	{"personal.gov_id.pl_pesel", "Polish PESEL", "personal", TierRestricted, "A Polish PESEL with a valid check digit and birth date.", []string{"GDPR"}},
	{"personal.gov_id.se_personnummer", "Swedish personnummer", "personal", TierRestricted, "A Swedish personal identity number with a valid check digit.", []string{"GDPR"}},
	{"personal.gov_id.ch_ahv", "Swiss AHV number", "personal", TierRestricted, "A Swiss AHV number with a valid EAN-13 check digit.", []string{"FADP"}},
	{"personal.gov_id.za_id", "South African ID", "personal", TierRestricted, "A South African identity number with a valid check digit.", []string{"POPIA"}},
	{"personal.gov_id.jp_my_number", "Japanese My Number", "personal", TierRestricted, "A Japanese individual number with a valid check digit.", []string{"APPI"}},
	{"personal.gov_id.kr_rrn", "Korean RRN", "personal", TierRestricted, "A Korean resident registration number with a valid check digit.", []string{"PIPA"}},
	{"personal.gov_id.cn_resident_id", "Chinese resident ID", "personal", TierRestricted, "A Chinese resident identity number with a valid check character.", []string{"PIPL"}},

	// Payment and financial data.
	{"payment.pan", "Payment card number", "payment", TierRestricted, "A primary account number that passes the Luhn check and issuer range.", []string{"PCI DSS"}},
	{"payment.cvv", "Card verification value", "payment", TierRestricted, "A card verification value found next to card data.", []string{"PCI DSS"}},
	{"payment.expiry", "Card expiry date", "payment", TierConfidential, "A card expiry date found next to card data.", []string{"PCI DSS"}},
	{"payment.track_data", "Magnetic stripe data", "payment", TierRestricted, "Track 1 or track 2 magnetic stripe content.", []string{"PCI DSS"}},
	{"financial.iban", "IBAN", "financial", TierConfidential, "An international bank account number with a valid mod-97 check.", []string{"GDPR", "PSD2"}},
	{"financial.swift_bic", "SWIFT/BIC", "financial", TierInternal, "A bank identifier code.", nil},
	{"financial.us_routing", "US bank routing number", "financial", TierConfidential, "An ABA routing number with a valid checksum.", []string{"GLBA"}},
	{"financial.bank_account", "Bank account number", "financial", TierConfidential, "A domestic bank account number identified by its field or context.", []string{"GLBA", "GDPR"}},
	{"financial.crypto_wallet", "Cryptocurrency address", "financial", TierConfidential, "A cryptocurrency wallet address with a valid checksum.", nil},
	{"financial.transaction", "Transaction record", "financial", TierConfidential, "Customer transaction amounts linked to an account or person.", []string{"GLBA"}},

	// Health data.
	{"health.mrn", "Medical record number", "health", TierRestricted, "A medical record number identified by its field or context.", []string{"HIPAA"}},
	{"health.member_id", "Health plan member ID", "health", TierRestricted, "A health plan beneficiary identifier.", []string{"HIPAA"}},
	{"health.us_medicare_id", "US Medicare beneficiary ID", "health", TierRestricted, "A US Medicare beneficiary identifier.", []string{"HIPAA"}},
	{"health.us_npi", "US provider identifier", "health", TierInternal, "A US National Provider Identifier with a valid Luhn check.", nil},
	{"health.us_dea", "US DEA number", "health", TierConfidential, "A US DEA registration number with a valid checksum.", nil},
	{"health.icd10", "ICD-10 diagnosis code", "health", TierConfidential, "A diagnosis code found with clinical context.", []string{"HIPAA", "GDPR"}},
	{"health.condition", "Health condition", "health", TierRestricted, "Text that describes a person's diagnosis, treatment or medication.", []string{"HIPAA", "GDPR"}},

	// Employment data.
	{"employment.compensation", "Compensation", "employment", TierRestricted, "Salary, bonus or equity tied to a person or role.", []string{"GDPR"}},
	{"employment.performance", "Performance review", "employment", TierRestricted, "Performance rating, disciplinary or termination record.", []string{"GDPR"}},
	{"employment.employee_id", "Employee identifier", "employment", TierInternal, "An internal employee number.", []string{"GDPR"}},

	// Credentials and secrets.
	{"credential.private_key", "Private key", "credential", TierRestricted, "PEM, OpenSSH, PGP or PuTTY private key material.", []string{"SOC 2", "ISO 27001"}},
	{"credential.aws_access_key", "AWS access key", "credential", TierRestricted, "An AWS access key ID or its secret key.", []string{"SOC 2", "ISO 27001"}},
	{"credential.gcp_service_account", "Google service account key", "credential", TierRestricted, "A Google Cloud service account key file.", []string{"SOC 2", "ISO 27001"}},
	{"credential.azure_secret", "Azure secret", "credential", TierRestricted, "An Azure client secret, storage key or SAS token.", []string{"SOC 2", "ISO 27001"}},
	{"credential.github_token", "GitHub token", "credential", TierRestricted, "A GitHub personal, app or OAuth token.", []string{"SOC 2", "ISO 27001"}},
	{"credential.gitlab_token", "GitLab token", "credential", TierRestricted, "A GitLab access token.", []string{"SOC 2", "ISO 27001"}},
	{"credential.slack_token", "Slack token", "credential", TierRestricted, "A Slack token or incoming webhook URL.", []string{"SOC 2", "ISO 27001"}},
	{"credential.stripe_key", "Payment processor key", "credential", TierRestricted, "A live payment processor API key.", []string{"PCI DSS", "SOC 2"}},
	{"credential.ai_api_key", "AI provider key", "credential", TierRestricted, "An API key for a hosted AI model provider.", []string{"SOC 2", "ISO 27001"}},
	{"credential.jwt", "JSON Web Token", "credential", TierRestricted, "A signed JSON Web Token.", []string{"SOC 2", "ISO 27001"}},
	{"credential.password", "Password", "credential", TierRestricted, "A password in clear text or a password hash.", []string{"SOC 2", "ISO 27001"}},
	{"credential.connection_string", "Connection string", "credential", TierRestricted, "A database or service connection string that embeds a secret.", []string{"SOC 2", "ISO 27001"}},
	{"credential.generic_secret", "Generic API secret", "credential", TierRestricted, "A high-entropy value assigned to a secret-like name.", []string{"SOC 2", "ISO 27001"}},

	// Organisation confidential data.
	{"legal.privileged", "Privileged communication", "legal", TierRestricted, "Content marked or phrased as attorney-client privileged or work product.", nil},
	{"legal.contract", "Contract", "legal", TierConfidential, "Contract, statement of work or non-disclosure agreement text.", nil},
	{"business.financial_forecast", "Unreleased financial results", "business", TierRestricted, "Forecast or unreleased financial result.", []string{"Reg FD", "MAR"}},
	{"business.merger_acquisition", "Deal material", "business", TierRestricted, "Merger, acquisition or divestiture material.", []string{"MAR"}},
	{"business.confidential_marking", "Confidentiality marking", "business", TierConfidential, "Document carrying an explicit confidentiality marking.", nil},
	{"ip.source_code", "Source code", "ip", TierConfidential, "Source code in a recognised programming language.", nil},
	{"ip.research", "Research material", "ip", TierConfidential, "Unpublished research, formula or design description.", nil},
	{"ip.export_controlled", "Export controlled data", "ip", TierRestricted, "Content carrying ITAR, EAR or similar export control markings.", []string{"ITAR", "EAR"}},

	// Network and infrastructure detail.
	{"network.private_ip", "Private network address", "network", TierInternal, "An RFC 1918 or unique local address.", nil},
	{"network.internal_host", "Internal host name", "network", TierInternal, "A host name inside a private DNS zone.", nil},
	{"network.device_config", "Network device configuration", "network", TierConfidential, "Router, switch or firewall configuration.", nil},
}

var byID = func() map[string]Class {
	m := make(map[string]Class, len(builtin))
	for _, c := range builtin {
		if !ValidID(c.ID) {
			panic(fmt.Sprintf("taxonomy: invalid class id %q", c.ID))
		}
		if _, dup := m[c.ID]; dup {
			panic(fmt.Sprintf("taxonomy: duplicate class id %q", c.ID))
		}
		m[c.ID] = c
	}
	return m
}()

// Builtin returns a copy of every built-in class in a stable order.
func Builtin() []Class { return slices.Clone(builtin) }

// Lookup returns the built-in class with the given ID.
func Lookup(id string) (Class, bool) {
	c, ok := byID[id]
	return c, ok
}

// TierOf returns the tier for a class. Unknown classes, including tenant
// classes that the caller has not resolved, are treated as confidential.
func TierOf(id string) Tier {
	if c, ok := byID[id]; ok {
		return c.Tier
	}
	return TierConfidential
}

package detect

import "math"

// Confidence model.
//
// Every candidate starts from a class prior, the log-odds that a token with the
// right shape really is that class when nothing else is known. Evidence then
// adds or subtracts log-odds and the result goes through the logistic
// function. Log-odds make independent evidence additive, which keeps each
// weight explainable on its own: a weight of w multiplies the odds by e^w.
//
// The numbers are calibrated by reasoning about false-positive rates, not by
// fitting to a corpus:
//   - a check digit modulo m is passed by a random string with probability 1/m,
//     so passing it multiplies the odds by m (see checkWeight);
//   - a column name that names the class is rarely wrong, but headers such as
//     "id" or "number" are generic, so they weigh less.
const (
	// DefaultThreshold is the confidence at which a finding is normally reported.
	// The aggregation engine owns the real threshold; detectors use this value
	// only to decide which candidates are worth emitting.
	DefaultThreshold = 0.5

	// A column name that names the class outright ("ssn", "iban"): odds 25:1.
	wFieldStrong = 3.2
	// A column name that usually holds the class ("customer" for names).
	wFieldMedium = 2.4
	// A column name that only hints at the class ("number", "holder"): odds 4:1.
	wFieldWeak = 1.4
	// A column name for a kind of identifier that every country has ("tax_id").
	// It leaves open which one, so the value and its column have to tell.
	wFieldShared = 2.6
	// A context term within contextWindow bytes of the value ("SSN:", "card no."):
	// slightly weaker than a header because prose is looser than a schema.
	wContext = 2.4
	// A generic identity-document label ("ID number") that does not name the
	// class: many national IDs share it, so it weighs less than a named label.
	wContextGeneric = 2.6
	// A label that names a different identifier class than the one being judged.
	wOtherLabel = 2.8
	// A second distinct context hit adds a little: odds 1.6:1.
	wContextExtra = 0.5
	// A column name that belongs to a different identifier class, or a generic
	// numeric-id name such as order_id, count or version.
	wOtherField = 2.2
	wNegField   = 3.0
	// A class-specific negative field name such as company_name for names.
	wNegClassField = 3.0
	// Words such as "example" or "dummy" near the value, or in the column name.
	wTestContext = 1.6
	wTestField   = 2.2
	// A contrary context term near the value, for example "order number".
	wNegContext = 3.2
	// Issuer or range knowledge on top of a check digit.
	wIssuer = 1.1
	// Structure inside the value (date part valid, area code valid).
	wStructure = 1.2
	// A check digit that fails for a value that otherwise has the shape: typos
	// exist, but a failing value is far more likely to be something else.
	wChecksumFail = 5.0
	// Value is well formed but the structure is the only evidence.
	wFormat = 0.6
	// Value embedded in a longer alphanumeric run, which suggests a code.
	wGlued = 1.8
	// The value directly follows its label ("SSN: 123..."), not just somewhere near it.
	wLabelAdjacent = 1.0
	// A grouped number that is a window of a longer grouped number (the first
	// twelve digits of a sixteen-digit card, say): almost never an identifier.
	wSlice = 3.0
	// The value is the only thing on its line, as a lone number in a letter or a
	// list item is.
	wAlone = 1.6
	// Separators used consistently with the grouping this class uses.
	wGrouping = 0.9
)

// Caps. Without a check digit or a label, format alone is never enough to
// reach the default threshold; formats that identify themselves (an email
// address, a provider token with a fixed prefix) get a higher ceiling but
// never reach certainty, so a policy that blocks automatically still wants a
// label or a checksum.
const (
	capUnlabelled  = 0.45
	capSelfEvident = 0.80
	// A valid check digit without any label: a random string passes with
	// probability 1/m, but a column of order numbers still contains some.
	capChecksumOnly = 0.92
	capTokenFormat  = 0.97
	capMax          = 0.99
)

// Context window around a value, in bytes, in which context terms count.
const contextWindow = 60

// checkWeight returns the log-odds contributed by a check that a random value
// passes with probability 1/modulus.
func checkWeight(modulus float64) float64 { return math.Log(modulus) }

func logistic(x float64) float64 { return 1 / (1 + math.Exp(-x)) }

// Priors are log-odds for "has this shape and nothing else is known".
const (
	priorHighEntropyFormat = -0.5 // provider token with prefix and fixed length: shape alone is very specific
	priorDashedID          = -1.8 // ddd-dd-dddd and similar: specific shape, many look-alikes in part numbers
	priorBareDigits        = -3.5 // a bare digit run of the right length: thousands of look-alikes
	priorCodeShape         = -2.0 // letters+digits with fixed structure
	priorLabelled          = -2.5 // value form is loose; evidence must come from the label
	priorEmail             = 1.0
	priorDocument          = -3.0
)

# datactl-lab corpus

A labelled corpus for measuring precision and recall per class. It is
synthetic. It says how well a classifier separates the values and phrasings it
contains. It says nothing about how often any class occurs in real data.

```
datactl-lab corpus generate --out DIR --seed N --split dev|test [--per-class 80]
datactl-lab corpus describe DIR/corpus-dev.jsonl DIR/corpus-test.jsonl
```

`generate` writes `DIR/corpus-<split>.jsonl`. Output is byte-identical for the
same seed, per-class count and split.

## Record

One JSON object per line.

| field | meaning |
|---|---|
| `id` | stable record ID, the same in every run of one seed |
| `family` | `support_chat`, `email`, `hr_letter`, `invoice`, `log_file`, `config_file`, `csv_rows`, `json_records`, `contract`, `wiki_page` |
| `organisation` | the invented company the document belongs to (40 exist) |
| `language` | `en de fr es it pt nl ja zh hi`, or `und` for structured records whose values carry no language |
| `format` | `chat eml txt md log env yaml ini csv json` |
| `text` | the document, UTF-8 |
| `field` | for structured records, the column or key that holds the primary value |
| `spans` | `[{start, end, class}]`, byte offsets into the UTF-8 `text`, start inclusive and end exclusive |
| `negatives_for` | classes the text looks like but is not; none of them may be reported |
| `environment` | `production`, or `test` when the document says it is a test, staging or sandbox record |

How to score. A reported finding of class C counts as a true positive when it
overlaps a span of class C, a false positive when it overlaps no span of C and
the record lists C in `negatives_for` (a strict run may also count any other
unlabelled finding), and a missed span is a false negative. Spans for every
class the generator can produce are exhaustive within a record: if the
generator wrote a name, an email, a card number, it labelled it.

## What is in it

Every class in the built-in taxonomy has a generator (a test fails if one is
missing). Identifiers carry computed check digits: Luhn, Verhoeff, mod 11 and
mod 97, ISO 7064, ICAO 9303 check digits, base58check and bech32. They are
verified in tests by validators written separately from the generators
(`lab/dataset/synth/verify`), including known published vectors. Positives use
many surface forms: separators (space, hyphen, dot, slash, none), national and
international phone layouts, ten date layouts, five frame sentences per
language, native and generic labels, and values with and without a label for
formats that stand on their own.

Languages: English, German, French, Spanish, Italian, Portuguese, Dutch,
Japanese, Chinese and Hindi, with names, addresses, dates, amounts, labels and
sentences written for each. Sensitive categories (health, religion, political
opinion, orientation, nationality, performance, privileged, deal material,
forecasts, research, export control, biometrics, transactions, contract
clauses, confidentiality markings) are sentences; their span covers the whole
sentence and the invented person's name inside is also labelled
`personal.name`. Likewise names inside a MRZ line or track 1 data, and the
name and date of birth inside an `identity_bundle`.

Credentials are assembled at run time from random characters; no secret-shaped
literal exists in the repository. `credential.stripe_key` positives are live
shaped keys; a `sk_test_` key is a hard negative for it and appears only in
`environment: test` records.

Hard negatives, each in all languages and several families: order numbers,
tracking numbers, ISBN-13, version strings shaped like IP addresses, UUIDs,
hashes, dates, depot coordinates, phone extensions, email-shaped package and
image names, place and product names, public-health or public-service sentences
that mention a topic without describing a person, values that fail their check
digit next to the right label, and values that pass their check by chance next
to a serial, SKU or reference label (a Luhn valid number with an issuer prefix
nobody uses for cards).

## Splits

The unit of splitting is the organisation: each of the 40 organisations is in
exactly one split (70 percent dev, 30 percent test, ranked by a seeded hash),
so no `(family, organisation)` pair, no organisation specific vocabulary and no
near-duplicate crosses the line. Every record's text is also unique across the
whole corpus. Tests check all of this.

`dev` is for anyone and can be used to build and tune. `test` is for final
measurement only. Both are generated from the same seed, so the separation is
by convention, not secrecy: do not tune against `test`, and when you do
measure, record the seed and commit.

## Biases and what this is not

- It is not evidence about real-world base rates. Every class has about the
  same number of records, and a real estate holds mostly data with none of
  these classes. Precision measured here is far higher than precision on real
  data would be, because real data has far more negatives than this corpus
  holds. Use it to compare versions, find confusions and set regression gates,
  not to forecast alert volume.
- Documents are short and clean. Real documents are longer, noisier and carry
  OCR damage, wrong encodings and truncation. Layout templates are shared
  between splits, so the test split measures new organisations and values, not
  new layouts.
- A label inside prose is always present in one of five frames in the
  language; real writing varies more. Translations are short and
  plain, written by the lab authors, not by native-speaker review. The
  non-English sentences deserve a native review before they are used for any
  claim about a language.
- Names come from short lists of common given names and surnames from several
  regions, combined at random. Name diversity is far lower than reality and a
  classifier can learn the lists.
- Check digit classes with a context requirement (a bank account number, a
  passport number without a machine readable zone, a driver's licence) are
  labelled by context. A value of the same shape with a different label is a
  hard negative only where the corpus says so.
- `personal.name`, `personal.email` and `legal.contract` are over-represented
  because documents of some families (an email header, a bill-to line, a
  contract) carry them as companions of the primary value. Per class counts
  from `describe` therefore include companions. The `contract` family always
  carries one labelled `legal.contract` paragraph.
- `negatives_for` is not complete: classes with no obvious lookalike (for
  example `personal.address`, `ip.source_code`) have no dedicated negatives.
- Test and staging values: `environment: test` records use documented test
  card numbers and staging style markers, and still carry their spans, except
  the Stripe test key case above.
- Names, companies and addresses are invented. Any resemblance to a real
  person or place is chance. Phone numbers come from ranges reserved for
  fiction; IP addresses come from documentation blocks or RFC 1918.

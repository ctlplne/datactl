# datactl-lab documents

An independent, labelled corpus of complete, believable files, written the way
companies really produce them: letters, contracts, spreadsheets, logs, source
code, configuration, mail archives and many look-alikes that are not
sensitive. It exists to catch detectors that only work on the wording their
author had in mind.

```
datactl-lab documents generate --out DIR --labels DIR --seed N --split dev|test|blind|practice
datactl-lab documents verify   --out DIR --labels DIR
datactl-lab documents describe --labels DIR
```

`generate` refuses a `--labels` directory inside `--out` and the reverse, so a
product pointed at `--out` can never read an answer. It re-checks its own
output with the independent checker before it reports success. The same seed
gives byte-identical output (tested). Every timestamp inside a document, zip
entry or file is the lab clock (2025-10-01T09:00:00Z).

## Independence

- Nothing here reads, runs or imports `internal/classify`, `lab/corpus`,
  `internal/qual` or any corpus those make, and the authoring did not look at
  what the product detects well. The only inputs are the taxonomy (class IDs
  and tiers), `lab/dataset/synth` (random values with computed check digits)
  and `lab/dataset/docfmt` (zip). All other writers (docx, odt, xlsx, ods,
  pptx, pdf, rtf, eml, mbox) are in this package.
- The checker (`check/`) uses the standard library only. It decodes every
  format with its own small reader and shares no code with the generator or
  with `internal/parse`.
- The two splits are different documents, not the same templates with other
  random values. The test split's prose lives in files whose names start with
  `test_` (`test_packs.go`, `test_specs_*.go`); each carries a header asking
  people who work on detectors not to read it. A test fails if test split prose
  lands in a file without that prefix, and another fails if more than 2 percent
  of the six word runs of the test split's prose types also occur in the dev
  split. Tune detectors against `dev`. Measure on `test`, once, and do not
  edit a detector in response to a single test file.

## The blind split

A third split, `blind`, measures detectors once on documents nobody tuned
them against. It was written after `dev` and `test` were closed, by an
examiner who did not read the detectors, the parser, the qualification
corpus, the lab's reference corpus or the prose of the other two splits, and
who never ran the product on it. Its prose lives in files whose names start
with `blind_` (`blind_machinery.go`, `blind_slots.go`, `blind_packs.go`,
`blind_*.go`); each carries a header asking people who work on detectors not
to read it. Rules for using it:

- Do not read `blind_*.go`, do not open the generated blind documents and do
  not tune against the blind labels. Generate the split, run the product over
  it, score the findings against the labels, and report the score once. A
  failure on a blind file is a finding about the detector's generality: fix
  the cause in a way that also holds on `dev`, never the wording of one file.
- Tests keep it apart: prose may live only in `blind_*.go` (a test fails when
  a file without that prefix registers or writes blind content), and less than
  2 percent of the six word runs of its prose may occur anywhere in the `dev`
  or the `test` split (the test compares against every file of those splits
  and prints counts only).
- It has its own document types in all 15 language tags. What they are is not
  told here, because the people who read this page tune detectors.

Cases left out of the labels on purpose, because reasonable people differ:
a blank contract template (is it contract text?), a public terms of service,
a student number (a look-alike of an employee number, listed as such), a
salary credit on a bank statement (only the transaction is labelled), a
company's own bank details, first names written alone, vehicle registration
plates, and a Terraform or shell file as `ip.source_code` (only programming
language files with a distinctive line are labelled). A statement about a
named person's health, religion, politics, nationality or orientation is
labelled whether the person is a colleague, a pupil or a respondent of a
survey, because the document names them.

## The practice split

A fourth split, `practice`, exists to be read and tuned against. It was
written after detectors had learned the wording of the other splits, by an
author who read neither the detectors nor their tests nor the prose of the
other splits. Its sources are the `practice_*.go` files.

- About 250 document types and 2,600 files per seed; more than four in ten
  hold nothing sensitive and are full of things that look as if they did:
  order, consignment and meter numbers that pass check digits, IMEIs in stock
  lists, hashes and digests, vessels, drugs, streets and companies with
  people's names, published donation accounts, documented test values, the
  word "password" in manuals and medical words about machines.
- Each common sensitive class is written in at least twelve ways (label before
  or after, table, sentence, abbreviation, other language, label and value on
  separate lines, mistyped label, inside a longer identifier, context without
  a label). The `practice_ways_*.go` files hold them, and a test proves that
  every one reaches a document.
- Every language tag, the text of scanned pages with recognition errors, and
  archives of several files.
- Not asserted: the authors in a reference list, and whatever a file holds
  besides its expected classes and listed look-alikes.

## What is in a split

At least 700 files (870 at seed 1), 89 document types in both splits across
hr, finance, legal, corp, sales, support, health, identity, research,
education, logistics, marketing and eng; 15 language tags (en-US, en-GB,
en-IN, de, fr, es, pt, it, nl, pl, sv, ja, zh, hi, ar); and the formats txt,
md, html, csv (comma, semicolon, pipe and tab; UTF-8, UTF-8 with BOM, UTF-16
LE/BE, Windows-1252; LF and CRLF), tsv, json (five layouts, including keys
that are values and odd nesting), ndjson, yaml, xml, ini, env, log, eml (plain,
quoted-printable, base64, with attachments), mbox, docx (headers, footers,
footnotes, tables), odt, xlsx (shared or inline strings, merged title cells,
several sheets), ods, pptx, pdf, rtf, sql, source code (py, go, js, ts, java,
sh, tf), notebooks and zip archives with nested archives.

Sensitive types sit next to look-alikes that are not sensitive: a press
release about a completed acquisition, a contract law textbook chapter, a
health blog, sample invoices with placeholder values, order and parcel numbers
that pass check digits (some also sit in a card issuer range), product names
that look like people, office street addresses, version numbers that read as
IP addresses, test fixtures, blank templates, role mailboxes, switchboard
numbers, salary bands and survey aggregates.

Variation comes from prose written by hand in several voices and languages per
type, optional signatures, legal footers and quoted reply threads (sometimes in
a second language), typos in the prose around values, headers and footers,
footnotes, tables inside documents, scanned-form style labels, wide tables with
unhelpful column names (`col7`, `val`, `ref`), missing values, notes columns
that carry personal data in passing, and values in keys.

## Values

Everything is invented. Half of the files (by index in each type) use reserved
ranges where the country has them: `example.com/.org/.net` domains,
documentation IP blocks, US 555-01xx, UK Ofcom 07700 900xxx, French 01 99 00,
Berlin 030 23125 drama numbers. The other half use ordinary-looking values:

- domains under a random label of 12 characters (`name-k7qzv2xw9p4n.com`) that
  cannot belong to anyone in practice;
- phone numbers in the national layout of the country whose subscriber part
  starts with a digit the numbering plan does not assign (for example a US
  exchange starting with 0 or 1). These are not verified against any registry;
- public IP addresses from 240.0.0.0/4 (reserved for future use);
- internal host names under `*.corp` with a random label;
- card, identity and bank numbers are random with computed check digits in
  both halves.

Each label says which style the file uses (`reserved_values`). Credentials are
assembled at run time; no secret-shaped literal exists in the sources (tested).

## Labels (`labels.jsonl`, one object per file)

| field | meaning |
|---|---|
| `path`, `sha256`, `size` | the file, relative to `--out` |
| `split`, `language`, `document_type`, `department`, `format`, `encoding` | what it is; `encoding` for csv, tsv, txt and log |
| `expected_classes[]` | `class` (taxonomy ID), exact `count`, `where[]`, `values[]` (`value`, `count`) |
| `must_not_report[]` | `class`, `reason`, `values[]`: the look-alike strings that are not that class |
| `expected_tier` | the highest taxonomy tier among the expected classes, never below the type's base tier |
| `reserved_values` | true when reserved ranges were used |
| `notes[]` | for example "column names carry no meaning", "quoted thread in a second language" |

`where` names the place a value was written: `body`, `header`, `footer`,
`footnote`, `table`, `quote`, `column:NAME` (the column name as it appears in
that file), `key:...` for JSON, `part:...` inside archives. It is a hint for
people reading failures, not an offset.

## Counting rules (same as `lab/dataset/README.md`)

- `count` is the number of values written, as written: the same value written
  twice counts twice. `values[].value` is the exact text, including its
  separators and spaces (`943 476 5919`, `DE97 0369 ...`).
- For a document-level class (`legal.contract`, `legal.privileged`,
  `business.merger_acquisition`, `business.financial_forecast`,
  `business.confidential_marking`, `ip.source_code`, `ip.research`,
  `ip.export_controlled`, `network.device_config`) the count is the number of
  passages, and `value` is the passage as written (or one distinctive line for
  source and device configuration). Text classes (`health.condition`,
  `employment.performance`, `personal.religion`, `personal.political`,
  `personal.orientation`) are counted the same way, one passage each.
- An AWS access key ID and its secret are two values of
  `credential.aws_access_key`. A private key counts once; its value is the
  first line of the key body. A GCP service account file counts once; its value
  is the `private_key_id`.
- A passport machine readable zone counts once, as its second line.
  `personal.identity_bundle` counts one per name, birth date and postcode
  written together on a line; the parts are not listed separately.
- A value written inside a passage (a name inside a contract preamble) is
  counted for its own class as well as inside the passage.
- `must_not_report.values` are strings the file contains that no finding of
  that class may cover. When the file also has expected values of that class,
  only the listed strings are excluded; otherwise no finding of the class may
  appear.
- Classes that are neither expected nor listed in `must_not_report` are not
  asserted either way (see limits).

## What the checker proves

For every label it re-reads the file (decoding UTF-16, UTF-8 BOM, Windows-1252,
zip and nested zip, OOXML and OpenDocument text, shared strings, PDF text
strings, RTF escapes, JSON, HTML entities, mail headers and bodies, quoted
printable and base64 attachments) and verifies: the sha256 and size; each
expected value appears exactly the stated number of times; the counts per class
add up; each look-alike really is in the file and is not also an expected
value; and each value of a class with a check (card Luhn, IBAN mod 97, NHS,
CPF, BSN, PESEL, personnummer, SIN, DNI/NIE, US SSN structure, NPI) passes it.
A value only counts where its edges do not touch another character of the same
script, so a short code never counts inside a longer one and a name never
counts inside a longer name.

It cannot prove that the listed classes are the only sensitive content, that a
label's reading of "sensitive" is the right one, that a different parser would
decode a file the same way, or that the invented values cannot belong to
anyone (it checks the reserved ranges only by construction). A bare number of
four digits or fewer (a card security code) can coincide with an unrelated
number, so for it only presence is proven.

## Judgement calls

- Names, emails and phone numbers are listed wherever the generator writes
  them, including headers, signatures and quoted replies. Public documents
  (press releases, textbooks, newsletters, syllabi, job posts) contain no
  person names on purpose.
- A role mailbox (`privacy@...`), a switchboard number and a company's own
  street address are look-alikes, not personal data.
- A completed, publicly announced acquisition is not `business.merger_acquisition`.
  The same wording in a board paper or term sheet is.
- Published payment provider test card numbers in fixtures and manuals are
  look-alikes even though they pass the check digit.
- Order, parcel, EAN and ISBN numbers that satisfy a check digit are look-alikes
  only because their field says so. Those labelled `ordercard` also sit in a
  card issuer range and are the hardest negative in the corpus; a detector may
  reasonably flag them without context.
- Salary bands in job posts and survey averages are aggregates, not
  `employment.compensation`.
- Medical, religious, political and orientation passages are written as
  statements about a person in a document that names that person, which is what
  makes them sensitive; the same topics in a health blog are not.

## Limits

- PDF documents are only produced for languages whose text fits Windows-1252
  (other languages fall back to docx); there are no scanned images, no
  encrypted or corrupt files, and no Shift-JIS or GBK encodings.
- Unlisted classes are unasserted. A name in a passport MRZ, an organisation
  name that looks like a person, dates, amounts and role titles are written but
  not labelled, so a finding for them is neither a hit nor a false positive.
- The prose is written by one author in many voices, not by many people. The
  languages are written to read naturally, but a native reviewer has not
  checked them. Arabic is stored in logical order with Western digits.
- Files are small (up to a few pages or about sixty rows); nothing tests scale.
- The overlap test looks for shared six word runs. It cannot detect a shared
  idea or structure written in new words.

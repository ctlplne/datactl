# `datactl scan`: states, exit codes and JSON output

`datactl scan PATH...` classifies the files under each path on this computer, without a server. It prints classes, counts and places, never a value from a file. It does not follow links and does not look into `.git`.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | The scan ran. |
| 1 | The scan could not run, for example because a path named on the command line cannot be opened or the level is unknown. |
| 2 | The command line was wrong. |
| 3 | With `--fail-on LEVEL`: at least one file reached the level. A file that was not read completely has the level `unknown`, which counts as reaching any level. |

## Read states of a file

`complete` and `empty` mean that the whole file was looked at. `partial`, `encrypted`, `corrupt` and `unsupported` mean that it was not; such a file is never reported as clean. A file that cannot be opened, or that is not a regular file, is listed with the reason `unreadable`. See [what datactl can read](file-formats.md).

## States of a finding

| `state` | Meaning | Raises the level of the file |
|---|---|---|
| `unknown` | Nothing says the value is anything but live | Yes |
| `production` | The values are live data | Yes |
| `test` | Published test values, sample words or test fixtures | No further than `internal` |
| `masked` | Partly hidden values | No further than `internal` |
| `tokenized` | Stand-ins from a known token format | No further than `internal` |
| `anonymized` | The text says identifiers were removed | No further than `internal` |
| `unattributed` | A contact point that the text gives to an organisation, or that nothing ties to a person | No further than `internal` |

A finding of state `unattributed` says why in `contrary`: a signal of kind `organisation` (the text gives the value to a business, a place or a role mailbox) or `untied` (nothing in the text ties it to anybody). Ten or more different untied values of one class in one file are reported as ordinary findings instead, with a signal of kind `bulk`: a list of many numbers or addresses is a list of people's until something says otherwise.

## JSON output

`--json` prints one JSON object per file, one per line. The form is named in `schema`; fields are only ever added to it.

| Field | Type | Meaning |
|---|---|---|
| `schema` | string | `datactl.scan/1` |
| `path` | string | The file, as found under the path given |
| `status` | string | Read state |
| `reasons` | array | Why a file was not read completely: `code`, `where`, `detail` |
| `media_type` | string | Recognised format |
| `tier` | string | `public`, `internal`, `confidential`, `restricted` or `unknown` |
| `findings` | array | One entry per class and field, with `class`, `tier`, `field`, `confidence`, `occurrences`, `distinct`, `state`, `signals`, `contrary`, `untied` and places |
| `unattributed` | number | Values in the findings of state `unattributed` |

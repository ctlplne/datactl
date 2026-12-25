# Dependencies

Runtime dependencies of the product binaries. Each entry states why the standard library is not enough. Development-only tools are listed separately. Versions are pinned in `go.mod` and `web/package-lock.json`.

## Go

| Module | Licence | Used for |
|---|---|---|
| `go.yaml.in/yaml/v3` | MIT and Apache-2.0 | Policy documents, configuration and ledgers. The standard library has no YAML parser. |

## Console

| Package | Licence | Used for |
|---|---|---|

## Development and test only

| Tool or module | Licence | Used for |
|---|---|---|

# Dependencies

Runtime dependencies of the product binaries. Each entry states why the standard library is not enough. Development-only tools are listed separately. Versions are pinned in `go.mod` and `web/package-lock.json`.

## Go

| Module | Licence | Used for |
|---|---|---|
| `github.com/jackc/pgx/v5` | MIT | PostgreSQL driver and pool, also used by the PostgreSQL connector. The standard library has no driver. |
| `go.yaml.in/yaml/v3` | MIT and Apache-2.0 | Policy documents, configuration and ledgers. The standard library has no YAML parser. |

## Console

| Package | Licence | Used for |
|---|---|---|

## Development and test only

| Tool or module | Licence | Used for |
|---|---|---|
| `github.com/modelcontextprotocol/go-sdk` | MIT and Apache-2.0 | `internal/mcp/conformance` only: the official Model Context Protocol SDK, used as an independent client and server to prove `internal/mcp`. No product package imports it. Its transitive modules (`google/jsonschema-go`, `golang.org/x/oauth2`, `segmentio/encoding`, `yosida95/uritemplate`) are permissive and test-only. |

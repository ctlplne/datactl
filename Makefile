GO ?= go
# The linter that CI runs; .github/workflows/ci.yml names the same version, and
# a test keeps the two equal. Another version finds other things.
GOLANGCI_VERSION := v2.16.0
GOLANGCI ?= $(CURDIR)/bin/tools/golangci-lint
# golangci-lint must not be older than the Go release it analyses with.
LINT_TOOLCHAIN ?= go1.26.12
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT ?= $(shell git rev-parse HEAD 2>/dev/null || echo unknown)
LDFLAGS := -s -w -X github.com/ctlplne/datactl/internal/version.Version=$(VERSION) -X github.com/ctlplne/datactl/internal/version.Commit=$(COMMIT)

.PHONY: all build test race trial lint lint-tool fmt vet check console console-test console-e2e ledgers vuln secrets test-connectors test-object-stores fuzz-connectors test-directories test-sign-on test-channels test-sdk dist dist-test dist-clean help

all: build

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*?## "}{printf "  %-14s %s\n",$$1,$$2}'

build: ## Build the product, verifier and lab binaries into bin/
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o bin/ ./cmd/...

test: ## Run all Go tests
	$(GO) test ./...

test-connectors: ## Run the connector tests against real MySQL, MariaDB, MongoDB, Valkey, OpenSearch and Kafka servers (Docker with local images, or DATACTL_TEST_MYSQL_DSN, DATACTL_TEST_MARIADB_DSN)
	$(GO) test -tags connectors -race -count=1 -timeout 90m -p 1 ./internal/connector/mysql ./internal/connector/mongodb ./internal/connector/redis ./internal/connector/opensearch ./internal/connector/kafka ./internal/connector/connectortest/...
	$(MAKE) test-object-stores

test-object-stores: ## Run the Azure Blob and Google Cloud Storage tests against Azurite and fake-gcs-server containers, one at a time (images pinned by digest and already pulled)
	$(GO) test -tags connectors -race -count=1 -timeout 30m -p 1 ./internal/connector/azureblob ./internal/connector/gcs

fuzz-connectors: ## Fuzz the parsers of provider answers of the cloud object store connectors for a short time
	$(GO) test -run '^$$' -fuzz FuzzParseACL -fuzztime 10s ./internal/connector/azureblob
	$(GO) test -run '^$$' -fuzz FuzzDecodeBlobList -fuzztime 10s ./internal/connector/azureblob
	$(GO) test -run '^$$' -fuzz FuzzParseSASAndPaths -fuzztime 10s ./internal/connector/azureblob
	$(GO) test -run '^$$' -fuzz FuzzDecodeListings -fuzztime 10s ./internal/connector/gcs
	$(GO) test -run '^$$' -fuzz FuzzParseToken -fuzztime 10s ./internal/connector/cloudhttp

test-directories: ## Run the directory tests against real OpenLDAP and Samba containers (Docker on amd64 with local images)
	$(GO) test -tags connectors -count=1 -timeout 40m ./internal/connector/ldap

test-sign-on: ## Run the single sign-on tests against a real Keycloak container (Docker with the pinned image)
	$(GO) test -tags connectors -count=1 -timeout 30m -run Keycloak ./internal/identity

test-channels: ## Run the web proxy and mail tests against a real Squid and a real Postfix (Docker; builds one image from Debian packages)
	$(GO) test -tags channels -count=1 -timeout 30m ./lab/channels

test-sdk: ## Test the client libraries for Go and TypeScript (Node.js 22 or newer)
	cd sdk/go && $(GO) vet ./... && $(GO) test -count=1 ./...
	npm --prefix sdk/typescript test

race: ## Run Go tests with the race detector; "make dist-test" covers the release builder, which compresses whole releases
	$(GO) test -race -count=1 -timeout 20m $$($(GO) list ./... | grep -v '^github.com/ctlplne/datactl/packaging')

PGBIN ?= $(patsubst %/,%,$(dir $(shell command -v initdb 2>/dev/null)))
ifndef TRIAL_DIR
TRIAL_DIR := $(CURDIR)/bin/trial-$(shell date +%Y%m%d-%H%M%S)
endif

trial: ## Take an installation from its first start to its removal in the lab's company (needs minio and mc on PATH, and PostgreSQL there or in PGBIN; about five minutes)
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o "$(TRIAL_DIR)/bin/" ./cmd/datactl ./cmd/datactl-verify ./cmd/datactl-lab
	"$(TRIAL_DIR)/bin/datactl-lab" trial run --scenario walkthrough --product "$(TRIAL_DIR)/bin/datactl" --postgres-bin "$(PGBIN)" --work "$(TRIAL_DIR)/run" --out "$(TRIAL_DIR)/out"

fmt: ## Fail when any Go file needs formatting
	@out="$$(gofmt -l $$(git ls-files '*.go'))"; if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

vet:
	$(GO) vet ./...

lint-tool:
	@if ! "$(GOLANGCI)" version 2>/dev/null | grep -qF " $(GOLANGCI_VERSION:v%=%) "; then \
	  echo "installing golangci-lint $(GOLANGCI_VERSION) into $(dir $(GOLANGCI))"; \
	  GOBIN="$(abspath $(dir $(GOLANGCI)))" $(GO) install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_VERSION); fi

lint: fmt vet lint-tool ## Run formatting, vet and golangci-lint, also for Linux
	GOTOOLCHAIN=$(LINT_TOOLCHAIN) "$(GOLANGCI)" run --allow-parallel-runners --build-tags connectors ./...
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 GOTOOLCHAIN=$(LINT_TOOLCHAIN) "$(GOLANGCI)" run --allow-parallel-runners --build-tags connectors ./...

ledgers: ## Validate the qualification ledgers
	$(GO) run ./cmd/datactl-qual check

vuln: ## Check dependencies for known vulnerabilities
	govulncheck ./...

console: ## Build the web console into internal/webui/dist, where the binary embeds it
	cd web && npm ci && npm run build

console-test: ## Type check, lint and unit test the console
	cd web && npm run check

console-e2e: ## Run the browser tests against the real binary (needs initdb on PATH or E2E_POSTGRES_BIN)
	cd web && npm run e2e

secrets: ## Look for credentials in the history of this branch, as CI does
	$(GO) run github.com/zricethezav/gitleaks/v8@v8.30.1 git --redact --no-banner --log-opts=HEAD .

# The release rehearsal. Everything is built locally and signed with a throwaway
# key; nothing is published. SOURCE_DATE_EPOCH defaults to the commit time so that
# a second build gives the same bytes. See docs/operators/install.md.
DIST_VERSION ?= 0.0.0-rehearsal.$(shell git rev-parse --short=9 HEAD 2>/dev/null || echo local)
DIST_OFFLINE_EXTRA ?=

dist: ## Build archives, deb, rpm, images, chart, SBOM, signed manifest and offline bundle into dist/<version>
	@test -f internal/webui/dist/index.html || $(MAKE) console
	$(GO) run ./packaging/cmd/datactl-dist build --version '$(DIST_VERSION)' $(if $(DIST_OFFLINE_EXTRA),--offline-extra '$(DIST_OFFLINE_EXTRA)')

dist-test: ## Test the release builder, the chart and the installer script; does not build the product
	$(GO) test -count=1 -timeout 30m ./packaging/... ./cmd/datactl-verify-release
	shellcheck -s sh packaging/files/install/install.sh packaging/files/scripts/deb/* packaging/files/scripts/rpm/* packaging/tests/*.sh

dist-clean: ## Remove the release directory and the packager's scratch files
	rm -rf dist build/work

check: lint test ledgers secrets ## The pre-push gate

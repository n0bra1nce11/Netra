# Every test target passes -count=1: a cached result is not a verification.
GO        ?= go
VERSION   := $(shell sed -n 's/^const Version = "\(.*\)"/\1/p' internal/version/version.go)
VULNCHECK := golang.org/x/vuln/cmd/govulncheck@v1.11.0
PKGS      := ./...

# The lab: real kernel networking in unprivileged, isolated namespaces.
lab:
	scripts/lab.sh $(GO) test -count=1 -v ./internal/lab

.PHONY: lab build test race vet fmt-check check web web-check e2e fuzz bench release smoke vuln licenses clean

build:
	CGO_ENABLED=0 $(GO) build -trimpath -o bin/netra ./cmd/netra

test:
	$(GO) test -count=1 $(PKGS)

race:
	CGO_ENABLED=1 $(GO) test -race -count=1 $(PKGS)

vet:
	$(GO) vet $(PKGS)

fmt-check:
	@test -z "$$(gofmt -l cmd internal)" || { gofmt -l cmd internal; echo "run gofmt -w"; exit 1; }

vuln:
	$(GO) run $(VULNCHECK) $(PKGS)

web/node_modules: web/package.json web/package-lock.json
	cd web && npm ci --ignore-scripts --no-fund --no-audit
	@touch $@

# The dashboard is built into the program: run this before build.
web: web/node_modules
	cd web && npm run build
	find internal/webui/dist -mindepth 1 ! -name README -delete
	cp -R web/dist/. internal/webui/dist/

web-check: web/node_modules
	cd web && npm run check && npm audit --audit-level=high

# The released program and a real browser, in the lab. NETRA_SHOTS=<directory>
# also saves pictures of every page.
e2e: web build
	scripts/lab.sh npm --prefix web run e2e

bench: web build
	scripts/bench.sh

# FUZZTIME applies to each target.
FUZZTIME ?= 60s
fuzz:
	scripts/fuzz.sh $(FUZZTIME)

# Later milestones fill these in. Until then they fail rather than pretend.
release smoke licenses:
	@echo "target '$@' is not implemented yet" >&2; exit 1

check: fmt-check vet test race lab web-check e2e

clean:
	rm -rf bin dist

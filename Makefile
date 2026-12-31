.PHONY: all build build-web build-go test test-web test-race test-integration lint docker-build helm-lint dev-up dev-down clean

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo "none")
DATE    ?= $(shell date -u +"%Y-%m-%dT%H:%M:%SZ")
LDFLAGS := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.buildDate=$(DATE)

all: build

build-web:
	cd web && npm ci && npm run lint && npm run typecheck && npm test && npm run build

build-go:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/ldapforge ./cmd/ldapforge

build: build-web build-go

test:
	go test -v ./...

test-web:
	cd web && npm test

test-race:
	go test -race -cover ./...

test-integration:
	go test -tags=integration -v -timeout=5m ./internal/directory/sambaad/... ./internal/directory/openldap/...

docker-build:
	docker build --build-arg PRG_VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) --build-arg BUILD_DATE=$(DATE) -t timophey73/ldapforge:$(VERSION) .

helm-lint:
	helm lint deploy/helm/ldapforge
	helm template ldapforge deploy/helm/ldapforge > /dev/null

dev-up:
	docker compose -f deploy/dev/docker-compose.yml up -d --build

dev-down:
	docker compose -f deploy/dev/docker-compose.yml down -v

clean:
	rm -rf bin/ web/dist/

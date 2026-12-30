# syntax=docker/dockerfile:1.7

# Stage 1: Build React/TypeScript SPA natively on build host (zero QEMU overhead for arm64)
FROM --platform=$BUILDPLATFORM node:22-alpine AS web-builder
WORKDIR /src/web
COPY web/package.json web/package-lock.json* ./
RUN if [ -f package-lock.json ]; then npm ci; else npm install; fi
COPY web/ ./
RUN npm run typecheck && npm run build

# Stage 2: Cross-compile static Go binary with embedded SPA
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine3.24 AS go-builder
WORKDIR /src

ARG TARGETOS=linux
ARG TARGETARCH=amd64
ARG CI_COMMIT_TAG=""
ARG PRG_VERSION="0.1.1"
ARG CI_PIPELINE_NUMBER=""
ARG COMMIT="none"
ARG BUILD_DATE="unknown"

COPY go.mod go.sum ./
RUN go mod download

COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY web/embed.go ./web/embed.go
COPY --from=web-builder /src/web/dist ./web/dist

RUN if [ -n "$CI_COMMIT_TAG" ]; then \
        PKG_VERSION="${CI_COMMIT_TAG#v}"; \
    elif [ -n "$CI_PIPELINE_NUMBER" ]; then \
        PKG_VERSION="${PRG_VERSION}.${CI_PIPELINE_NUMBER}"; \
    else \
        PKG_VERSION="${PRG_VERSION}"; \
    fi \
    && CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build \
        -trimpath \
        -ldflags="-s -w -X main.version=${PKG_VERSION} -X main.commit=${COMMIT} -X main.buildDate=${BUILD_DATE}" \
        -o /out/ldapforge ./cmd/ldapforge

# Stage 3: Minimal non-root runtime image with native Go --healthcheck
FROM gcr.io/distroless/static-debian12:nonroot

ARG PRG_VERSION="0.1.1"

LABEL org.opencontainers.image.title="ldapforge" \
      org.opencontainers.image.description="Stateless Web-UI for Samba AD and OpenLDAP administration" \
      org.opencontainers.image.source="https://github.com/tkushnir/ldapforge" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${PRG_VERSION}"

COPY --from=go-builder --chmod=0555 /out/ldapforge /usr/local/bin/ldapforge

EXPOSE 8080
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/ldapforge"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["/usr/local/bin/ldapforge", "--healthcheck"]

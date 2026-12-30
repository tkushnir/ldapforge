# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.1] - 2026-12-30

### Fixed
- Wrapped long LDAP Distinguished Names cleanly inside the User **Danger Zone** (Archive OU checkbox), object headers, error banners, and confirmation dialogs via a dedicated `DnText` component (`<wbr />` after unescaped RDN commas with `[overflow-wrap:anywhere]` fallback) so DNs never overflow their containers.
- Loaded both **Users** and **Groups** queries for the active OU on the **OU Tree** page regardless of which tab is selected, fixing stale `0` counts when switching between OU nodes (with loading `…` and error states).

## [0.1.0] - 2026-12-30

### Added
- Initial MVP implementation of **LDAPForge** — stateless Web-UI (Go + embedded React/TypeScript SPA) for Samba AD and OpenLDAP administration.
- Pluggable `DirectoryDriver` architecture with **Samba AD** (`unicodePwd` UTF-16LE over mandatory TLS, UAC flags, `pwdLastSet`, FILETIME `accountExpires`, lockout detection & unlock, `objectSid`, `LDAP_MATCHING_RULE_IN_CHAIN`, OU tree) and **OpenLDAP** (`inetOrgPerson`, RFC 3062 Password Modify, `groupOfNames` + `posixGroup`, `ppolicy` lock/unlock) drivers.
- Hybrid RFC2307 POSIX support (`disabled` for SSSD/RID vs `rfc2307`) with automatic next-free UID/GID allocation and directory-wide uniqueness enforcement.
- OIDC (Authorization Code + PKCE, group claims for Authentik/Authelia) and direct LDAP/AD login with AES-256-GCM encrypted stateless session cookies, CSRF double-submit protection, and IP/username rate limiting (`TRUSTED_PROXIES`).
- Declarative YAML/ENV RBAC with `tree` (admin) and simplified `operator` UI modes, per-OU/group/field policies, active Role Matrix viewer, and Visual YAML Role Builder & Exporter.
- Built-in + configurable protected system object guardrails, soft-disable with optional Archive OU, and name-confirmed Hard Delete for authorized administrators.
- Structured JSON audit logging to `stdout` (with automatic password redaction), `/healthz` + `/readyz` probes, native `--healthcheck` CLI probe for distroless containers, and opt-in Prometheus `/metrics` (`METRICS_ENABLED=false` by default).
- English (`EN`) and Russian (`RU`) i18n dictionaries.
- Multi-stage cross-compiling `Dockerfile` (`gcr.io/distroless/static-debian12:nonroot`, `linux/amd64` + `linux/arm64`), Kubernetes Helm chart (`deploy/helm/ldapforge`), standalone Docker Compose example, deterministic dev/integration test bench (`deploy/dev/`), and Woodpecker CI pipeline (`.woodpecker/build.yaml`).

[Unreleased]: https://github.com/tkushnir/ldapforge/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/tkushnir/ldapforge/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/tkushnir/ldapforge/releases/tag/v0.1.0

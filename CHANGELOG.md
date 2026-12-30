# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.2] - 2026-12-30

### Added
- Configurable multi-DC failover strategy `ldap.failover_mode` (`LDAP_FAILOVER_MODE`, Helm `config.ldap.failoverMode`) defaulting to `priority` (ordered failover preserving read-your-own-writes across multi-master clusters) with opt-in `round_robin`.
- Optional `posix.nis_domain` (`POSIX_NIS_DOMAIN`, Helm `config.posix.nisDomain`) to write `msSFU30NisDomain` alongside RFC2307 POSIX attributes in the Samba AD driver.
- **POSIX (UID/GID)** column and **With POSIX / Without POSIX** filter on the **Users** page when `posix.mode: rfc2307` is enabled (respecting RBAC field visibility).
- Shared `Pagination` component with page numbers and page-size selector (`25` / `50` / `100`) on **Groups**, **OU Tree** (both Users and Groups tabs), and **Users** pages.

### Fixed
- Eliminated `404 directory object not found` and stale read-after-write errors in multi-DC clusters by reusing a single LDAP connection across write+read-back and compound operations (`CreateUser`, `UpdateUser`, `DisableUser`, `DeleteUser`, `CreateGroup`, `UpdateGroup`, `DeleteGroup`, plus OpenLDAP `SetUserFlags`, `AddGroupMember`, `RemoveGroupMember`) and pinning direct-bind verification to the resolved controller URL.
- Scoped POSIX `gidNumber` uniqueness checks and next-free allocation strictly to group objectClasses (and `uidNumber` to non-computer users) so RFC2307 users sharing a primary `gidNumber` no longer falsely block group creation or updates with `409 Conflict`.
- Preserved detailed LDAP diagnostics on `LDAPResultEntryAlreadyExists` (code 68), including Samba AD lookup of conflicting `sAMAccountName` / DN objects (reporting the conflicting object kind and DN).
- Removed the hidden 200-entry backend truncation in `GET /api/v1/users` and `GET /api/v1/groups` so directories with >200 users or groups paginate completely and Dashboard status counts remain accurate.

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

[Unreleased]: https://github.com/tkushnir/ldapforge/compare/v0.1.2...HEAD
[0.1.2]: https://github.com/tkushnir/ldapforge/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/tkushnir/ldapforge/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/tkushnir/ldapforge/releases/tag/v0.1.0

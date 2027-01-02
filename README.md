# LDAPForge

**LDAPForge** is a 100% stateless Web-UI for administering **Samba AD** and **OpenLDAP** directories (with a pluggable driver architecture designed for LLDAP, FreeIPA, and other AD-compatible servers).

Packaged as a single static Go binary with an embedded React/TypeScript SPA inside a minimal non-root container image (`timophey73/ldapforge`), LDAPForge runs identically in **Kubernetes** (Helm / ConfigMap / Secret) and standalone **Docker / docker-compose** (environment variables).

## Key Features

- **Pluggable Directory Drivers:** First-class **Samba AD** (`unicodePwd` over TLS, UAC bitmask, lockout status & unlock, `accountExpires`, `pwdLastSet`, `objectSid`, `LDAP_MATCHING_RULE_IN_CHAIN`, in-place `cn`/`name` rename via `ModifyDN`, configurable `ldap.default_cn`, full AD group types — Security/Distribution & Global/Domain Local/Universal scopes, nested groups, effective transitive members, `mail`, and `primaryGroupID`) and **OpenLDAP** (`inetOrgPerson`, RFC 3062 password modify, `posixGroup` & `groupOfNames`), with runtime LDAP schema discovery for optional user attributes (`telegram`, `middleName`, `otherMailbox`, `roomNumber`).
- **Rich User Profiles, Custom Labels & Simplified Onboarding:** Interactive JPEG/transparent PNG avatar crop & resize (`thumbnailPhoto` / `jpegPhoto`), full editable contact/organization fields (`physicalDeliveryOfficeName`, `roomNumber`, strictly validated `otherMailbox` with configurable plain or localized UI labels), optional YAML-configured **simplified single-column Create User form** with virtual helper fields, live attribute **auto-fill templates** (`username`, `cn`, `displayName`, `mail`, `gecos`), POSIX toggle with standalone `gecos`, and `Organization` / `Built-in` scope filters.
- **Stateless by Design:** Zero database, zero PVC, zero SMTP. Self-service password reset, registration, and MFA are cleanly delegated to **Authentik** or **Authelia**.
- **Hybrid Authentication:** OIDC (Authorization Code + PKCE with group claims) and direct LDAP/AD login (primary or break-glass), with AES-256-GCM encrypted HttpOnly session cookies, CSRF double-submit protection, and in-memory IP + username rate limiting.
- **Declarative RBAC & Adaptive UI:** Built-in roles (`Admin`, `Helpdesk`, `ReadOnly`) via environment variables, or custom roles via `roles.yaml` defining allowed OUs, assignable/denied groups, visible/editable fields, and UI mode (`tree` full OU explorer vs simplified `operator` form). Includes an in-app **Role Matrix viewer** and **Visual YAML Role Builder & Exporter**.
- **Hybrid POSIX / RFC2307 Support:** Toggleable per deployment (`disabled` for SSSD/RID mapping or `rfc2307` stored in directory) with automatic free UID/GID allocation, strict directory-wide uniqueness checks, and optional **User Private Groups (`gidNumber = uidNumber`)** mode for SSSD `auto_private_groups`.
- **AD Safety Guardrails:** Built-in + configurable protected object list (`Administrator`, `krbtgt`, `Domain Admins`, well-known RID suffixes), soft-disable + optional Archive OU by default, and name-confirmed hard delete restricted to authorized administrators.
- **Kubernetes-Ready Observability:** Structured JSON audit logs to `stdout` (with automatic password redaction), `/healthz` + `/readyz` probes, and opt-in Prometheus `/metrics` on a separate internal port (`METRICS_ENABLED=false` by default).
- **Internationalization:** English (`EN`) and Russian (`RU`) in MVP with external JSON locale dictionaries.

## Quick Start (Local Dev Bench with Real Samba AD + OpenLDAP)

```bash
# Start Samba AD DC (LDAPS :636), OpenLDAP (LDAPS :636), and two LDAPForge instances
make dev-up

# Open in browser:
#   Samba AD console: http://localhost:18080  (adminuser / AdminPass123! or hrop / OperatorPass123!)
#   OpenLDAP console: http://localhost:18081  (adminuser / AdminPass123!)

# Run live integration tests against both containers
make test-integration

# Tear down the dev bench
make dev-down
```

## Building & Testing

```bash
# Run Go unit tests with race detector
make test-race

# Build frontend SPA + unified Go binary
make build

# Build production container image
make docker-build

# Lint & template Helm chart
make helm-lint
```

## Documentation

- [Specification & Roadmap](docs/SPEC.md)
- [Configuration Reference (ENV, YAML, POSIX / SSSD UPG, UI field labels, roles.yaml, Authentik/Authelia OIDC)](docs/CONFIGURATION.md)
- [Samba AD Least-Privilege Service Account Delegation](docs/SAMBA_AD_DELEGATION.md)
- [Standalone Docker Compose Example](deploy/docker/docker-compose.example.yml)
- [Helm Chart](deploy/helm/ldapforge/values.yaml)

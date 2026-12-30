# LDAPForge Specification

## 1. Scope & Design Principles

- **Role:** Administration console for LDAP / Samba AD users, groups, and Organizational Units.
- **Explicitly Out of Scope:** End-user self-service (password reset, profile self-edit, self-registration invites, SMTP) is delegated to an external IdP (**Authentik** / **Authelia**).
- **Stateless Operation:** No embedded or external database, no PersistentVolumeClaim. Configuration is supplied declaratively via Kubernetes `ConfigMap`/`Secret` or Docker environment variables (`*_FILE` supported for secrets).
- **Single Directory per Instance:** One target directory per pod/container with multi-URI controller failover (`ldaps://dc1:636,ldaps://dc2:636`).
- **Execution Identity:** All directory reads and mutations run under a dedicated **Service Account** after evaluating application-level RBAC. Every action records the real authenticated `actor`, `auth_method`, `roles`, `target_dn`, `changed_attrs` (secrets redacted), and `client_ip` to `stdout` as structured JSON.

## 2. MVP Capabilities

| Area | Capabilities |
|------|-------------|
| **Directory Drivers** | `samba-ad` (primary), `openldap` (secondary), extensible registry for `lldap` and `freeipa` |
| **Users** | Paged search/list (>1000 entries via RFC 2696), create, edit, password set/reset over mandatory TLS, CSPRNG password generator, move between OUs |
| **Samba AD Specifics** | `unicodePwd` (UTF-16LE), `userAccountControl` (enable/disable, password never expires), `pwdLastSet=0` (must change at next logon), `accountExpires` (FILETIME), `lockoutTime` / `msDS-User-Account-Control-Computed` + Unlock |
| **Groups** | List, create, edit, delete, manage membership from both User and Group views (`group` in AD; `groupOfNames` and `posixGroup` in OpenLDAP) |
| **OU Tree** | Full OU navigation, create, rename, delete empty OU, move objects (`tree` mode); simplified fixed-OU form (`operator` mode) |
| **POSIX / RFC2307** | Hybrid config (`disabled` for SSSD/RID vs `rfc2307`); auto-allocate next free UID/GID + directory-wide uniqueness check on manual & auto IDs |
| **Auth & Security** | OIDC (Auth Code + PKCE, group claims) + direct LDAP login; AES-256-GCM HttpOnly session cookie; CSRF double-submit; IP/username rate limiter with `TRUSTED_PROXIES`; mandatory TLS + custom CA |
| **RBAC & UI Presets** | Built-in roles (`admin`, `helpdesk`, `readonly`) via env + custom declarative `roles.yaml` (`ui_mode`, allowed OUs, allowed/denied groups, field visibility/editability); in-app Role Matrix & Visual YAML Builder |
| **Guardrails** | Protected system objects (`Administrator`, `krbtgt`, `Domain Admins`, RID suffixes, service Bind DN, custom list); soft-disable + Archive OU default; name-confirmed Hard Delete for Admin |
| **Observability & i18n** | JSON audit logs, `/healthz`, `/readyz`, opt-in Prometheus `/metrics` (`METRICS_ENABLED=false` default); EN + RU UI |

## 3. Phase 2 Roadmap

- User avatar upload with client-side crop & resize (`thumbnailPhoto` in Samba AD / `jpegPhoto` in OpenLDAP)
- Advanced AD group management (Security vs Distribution, Global / Domain Local / Universal scopes, nested group editor, `primaryGroupID`)
- Admin `raw` LDAP Browser & raw attribute editor
- `.LDIF` export and AD-safe import (filtering constructed/system attributes)
- OpenLDAP `cn=config` management mode
- Additional directory drivers (`lldap`, `freeipa`)
- Additional locales (`FR`, `DE`, `IT`)
- Computer (`computer`) & service account (gMSA) management
- Light/Dark UI theme toggle

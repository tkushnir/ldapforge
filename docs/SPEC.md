# LDAPForge Specification

## 1. Scope & Design Principles

- **Role:** Administration console for LDAP / Samba AD users, groups, and Organizational Units.
- **Explicitly Out of Scope:** End-user self-service (password reset, profile self-edit, self-registration invites, SMTP) is delegated to an external IdP (**Authentik** / **Authelia**).
- **Stateless Operation:** No embedded or external database, no PersistentVolumeClaim. Configuration is supplied declaratively via Kubernetes `ConfigMap`/`Secret` or Docker environment variables (`*_FILE` supported for secrets).
- **Single Directory per Instance:** One target directory per pod/container with multi-URI controller failover (`ldaps://dc1:636,ldaps://dc2:636`, configurable `priority` default preserving read-your-own-writes or `round_robin`).
- **Execution Identity:** All directory reads and mutations run under a dedicated **Service Account** after evaluating application-level RBAC. Every action records the real authenticated `actor`, `auth_method`, `roles`, `target_dn`, `changed_attrs` (secrets redacted), and `client_ip` to `stdout` as structured JSON.

## 2. Implemented Capabilities

| Area | Capabilities |
|------|-------------|
| **Directory Drivers** | `samba-ad` (primary), `openldap` (secondary), extensible registry for `lldap` and `freeipa`; single-connection read-after-write for multi-DC clusters |
| **Users** | Paged search/list (>1000 entries via RFC 2696, global search incl. `telephoneNumber`, status, POSIX, organization/system scope, collapsible RBAC-aware field filters by `department`, presence/absence of `otherMailbox`/`telephoneNumber`/`mobile`/`mail`/`avatar`/`telegram`, and generic attribute rules `contains`/`equals`/`present`/`empty` persisted in URL with auto-revealed & pinnable table columns), standard and YAML-configured **simplified Create User form** (`ui.user_create`: custom field order, virtual helper fields, live attribute auto-fill templates with filters, configurable `ldap.default_cn`, admin form-mode switch, optional POSIX toggle), edit (`cn`/`name` with in-place AD `ModifyDN` rename, `middleName`, `physicalDeliveryOfficeName`, `roomNumber`, strictly validated `otherMailbox` with configurable localized UI label, `mobile`, `company`, `l`, schema-discovered `telegram`), password set/reset over mandatory TLS, CSPRNG password generator, move between OUs, interactive avatar upload/crop/resize with preload/clear workflow (JPEG & transparent PNG stored in AD `thumbnailPhoto` / OpenLDAP `jpegPhoto`) |
| **Samba AD Specifics** | `unicodePwd` (UTF-16LE), `userAccountControl` (enable/disable, password never expires), `pwdLastSet=0` (must change at next logon), `accountExpires` (FILETIME), `lockoutTime` / `msDS-User-Account-Control-Computed` + Unlock, in-place RDN rename (`ModifyDNRequest`), runtime schema discovery (`subschemaSubentry` / `schemaNamingContext`), detailed `EntryAlreadyExists` conflict diagnostics |
| **Groups** | Paged list (with organization/system scope, AD category Security/Distribution & scope Global/Domain Local/Universal filters), create (with Target OU, AD category/scope & optional `mail`), edit (including AD two-step `groupType` conversion with Global↔Domain Local guardrails & read-only protection for built-in/unmanaged groups), move between OUs, delete (with primary-group safety check), typed direct membership (users, nested groups, computers) with circular/scope nesting validation, **Member Of** parent group editor, **Effective Members** transitive user expansion (`LDAP_MATCHING_RULE_IN_CHAIN` + nested `primaryGroupID`), primary-group members view, and per-user **`primaryGroupID`** management (`group` in AD; `groupOfNames` and `posixGroup` in OpenLDAP); User Create/Detail pickers default to organization groups with a tree-mode **Show built-in / system groups** toggle and RBAC-aware removal controls |
| **OU Tree** | Full OU navigation with live user/group counts & pagination, create, rename, delete empty OU, move objects (`tree` mode); simplified fixed-OU form (`operator` mode) |
| **POSIX / RFC2307** | Hybrid config (`disabled` for SSSD/RID vs `rfc2307`); auto-allocate next free UID/GID + directory-wide uniqueness checks; optional **User Private Group (`gidNumber = uidNumber`)** mode with cross-type collision checks for SSSD `auto_private_groups`; configurable default `loginShell` (`posix.default_shell` / `ui.user_create.defaults.login_shell`); editable `gecos` (`IA5String` 7-bit ASCII validation & clear, also persisted standalone on Samba AD without POSIX UID/GID); optional `msSFU30NisDomain` (`posix.nis_domain`) |
| **Auth & Security** | OIDC (Auth Code + PKCE, group claims) + direct LDAP login; AES-256-GCM HttpOnly session cookie; CSRF double-submit; IP/username rate limiter with `TRUSTED_PROXIES`; mandatory TLS + custom CA |
| **RBAC & UI Presets** | Built-in roles (`admin`, `helpdesk`, `readonly`) via env + custom declarative `roles.yaml` (`ui_mode`, allowed OUs, allowed/denied groups with OU/container DN suffixes and wildcard `allowed_ous` scoping, field visibility/editability); in-app Role Matrix & multiline Visual YAML Builder exporting `roles.yaml`, `Helm values.yaml`, and Kubernetes `ConfigMap` |
| **Guardrails** | Protected system objects (`Administrator`, `krbtgt`, `Domain Admins`, RID suffixes, service Bind DN, custom list); soft-disable + Archive OU default; name-confirmed Hard Delete for Admin |
| **Observability & i18n** | JSON audit logs, `/healthz`, `/readyz`, opt-in Prometheus `/metrics` (`METRICS_ENABLED=false` default); EN + RU UI with configurable localized field labels (`ui.fields.other_mailbox.label`) |

## 3. Phase 2 Roadmap

- Admin `raw` LDAP Browser & raw attribute editor
- `.LDIF` export and AD-safe import (filtering constructed/system attributes)
- OpenLDAP `cn=config` management mode
- Additional directory drivers (`lldap`, `freeipa`)
- Additional locales (`FR`, `DE`, `IT`)
- Computer (`computer`) & service account (gMSA) management
- Light/Dark UI theme toggle

# Configuration Reference

LDAPForge loads configuration in layered precedence:

1. Environment variables (`ENV`) and secret file pointers (`*_FILE`) — **highest priority**
2. `config.yaml` (`--config` flag or `CONFIG_FILE` env)
3. Built-in defaults

Use `ldapforge --validate-config` to verify configuration before deployment.

## Core Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `SERVER_ADDR` | `:8080` | Main HTTP listen address |
| `SERVER_EXTERNAL_URL` | `""` | Public base URL (used as fallback for OIDC redirect URL) |
| `TRUSTED_PROXIES` | `""` | Comma-separated CIDRs/IPs trusted for `X-Forwarded-For` |
| `METRICS_ENABLED` | `false` | Opt-in Prometheus listener (disabled by default for safety) |
| `METRICS_ADDR` | `:9090` | Internal Prometheus `/metrics` listen address when enabled |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |
| `LOG_FORMAT` | `json` | `json` or `text` |
| `LDAP_DRIVER` | `samba-ad` | `samba-ad` or `openldap` |
| `LDAP_URLS` | *(required)* | Comma-separated failover URLs (`ldaps://dc1:636,ldaps://dc2:636`) |
| `LDAP_FAILOVER_MODE` | `priority` | Multi-DC selection strategy: `priority` (ordered failover, preserves read-your-own-writes) or `round_robin` |
| `LDAP_STARTTLS` | `false` | Upgrade `ldap://` connections via StartTLS |
| `LDAP_CA_CERT_FILE` | `""` | Path to custom PEM CA bundle |
| `LDAP_CA_CERT_PEM` | `""` | Inline PEM CA bundle (useful for pure-ENV Docker) |
| `LDAP_BASE_DN` | *(required)* | Directory root DN (e.g. `DC=corp,DC=local`) |
| `LDAP_BIND_DN` | *(required)* | Dedicated Service Account Bind DN |
| `LDAP_BIND_PASSWORD` / `LDAP_BIND_PASSWORD_FILE` | *(required)* | Service Account password (or mounted secret file) |
| `LDAP_USER_BASE_DN` | auto | Default OU/container for user creation |
| `LDAP_GROUP_BASE_DN` | auto | Default OU/container for group creation |
| `LDAP_DEFAULT_CN` | `display_name` | Auto-fill strategy for user `cn` when omitted on creation: `display_name` (falls back to username if empty) or `username` (`sAMAccountName` / `uid`). YAML key: `ldap.default_cn` / Helm `config.ldap.defaultCN` |
| `LDAP_UPN_DOMAIN` | derived from BaseDN | Samba AD UPN suffix (e.g. `corp.local`) |
| `LDAP_PAGE_SIZE` | `500` | RFC 2696 paged search page size |
| `OPENLDAP_GROUP_CLASS` | `groupOfNames` | Default group class for OpenLDAP (`groupOfNames` or `posixGroup`) |
| `POSIX_MODE` | `disabled` (AD) / `rfc2307` (OpenLDAP) | `disabled` (SSSD/RID) or `rfc2307` |
| `POSIX_AUTO_ALLOCATE` | `true` | Auto-allocate next free UID/GID when omitted |
| `POSIX_USER_PRIVATE_GROUP` | `false` | Default to Unix User Private Group mode (`gidNumber = uidNumber`) for newly created POSIX users (for SSSD `auto_private_groups = hybrid`) |
| `POSIX_UID_MIN` / `POSIX_UID_MAX` | `10000` / `60000` | Allocation bounds for `uidNumber` (keep disjoint from GID bounds when using UPG) |
| `POSIX_GID_MIN` / `POSIX_GID_MAX` | `10000` / `60000` | Allocation bounds for `gidNumber` (keep disjoint from UID bounds when using UPG) |
| `POSIX_DEFAULT_GID` | `0` | Optional fallback primary `gidNumber` for newly created POSIX users when UPG is not used (`0` = leave unset on Samba AD) |
| `POSIX_DEFAULT_SHELL` | `/bin/bash` | Default `loginShell` |
| `POSIX_HOME_DIR_TEMPLATE` | `/home/{{.Username}}` | Template for `unixHomeDirectory` / `homeDirectory` |
| `POSIX_NIS_DOMAIN` | `""` | Optional Samba AD `msSFU30NisDomain` value written alongside RFC2307 POSIX attributes |
| `AVATAR_MAX_SIZE_PX` | `290` | Target/maximum square avatar resolution in pixels (`32`..`1024`, e.g. `290`, `448`, `512`) |
| `AVATAR_MAX_BYTES` | `102400` | Maximum stored avatar size in bytes (`8192`..`2097152`; default `100 KiB` matches Samba AD `thumbnailPhoto` schema limit; both JPEG and transparent PNG are supported with automatic re-encoding/downscaling to stay within the limit) |
| `UI_OTHER_MAILBOX_LABEL` | `""` | Custom UI label for the `otherMailbox` user field: either a plain string (`Personal Email`) or a JSON locale map (`{"en":"Personal Email","ru":"Личный e-mail"}`); empty uses built-in i18n |
| `UI_USER_CREATE_FILE` / `UI_USER_CREATE_YAML` | `""` | Optional path or inline YAML configuring the simplified Create User form and attribute auto-fill templates (`ui.user_create`) |
| `PROTECTED_OBJECTS` | `""` | Extra comma-separated protected DNs, names, or SID suffixes (e.g. `-1105`) |
| `ARCHIVE_OU` | `""` | Optional Archive OU to move soft-disabled users into |
| `PASSWORD_MIN_LENGTH` | `14` | Minimum length offered by the UI password generator |
| `SESSION_SECRET` / `SESSION_SECRET_FILE` | *(required, >=32 chars)* | Secret for AES-256-GCM stateless session & OIDC state cookies |
| `SESSION_TTL` | `8h` | Absolute session lifetime |
| `COOKIE_SECURE` | `true` | Mark cookies `Secure` (set `false` only for local HTTP dev) |
| `AUTH_LDAP_ENABLED` | `true` | Enable direct LDAP/AD login |
| `AUTH_OIDC_ENABLED` | `false` | Enable OIDC Authorization Code + PKCE login |
| `AUTH_RATE_LIMIT_RPM` / `AUTH_RATE_LIMIT_BURST` | `10` / `5` | Rate limit per IP and per username on direct LDAP login |
| `ROLES_FILE` / `ROLES_YAML` | `""` | Path or inline YAML defining custom RBAC roles & UI presets |
| `ROLE_ADMIN_GROUPS` / `ROLE_HELPDESK_GROUPS` / `ROLE_READONLY_GROUPS` | `""` | Built-in role group mappings when `roles.yaml` is not supplied |

## POSIX / RFC2307 & User Private Groups (SSSD)

### Why Active Directory / Samba AD Forbids a Group Named After a User

In traditional Unix `/etc/passwd` + `/etc/group`, each user typically has a private primary group sharing the same name and numeric ID (`alice:alice`, `uid=20001`, `gid=20001`).

In **Active Directory and Samba AD**, however, `sAMAccountName` is globally unique across **all** security principals in the domain — users, groups, and computers share one namespace. Because of this directory-level constraint, Samba AD rejects creating a group with the same `sAMAccountName` as an existing user (even in a different OU) with `LDAPResultEntryAlreadyExists`.

### Recommended Pattern for Linux Clients Using SSSD

When Linux hosts join Samba AD via **SSSD** with RFC2307 attributes (`id_provider = ad`, `ldap_id_mapping = false`), do **not** create duplicate per-user groups in AD. Instead, enable SSSD's built-in `auto_private_groups` feature so SSSD synthesizes a User Private Group (`<username>`, `GID = uidNumber`) locally:

```ini
[domain/corp.local]
id_provider = ad
ldap_id_mapping = false
auto_private_groups = hybrid   # or "true"
```

* **`auto_private_groups = hybrid`** *(recommended when mixing UPG users and shared primary groups)*:
  * If a user has `uidNumber == gidNumber` and **no** real AD group owns that `gidNumber`, SSSD automatically creates a private group `<username>` with `GID = uidNumber`.
  * If a user's `gidNumber` matches an existing AD group (for example `Domain Users` or a team group), SSSD uses that real AD group as their primary group.
* **`auto_private_groups = true`**: SSSD ignores the user's `gidNumber` attribute in AD and unconditionally synthesizes a private `<username>` group (`GID = uidNumber`) for every POSIX user.

After updating `sssd.conf` on a Linux host, flush the SSSD cache and verify:

```bash
systemctl stop sssd && rm -rf /var/lib/sss/db/* && systemctl start sssd
id alice
getent group alice
```

### Configuring LDAPForge for User Private Groups

1. Enable `posix.user_private_group` (`POSIX_USER_PRIVATE_GROUP=true` or Helm `config.posix.userPrivateGroup: true`) so new POSIX users default to `gidNumber = uidNumber`.
2. **Keep UID and GID allocation ranges disjoint** so a real AD group's `gidNumber` can never collide with a user's synthetic private group (`GID = uidNumber`):

```yaml
# Helm values.yaml example
config:
  posix:
    mode: "rfc2307"
    autoAllocate: true
    userPrivateGroup: true
    uidMin: 20000
    uidMax: 49999
    gidMin: 10000
    gidMax: 19999
    defaultShell: "/bin/bash"
    homeDirTemplate: "/home/{{.Username}}"
    nisDomain: "corp"
```

Or via environment variables:

```bash
POSIX_MODE=rfc2307
POSIX_AUTO_ALLOCATE=true
POSIX_USER_PRIVATE_GROUP=true
POSIX_UID_MIN=20000
POSIX_UID_MAX=49999
POSIX_GID_MIN=10000
POSIX_GID_MAX=19999
POSIX_NIS_DOMAIN=corp
```

Behavior and safeguards in LDAPForge:
* **Per-user override in UI & API:** On the Create User page, the **User Private Group (`GID = UID`)** checkbox defaults to `posix.user_private_group` and can be toggled per user (sending `user_private_group: true|false`), which fits `auto_private_groups = hybrid`. On the User Detail page, a **`= UID`** button lets administrators convert existing users in one click.
* **Collision protection:** When allocating or validating a UPG user's ID, LDAPForge ensures the chosen ID is unused by both users (`uidNumber`) and real groups (`gidNumber`). When `posix.user_private_group` is enabled, group GID auto-allocation also skips existing user `uidNumber` values, and LDAPForge logs a startup warning if `uid_min..uid_max` and `gid_min..gid_max` overlap.

> **Note for Samba Winbind (`idmap_ad`) environments:** Winbind does not support `auto_private_groups`; `unix_primary_group = yes` requires a real AD group object for every user's `gidNumber`. Under Winbind, either assign a shared primary group (`Domain Users`) with `umask 0022`/`0077` and supplementary AD groups, or create per-user AD groups with a distinct naming prefix/suffix (e.g. `upg-alice`).

## UI Field Customization

LDAPForge supports the single-value `otherMailbox` user attribute with strict email validation across user creation, user profile editing, and user search (built into Samba AD's schema; automatically discovered via LDAP schema probing in OpenLDAP).

You can customize the display label of `otherMailbox` in `config.yaml`, Helm `values.yaml`, or via `UI_OTHER_MAILBOX_LABEL` using either a **plain string** (shown in all locales) or a **per-language map** (with automatic fallback `currentLocale → default → en → first configured value → built-in i18n`):

```yaml
# config.yaml — localized map
ui:
  fields:
    other_mailbox:
      label:
        en: "Personal Email"
        ru: "Личный e-mail"
```

```yaml
# config.yaml — single universal label
ui:
  fields:
    other_mailbox:
      label: "Secondary Email"
```

```yaml
# Helm values.yaml
config:
  ui:
    fields:
      otherMailbox:
        label:
          en: "Personal Email"
          ru: "Личный e-mail"
```

```bash
# Environment variable (plain string or JSON object)
UI_OTHER_MAILBOX_LABEL='{"en":"Personal Email","ru":"Личный e-mail"}'
```

Validation, schema, and RBAC details:
- **Strict email validation:** Non-empty `otherMailbox` values are strictly validated on both frontend and backend (plain `local@domain.tld` syntax, rejecting display names, missing TLD like `user@localhost`, spaces, and control characters). Submitting an empty string clears the attribute.
- **Directory schema support:** Built into Samba AD (`supports_other_mailbox: true`); automatically discovered on OpenLDAP via runtime schema probing (`subschemaSubentry`), attaching a compatible `AUXILIARY objectClass` if needed and hiding the field when absent from the OpenLDAP schema.
- **RBAC:** Controlled via attribute name `otherMailbox` in `fields.users.visible`, `fields.users.editable`, and `fields.users.required` (included in the built-in `helpdesk` role's default editable fields and covered by `"*"` for `admin`).

### Simplified Create User Form & Attribute Auto-Fill (`ui.user_create`)

LDAPForge supports an optional declarative **simplified user-creation form** with single-column layout, custom localized field labels, virtual helper inputs (e.g. English first/last name for ASCII `gecos` and login suggestions), live attribute auto-fill templates, and an expandable POSIX toggle.

When `ui.user_create` is omitted (or `mode: "standard"`), the classic two-column Create User form is shown.

```yaml
# config.yaml (or Helm config.ui.userCreate / UI_USER_CREATE_FILE)
posix:
  mode: "rfc2307"
  default_shell: "/bin/zsh"   # pre-filled in Login Shell on Create User and used as fallback

ui:
  user_create:
    mode: "simplified"        # "standard" (default) | "simplified" | "operator_only"
    allow_mode_switch: true   # lets tree/admin users toggle between Simplified and Full form (default: true)
    layout: "single_column"   # "single_column" (1 field per row, default) | "two_column"
    sections:
      avatar: true            # show avatar upload at top (default: true)
      target_ou: false        # hide OU selector and use role default_user_ou / ldap.user_base_dn (default: false)
      groups: true            # show initial group picker (default: true)
      account_flags: false    # hide enabled/must-change/never-expires checkboxes and use defaults below (default: false)
      posix: "toggle"         # "toggle" (checkbox collapsed by default) | "always" | "hidden"
      preview: true           # show live preview of auto-filled attributes (default: true)
    defaults:
      enabled: true
      must_change_password: true
      password_never_expires: false
      enable_posix: false     # when false and sections.posix == "toggle", UID/GID/home/shell are omitted (only gecos is written on Samba AD)
      login_shell: "/bin/zsh" # optional override for posix.default_shell in simplified mode
    fields:
      - key: givenName
        label: { en: "First Name (Russian)", ru: "Имя (по-русски)" }
        required: true
      - key: middleName
        label: { en: "Middle Name (Russian)", ru: "Отчество (по-русски)" }
      - key: sn
        label: { en: "Last Name (Russian)", ru: "Фамилия (по-русски)" }
        required: true
      - key: first_name_en    # virtual helper field (not written directly to LDAP; available in autofill templates)
        label: { en: "First Name (English)", ru: "Имя (по-английски)" }
        required: true
        ascii_only: true
      - key: last_name_en     # virtual helper field
        label: { en: "Last Name (English)", ru: "Фамилия (по-английски)" }
        required: true
        ascii_only: true
      - key: username
        label: { en: "Username", ru: "Имя пользователя" }
        required: true
        ascii_only: true
      - key: department
        label: { en: "Department", ru: "Название подразделения" }
      - key: physicalDeliveryOfficeName  # or roomNumber (native in OpenLDAP; runtime schema-probed in Samba AD)
        label: { en: "Room Number", ru: "Номер комнаты" }
      - key: telephoneNumber
        label: { en: "Work Phone", ru: "Рабочий телефон" }
      - key: mobile
        label: { en: "Mobile Phone", ru: "Мобильный телефон" }
      - key: otherMailbox
        label: { en: "Secondary E-mail", ru: "Дополнительный E-mail" }
    autofill:
      username: "{{first_name_en | initial | lower}}.{{last_name_en | lower}}"
      cn: "{{username}}"
      displayName: "{{sn}} {{givenName}} {{middleName}}"
      mail: "{{username}}@corp.local"
      gecos: "{{first_name_en}} {{last_name_en}}"
```

Key behaviors:
- **Modes & role switching:**
  - `mode: "simplified"` shows the simplified form by default for both `operator` and `tree` (admin) roles; when `allow_mode_switch: true`, `tree` users can switch between **Simplified form** and **Full form** at any time (`operator` users stay in simplified mode).
  - `mode: "operator_only"` shows the simplified form for `operator` roles and the standard form by default for `tree` roles (with an optional toggle to simplified mode when `allow_mode_switch: true`).
- **Auto-fill templates (`autofill`):**
  - Supports `{{field}}` placeholders and pipe filters: `lower`, `upper`, `initial` (first character), `trim`, and `slug` (ASCII `[a-z0-9._-]`).
  - Repeated spaces are automatically collapsed when optional fields (such as `middleName`) are empty; templates whose placeholders all evaluate to empty yield an empty string rather than stray suffixes like `@corp.local`.
  - When `autofill.username` is set alongside a `username` input row, the username field auto-suggests live from the template until manually edited, with a quick **Auto** reset button.
- **Room / office attributes:** Both `physicalDeliveryOfficeName` (built into `organizationalPerson` in Samba AD and OpenLDAP) and `roomNumber` (built into OpenLDAP `inetOrgPerson`; discovered dynamically via LDAP schema probing in Samba AD) are supported across user creation, profile editing, search, and RBAC.
- **POSIX toggle & standalone `gecos`:** When `sections.posix: "toggle"` is unchecked (default `defaults.enable_posix: false`), `uidNumber`, `gidNumber`, `homeDirectory`/`unixHomeDirectory`, `loginShell`, and `msSFU30NisDomain` are not written; on Samba AD, standalone `gecos` (if filled via `autofill.gecos` or user input) is still validated as 7-bit ASCII and persisted independently (even when `posix.mode: "disabled"`).

#### Room / Office Attribute Note (OpenLDAP `roomNumber` → Samba AD `physicalDeliveryOfficeName`)

When migrating users from **OpenLDAP** (`inetOrgPerson`) to **Samba AD** (`user`), map OpenLDAP's `roomNumber` attribute to Samba AD's **`physicalDeliveryOfficeName`**:

- **Why `physicalDeliveryOfficeName` in Samba AD:** Although `roomNumber` (`OID 0.9.2342.19200300.100.1.6`) exists in Active Directory's base schema, it is attached only to the structural `inetOrgPerson` class — not to standard `user` objects (`objectClass: top, person, organizationalPerson, user`). Writing `roomNumber` to a standard AD `user` fails with `Object Class Violation` unless you irreversibly extend the AD schema. By contrast, **`physicalDeliveryOfficeName`** (`OID 2.5.4.19`) is inherited from `organizationalPerson` and is natively available on every user in **both** Samba AD (the standard **Office** field in ADUC / RSAT / PowerShell) and OpenLDAP.
- **Migration caveats:** OpenLDAP `roomNumber` is multi-valued, whereas Samba AD `physicalDeliveryOfficeName` is single-valued (maximum 128 characters). If an OpenLDAP entry contains multiple `roomNumber` values, join them into a single string (e.g. `"402, 405"`); if both `physicalDeliveryOfficeName` and `roomNumber` were populated in OpenLDAP, combine them or decide precedence during migration.
- **Usage in LDAPForge:** On Samba AD, configure `key: physicalDeliveryOfficeName` with a custom label (e.g. `{ en: "Room Number", ru: "Номер комнаты" }`) in `ui.user_create.fields`. If your Samba AD schema *is* extended to allow `roomNumber` on `user` (directly or via an `AUXILIARY` class), LDAPForge automatically detects it at runtime (`supports_room_number: true`) and enables `roomNumber` in both the creation form and the User Detail card.

## RBAC Group Scope & Picker Filtering

In `roles.yaml` (`ROLES_FILE` / `ROLES_YAML` / Helm `rolesYAML`), group membership permissions (`users: [manage_groups]` or `groups: [manage_members]`) are evaluated per role using `scope.allowed_ous`, `scope.allowed_groups`, and `scope.denied_groups`:

- **Supported patterns in `allowed_groups` and `denied_groups`:**
  - `"*"` — wildcard matching any group.
  - Plain group CN (without `=`, e.g. `"VPN-Users"`, `"Domain Admins"`) — case-insensitive CN match.
  - Exact group DN (e.g. `"CN=All-Staff,OU=Groups,DC=example,DC=com"`) — strictly matches that exact DN (never falls back to matching a same-CN group in another OU).
  - OU / container DN suffix (e.g. `"OU=Groups,OU=Org,DC=example,DC=com"` in `allowed_groups`, or `"CN=Builtin,DC=example,DC=com"` in `denied_groups`) — matches all groups inside that subtree.
- **Interaction between `allowed_ous` and `allowed_groups`:**
  - `denied_groups` always takes precedence within the same role.
  - When a role grants group access via wildcard `allowed_groups: ["*"]`, the target group's DN must also be inside `scope.allowed_ous` (automatically excluding `CN=Builtin` and `CN=Users` for OU-scoped roles such as helpdesk).
  - Explicit entries in `allowed_groups` (group CNs, exact group DNs, or OU suffixes) are allowed independently of `scope.allowed_ous`, enabling clean separation between user OUs (`allowed_ous: ["OU=Users,OU=Org,DC=example,DC=com"]`) and group OUs (`allowed_groups: ["OU=Groups,OU=Org,DC=example,DC=com"]`).
- **UI group pickers:** Both the Create User form and the User Detail group membership picker query `scope=organization` by default (hiding built-in / system groups). Roles with `ui_mode: tree` have a **Show built-in / system groups** checkbox to switch to `scope=all` (shown only when the actor has assignable system groups); `ui_mode: operator` roles always stay on `scope=organization`.
- **Nested groups & `primaryGroupID` (Samba AD):** Managing nested group membership (`POST/DELETE /api/v1/groups/{id}/members`) and changing a user's AD primary group (`PUT /api/v1/users/{id}/primary-group`) reuse the exact same membership rules (`users: [manage_groups]` / `groups: [manage_members]` with `allowed_ous`, `allowed_groups`, and `denied_groups`) — no extra actions are required in `roles.yaml`. Active Directory constraints (Global↔Domain Local conversion via Universal, native-mode nesting matrix, circular nesting prevention, and Global/Universal Security requirement for `primaryGroupID`) are enforced on both backend and UI.

## OIDC Integration

### Authentik
1. Create an **OAuth2/OpenID Provider** (Confidential or Public with PKCE) and Application in Authentik.
2. Set Redirect URI to `https://<your-ldapforge-host>/api/v1/auth/oidc/callback`.
3. Include scopes `openid`, `profile`, `email`, `groups`.
4. Configure LDAPForge:
   ```bash
   AUTH_OIDC_ENABLED=true
   OIDC_ISSUER_URL=https://auth.corp.local/application/o/ldapforge/
   OIDC_CLIENT_ID=<client-id>
   OIDC_CLIENT_SECRET=<client-secret>
   OIDC_REDIRECT_URL=https://ldapforge.corp.local/api/v1/auth/oidc/callback
   OIDC_GROUPS_CLAIM=groups
   OIDC_DISPLAY_NAME=Authentik SSO
   ```

### Authelia
1. Register an OIDC client in Authelia's `identity_providers.oidc.clients` with `authorization_policy: two_factor`, `redirect_uris: ["https://ldapforge.corp.local/api/v1/auth/oidc/callback"]`, `scopes: ["openid", "profile", "email", "groups"]`, `require_pkce: true`, `pkce_challenge_method: S256`.
2. Configure LDAPForge:
   ```bash
   AUTH_OIDC_ENABLED=true
   OIDC_ISSUER_URL=https://auth.corp.local
   OIDC_CLIENT_ID=ldapforge
   OIDC_CLIENT_SECRET=<client-secret>
   OIDC_REDIRECT_URL=https://ldapforge.corp.local/api/v1/auth/oidc/callback
   OIDC_GROUPS_CLAIM=groups
   OIDC_DISPLAY_NAME=Authelia SSO
   ```

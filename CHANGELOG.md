# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.9.0] - 2027-01-02

### Added
- **Advanced Active Directory Group Management (`samba-ad`):**
  - Added full `groupType` encoding/decoding for AD group categories (**Security** / **Distribution**) and scopes (**Global** / **Domain Local** / **Universal** / **Built-in Local**), with two-step scope+category updates compatible with Samba AD `samldb`, guardrails prohibiting direct `Global ↔ Domain Local` transitions (`422 constraint_violation`), and read-only protection for built-in/protected groups.
  - Added optional group `mail` attribute support (validated via strict email checks and searchable in `ListGroups`), Target OU selection in the **Create Group** modal, AD category/scope filters and badges on `GroupsPage`, and a **Move to another OU** widget on `GroupDetailPage`.
  - Added **Nested Group** management: object-type classification of group members (`user`, `group`, `computer`, `other`) with proper navigation links and badges, Active Directory native-mode nesting validation and circular-nesting prevention in `AddGroupMember`, **Member Of (Parent Groups)** display and editing on `GroupDetailPage`, and a new paginated `GET /api/v1/groups/{id}/effective-members` endpoint expanding transitive users (`LDAP_MATCHING_RULE_IN_CHAIN` plus nested `primaryGroupID` members) with `Direct` / `Inherited` / `Primary` badges.
  - Added Active Directory **`primaryGroupID`** support: automatic `primary_group` resolution by domain SID on `GET /api/v1/users/{id}`, primary-group members section (capped inline with truncation notice and `Primary` badge) on `GroupDetailPage`, primary-group deletion guardrails, and `PUT /api/v1/users/{id}/primary-group` with inline switching in `UserDetailPage` (reusing existing RBAC `users.manage_groups` / `groups.manage_members` permissions and restricting targets to Global/Universal Security groups).
  - Kept OpenLDAP fully compatible (`groupOfNames` / `posixGroup`), cleanly returning `ErrUnsupported` for AD-only group operations.
- **Users Page Field Filters, `telephoneNumber` Search & Dynamic Columns:**
  - Added `telephoneNumber` to the global user search filter in both `samba-ad` and `openldap` drivers.
  - Added RBAC-aware user field filtering on `GET /api/v1/users` via shorthand query parameters (`department`, `has_other_mailbox`, `has_telephone`, `has_mobile`, `has_mail`, `has_avatar`, `has_telegram`) and repeatable generic expressions (`filter=<field>:<op>[:<value>]` supporting `contains`, `equals`, `present`, `empty`), strictly enforcing `visible_fields` to prevent side-channel probing of hidden attributes.
  - Added a collapsible **Filters** panel on `UsersPage` with department substring autocomplete (`<datalist>`), presence/absence selectors (honoring custom localized `otherMailbox` labels), a custom attribute condition builder, removable active filter chips, URL query-parameter persistence, auto-revealed table columns for filtered fields, and a **Columns** toggle persisted in `localStorage`.

### Security
- Upgraded `golang.org/x/crypto` from `v0.55.0` to `v0.56.0` to remediate **CVE-2026-56855** and **CVE-2026-78662**.

## [0.8.1] - 2027-01-01

### Changed
- **Hide Empty System-Group Toggle in Pickers (`CreateUserPage`, `UserDetailPage`):**
  - Updated `GET /api/v1/groups?assignable=true` (`handleListGroups`) to query the driver with `Scope: ""` and return `has_assignable_system_groups` alongside the paginated `items` filtered by the requested `scope`, without any additional LDAP round-trips.
  - Hid the **Show built-in / system groups** checkbox in `CreateUserPage` and `UserDetailPage` whenever the actor has no assignable system groups (`has_assignable_system_groups: false`), preventing an empty toggle for OU-scoped roles and directories without assignable system groups.
- **Read-Only Metadata for Protected / Unmanaged Groups (`GroupDetailPage`):**
  - Added per-group `can_update` (`CanGroup("update", g.DN) && !g.Protected`) and `can_delete` (`CanGroup("delete", g.DN) && !g.Protected`) flags to `GET /api/v1/groups/:id` and group list views.
  - Updated `GroupDetailPage` to use `can_update` / `can_delete` so `Description` and `GID Number` fields are rendered read-only (and Save/Delete buttons hidden) for protected built-in groups and groups outside the actor's `allowed_ous`.

## [0.8.0] - 2027-01-01

### Added
- **Organization-Scoped Group Pickers & System Group Toggle:**
  - Updated **Create User** (`CreateUserPage`) and **User Detail** (`UserDetailPage`) group pickers to query `scope=organization` by default, hiding built-in / system groups (`CN=Builtin`, system groups in `CN=Users`, etc.).
  - Added a **Show built-in / system groups** (`Показать системные группы`) checkbox for `ui_mode: tree` roles with group-membership management rights (switching between `scope=organization` and `scope=all`); `ui_mode: operator` roles remain locked to `scope=organization`.
  - When system groups are shown, organization groups appear first and built-in/system groups are sorted to the end with a **Built-in** (`Встроенная`) badge or suffix; unchecking the toggle automatically clears any selected system group so hidden selections cannot be submitted.
  - Added per-group `can_manage_members` evaluation on `GET /api/v1/users/:id` (`directory.GroupRef`) so the remove (`×`) button on current group pills in `UserDetailPage` is shown only for groups permitted by the actor's RBAC policy.
- **RBAC Group OU Scope & Container Suffix Rules:**
  - Scoped wildcard `allowed_groups: ["*"]` checks in `CanManageGroupMembership` against `scope.allowed_ous` (automatically excluding `CN=Builtin` and `CN=Users` for OU-scoped roles in both UI and API), while keeping explicit `allowed_groups` entries independent of `allowed_ous`.
  - Added OU / container DN suffix matching (e.g. `OU=Groups,OU=Org,DC=example,DC=com`, `CN=Builtin,DC=example,DC=com`) in both `allowed_groups` and `denied_groups`, and enforced strict DN matching for full DNs so a full DN pattern never falls back to matching a same-CN group in another OU.
  - Documented RBAC group scope rules and picker filtering in `docs/CONFIGURATION.md`.

### Changed
- **Multiline DN Rendering & Role Builder DN Editing:**
  - Rendered multi-DN lists (`allowed_ous` and `base_dn` on `DashboardPage`; `match_groups`, `allowed_ous`, `allowed_groups`, and `denied_groups` in the `RolesPage` Active Role Matrix) one entry per line with `<DnText />` instead of comma-joining them on a single line.
  - Converted `match_groups`, `allowed_ous`, `allowed_groups`, and `denied_groups` in the `RolesPage` Visual YAML Builder from comma-split inputs to newline-delimited `<textarea>` fields, preventing commas inside DNs from being split during edits.

## [0.7.0] - 2027-01-01

### Added
- **Configurable Simplified Create User Form & Attribute Auto-Fill (`ui.user_create`):**
  - Added declarative `ui.user_create` configuration in `config.yaml`, Helm `config.ui.userCreate`, and `UI_USER_CREATE_FILE` / `UI_USER_CREATE_YAML` environment variables (exposed via `GET /api/v1/me` and strictly validated on startup / `--validate-config`).
  - Supports `mode` (`"standard"` default, `"simplified"`, `"operator_only"`), admin `"Simplified form"` / `"Full form"` toggle (`allow_mode_switch`), single-column (`"single_column"`, one field per row) or two-column layout, configurable section visibility (`avatar`, `target_ou`, `groups`, `account_flags`, `posix: "toggle" | "always" | "hidden"`, `preview`), account defaults (`enabled`, `must_change_password`, `password_never_expires`, `enable_posix`, `login_shell`), custom ordered fields with localized labels/placeholders (`LocalizedString`), `ascii_only` validation, and virtual helper inputs (e.g. `first_name_en`, `last_name_en`).
  - Added declarative `autofill` template engine (`{{var}}` and pipe filters `lower`, `upper`, `initial`, `trim`, `slug`) supporting chained attribute generation (`username`, `cn`, `displayName`, `mail`, `gecos`, etc.), automatic extra-space collapsing for empty optional fields, live auto-suggested username with manual edit & `Auto` reset button, and a live preview card of computed directory attributes.
- **Room / Office Attributes (`physicalDeliveryOfficeName` & `roomNumber`):**
  - Full create, edit, search, and RBAC support for `physicalDeliveryOfficeName` (native in both Samba AD and OpenLDAP) and `roomNumber` (native in OpenLDAP `inetOrgPerson`; runtime schema-probed in Samba AD via `supports_room_number`).
- **Optional POSIX Toggle & Standalone `gecos`:**
  - In simplified mode with `sections.posix: "toggle"` (default), POSIX attributes (`uidNumber`, `gidNumber`, `homeDirectory`/`unixHomeDirectory`, `loginShell`, `msSFU30NisDomain`) stay collapsed behind a checkbox and are omitted when unchecked, while standalone `gecos` (if filled/auto-filled) is still validated and persisted on Samba AD (including when `posix.mode: "disabled"`).
  - Updated POSIX list filters (`?posix=with/without`) and the Users table badge to check full POSIX account attributes (`HasAccount()`) rather than standalone `gecos`.
- **Documentation:** Added OpenLDAP `roomNumber` → Samba AD `physicalDeliveryOfficeName` migration/usage note and full `ui.user_create` reference in `docs/CONFIGURATION.md`, plus updated `README.md`, `docs/SPEC.md`, Helm `values.yaml`, and `deploy/docker/docker-compose.example.yml`.

### Changed
- Synced default `Login Shell` on Create User (and placeholder on User Detail) cleanly from YAML configuration (`ui.user_create.defaults.login_shell` / `posix.default_shell`) rather than sticking to hardcoded `/bin/bash`.
- Improved Russian localization for the user-creation button on Users and Dashboard pages to **"Создать пользователя"**.

## [0.6.0] - 2027-01-01

### Added
- **Configurable Automatic User `CN` Generation (`ldap.default_cn`):**
  - Added `ldap.default_cn` (`LDAP_DEFAULT_CN`, Helm `config.ldap.defaultCN`) accepting `"display_name"` (default, preserving previous behavior) or `"username"` (`sAMAccountName` in Samba AD / `uid` in OpenLDAP), exposed via `GET /api/v1/me` as `directory.default_cn`.
  - Added shared `directory.ResolveDefaultCN` helper applied in both **Samba AD** and **OpenLDAP** `CreateUser` flows: explicit `CN` / `Name` values still override the default, while leaving `CN` empty derives it from `username` or `displayName` according to `ldap.default_cn` (preserving `displayName` independently).
  - Updated the Create User form (`CreateUserPage`) with live mode-aware `Full Name (CN)` placeholders (`Auto from username` / `Auto: <value>`, EN & RU) reflecting the configured strategy while keeping manual override effortless.
  - Updated Helm chart (`values.yaml`, `templates/configmap.yaml`), `deploy/docker/docker-compose.example.yml`, `docs/CONFIGURATION.md`, and unit, UI, and live Samba AD integration tests.

## [0.5.0] - 2026-12-31

### Added
- **`otherMailbox` Support with Configurable Localized UI Label:**
  - Single-value `otherMailbox` user attribute support across **Create User**, **User Detail**, and **Users search** (`ListUsers` LDAP filter) with strict email address validation on both frontend (`isValidEmail`) and backend (`directory.ValidateEmail` / `ErrInvalidEmail` → HTTP `400 invalid_email`), supporting clearing the field via an empty string.
  - Built-in support in **Samba AD** (`supports_other_mailbox: true`) and automatic runtime schema discovery in **OpenLDAP** via `SchemaCache` / `ProbeSchemaAttributes` (attaching a compatible `AUXILIARY objectClass` when required and returning `ErrUnsupported` when absent from schema).
  - Hybrid localized field label configuration via `ui.fields.other_mailbox.label` in `config.yaml`, `config.ui.fields.otherMailbox.label` in Helm `values.yaml` / `ConfigMap`, and `UI_OTHER_MAILBOX_LABEL` environment variable — accepts either a plain string (used for all locales) or a per-language map (`{ en: "...", ru: "..." }`, plus optional `default` key) exposed via `GET /api/v1/me` (`ui.fields.other_mailbox.label`) with live locale switching and fallback to built-in `i18next` defaults (`Other Mailbox` / `Дополнительный e-mail`).
  - Full RBAC integration (`otherMailbox` in `visible_fields` / `editable_fields` / `required_fields`, added to the built-in `helpdesk` role's default editable list).
- **Documentation:** Updated `README.md`, `docs/SPEC.md`, `docs/CONFIGURATION.md`, Helm `values.yaml`, and `deploy/docker/docker-compose.example.yml` to document `otherMailbox`, localized UI field customization, and recent `v0.4.x`–`v0.5.0` capabilities.

## [0.4.1] - 2026-12-31

### Changed
- Removed the redundant **New User** (`/users/new`) link from the left sidebar navigation (`AppLayout`) in `operator` mode; user creation remains accessible via the **Dashboard** and **Users** page action buttons.

## [0.4.0] - 2026-12-31

### Added
- **Extended User Profile Editing & Runtime LDAP Schema Discovery:**
  - Full create/edit/search/RBAC support for `name` / `cn` (**Full Name (CN)**), `middleName` (**Middle Name**), `mobile` (**Mobile Phone**), `l` (**City**), `company` (added to default `helpdesk` editable fields and `ListUsers` search), and optional **`telegram`** (automatically shown only when defined in the directory schema).
  - In-place RDN renaming via LDAP `ModifyDNRequest` when changing `cn` / `name` in Samba AD (atomically updating `DN`, `cn`, and `name` while preserving `objectSID`, `objectGUID`, password, attributes, and group memberships, enforcing protected-object guardrails, and automatically updating the User Detail route to the new `id`), and in-place `cn` attribute update in OpenLDAP.
  - Runtime LDAP schema discovery module (`internal/directory/schema.go`) probing RootDSE → `subschemaSubentry` (RFC 4512 `attributeTypes` & `objectClasses`) and Samba AD `schemaNamingContext` with TTL caching, automatic `AUXILIARY objectClass` attachment in OpenLDAP when required, `supports_telegram` / `supports_middle_name` capability flags via `/api/v1/me`, and a `Telegram` capability badge on the Dashboard.
  - Editable **`GECOS`** field inside the POSIX / RFC2307 section on Create User and User Detail pages with 7-bit ASCII (`IA5String`) validation, helper hint, and `clear_gecos` support to clear existing values.
- **Avatar Modal Preload & Clear Workflow:**
  - Opening **Change photo** on User Detail or Create User now preloads the current avatar directly into the cropper (via same-origin `fetch` with automatic JPEG / transparent PNG format detection for server avatars, and non-destructive preview loading for local `blob:` URLs) for immediate additional cropping, zooming, rotating, or re-encoding, plus drag-and-drop directly over the editor.
  - Added **Clear image** button inside `AvatarUploadModal` with a **Restore current** undo option and explicit **Remove avatar** confirmation when clearing an existing photo.

## [0.3.0] - 2026-12-31

### Added
- **User Avatars with Interactive Crop & Resize:**
  - Zero-dependency HTML5 Canvas crop/zoom/rotate modal (`AvatarUploadModal`) supporting **JPEG** and **transparent PNG** output (with automatic format detection and checkerboard transparency preview).
  - Pure-Go server-side image processing (`internal/directory/avatar.go`) stripping EXIF/metadata, enforcing decompression-bomb limits, preserving PNG alpha transparency with premultiplied-alpha downscaling, and adaptively fitting output within configured size limits.
  - Configurable `avatar.max_size_px` / `AVATAR_MAX_SIZE_PX` (default `290`, range `32..1024`, supporting e.g. `448` or `512` px) and `avatar.max_bytes` / `AVATAR_MAX_BYTES` (default `102400` = 100 KiB for Samba AD `thumbnailPhoto`, range `8192..2097152`), wired into Helm (`config.avatar.*`), Docker Compose, `/api/v1/me`, and `docs/CONFIGURATION.md`.
  - Directory driver support for `thumbnailPhoto` (Samba AD) and `jpegPhoto` (OpenLDAP) with lightweight DN-only presence lookups in `ListUsers`, plus `GET/PUT/DELETE /api/v1/users/{id}/avatar` and `GET /api/v1/me/avatar` with `ETag`/`304 Not Modified`, RBAC field checks, protected-object guardrails, and CSP `img-src 'self' data: blob:`.
  - Reusable `UserAvatar` component with initials fallback integrated across User Detail (upload/change/remove), Users list, Create User, and the topbar profile header.
- **Organization vs Built-in/System Scope Filters & Clickable Dashboard Cards:**
  - Automatic Samba AD built-in/system object classification (`isCriticalSystemObject`, built-in `groupType`, system containers `CN=Builtin`/`CN=System`/`OU=Domain Controllers`, well-known RID `< 1000`, `DnsAdmins`/`DnsUpdateProxy`, and `dns-<dc>` service accounts) while keeping ordinary organization users and groups (including those in `CN=Users`) in the organization scope.
  - `scope` query parameter (`organization` / `all` / `system`) on `GET /api/v1/users` and `GET /api/v1/groups`, defaulting in the UI to **Organization** objects on Users, Groups, and Dashboard summary counts with URL-synced filter state, optional OpenLDAP group-kind filter, and `Built-in` badges.
  - Clickable Dashboard stat cards linking directly to filtered views (`/users`, `/users?status=enabled`, `/users?status=disabled`, `/users?status=locked`, `/groups`).
- **Role Builder UX & Testing Expansion:**
  - Third **`Helm values.yaml`** export tab (`helm_values_yaml` / `rolesYAML: |` block) in RBAC API and Role Builder plus a stateless deployment guide notice after successful server validation.
  - Frontend test suite using **Vitest 5 + React Testing Library** (13 test suites / 33 tests) integrated into Woodpecker CI (`web check & build`) and `Makefile` (`test-web`).
  - Expanded Go unit and live integration test suites across `cmd/ldapforge`, `web`, `internal/audit`, `internal/metrics`, `internal/rbac`, `internal/auth` (in-process RSA-2048 OIDC IdP), `internal/config`, `internal/api`, `internal/directory`, `sambaad`, and `openldap` (lifting overall Go coverage from 33.6% to 75.5%).

### Changed
- Renamed Dashboard stat card labels to **Total Users** / **Active** (**Пользователей всего** / **Активных**) and the sidebar mode badge from **Full Tree Mode** / **Полное дерево** to **Directory Mode** / **Режим каталога**.
- Updated `docs/SPEC.md` to reflect implemented capabilities through `v0.3.0`.

## [0.2.0] - 2026-12-30

### Added
- Optional POSIX **User Private Group (UPG)** mode (`posix.user_private_group` / `POSIX_USER_PRIVATE_GROUP`, Helm `config.posix.userPrivateGroup`) setting `gidNumber = uidNumber` for newly created POSIX users without creating duplicate AD groups (designed for Linux hosts running SSSD with `auto_private_groups = hybrid` or `true`).
- Per-user `user_private_group` override in `POST /api/v1/users`, exposed `directory.posix.user_private_group` and `default_gid` via `/api/v1/me`, **User Private Group (`GID = UID`)** checkbox on the Create User page, **`= UID`** shortcut on the User Detail page, and `UPG (GID=UID)` badge on the Dashboard.
- Cross-type POSIX ID collision protection (`AllocateNextPOSIXIDExcluding`) ensuring UPG user `uidNumber` allocation and validation avoid existing group `gidNumber` values (and group GID auto-allocation avoids existing user `uidNumber` values when UPG mode is enabled), plus a startup warning if `uid_min..uid_max` and `gid_min..gid_max` overlap.
- Comprehensive **POSIX / RFC2307 & User Private Groups (SSSD)** documentation in `docs/CONFIGURATION.md` explaining AD/Samba AD `sAMAccountName` uniqueness constraints, SSSD `auto_private_groups = hybrid / true` setup, disjoint UID/GID allocation ranges, and Winbind notes.

### Fixed
- Added `[overflow-wrap:anywhere]` to error alerts on Create User and Create Group modals so long LDAP DNs inside conflict diagnostics wrap cleanly.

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

[Unreleased]: https://github.com/tkushnir/ldapforge/compare/v0.7.0...HEAD
[0.7.0]: https://github.com/tkushnir/ldapforge/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/tkushnir/ldapforge/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/tkushnir/ldapforge/compare/v0.4.1...v0.5.0
[0.4.1]: https://github.com/tkushnir/ldapforge/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/tkushnir/ldapforge/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/tkushnir/ldapforge/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/tkushnir/ldapforge/compare/v0.1.2...v0.2.0
[0.1.2]: https://github.com/tkushnir/ldapforge/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/tkushnir/ldapforge/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/tkushnir/ldapforge/releases/tag/v0.1.0

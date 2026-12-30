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
| `LDAP_UPN_DOMAIN` | derived from BaseDN | Samba AD UPN suffix (e.g. `corp.local`) |
| `LDAP_PAGE_SIZE` | `500` | RFC 2696 paged search page size |
| `OPENLDAP_GROUP_CLASS` | `groupOfNames` | Default group class for OpenLDAP (`groupOfNames` or `posixGroup`) |
| `POSIX_MODE` | `disabled` (AD) / `rfc2307` (OpenLDAP) | `disabled` (SSSD/RID) or `rfc2307` |
| `POSIX_AUTO_ALLOCATE` | `true` | Auto-allocate next free UID/GID when omitted |
| `POSIX_UID_MIN` / `POSIX_UID_MAX` | `10000` / `60000` | Allocation bounds for `uidNumber` |
| `POSIX_GID_MIN` / `POSIX_GID_MAX` | `10000` / `60000` | Allocation bounds for `gidNumber` |
| `POSIX_DEFAULT_SHELL` | `/bin/bash` | Default `loginShell` |
| `POSIX_HOME_DIR_TEMPLATE` | `/home/{{.Username}}` | Template for `unixHomeDirectory` / `homeDirectory` |
| `POSIX_NIS_DOMAIN` | `""` | Optional Samba AD `msSFU30NisDomain` value written alongside RFC2307 POSIX attributes |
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

# Samba AD Least-Privilege Service Account Delegation

Because LDAPForge executes directory actions via a dedicated Service Account (for both OIDC and direct LDAP login), avoid assigning `Domain Admins` to the service account in production. Instead, create a dedicated account and delegate rights only on the OUs LDAPForge manages.

## 1. Create the Service Account

On a Samba AD Domain Controller:

```bash
samba-tool user create svc-ldapforge 'StrongRandomServicePassword!' \
  --description="LDAPForge Directory Service Account"
samba-tool user setexpiry svc-ldapforge --noexpiry
```

## 2. Create Dedicated Management OUs

```bash
samba-tool ou create "OU=ManagedUsers,DC=corp,DC=local"
samba-tool ou create "OU=ManagedGroups,DC=corp,DC=local"
samba-tool ou create "OU=Disabled,DC=corp,DC=local"
```

## 3. Delegate Permissions on Target OUs

Grant `svc-ldapforge` delegated permissions on `OU=ManagedUsers`, `OU=ManagedGroups`, and `OU=Disabled`:
- **Create, delete, and manage user accounts** (including `Reset Password` extended right `00299570-246d-11d0-a768-00aa006e0529`, write `userAccountControl`, write `lockoutTime`, write `pwdLastSet`, write `accountExpires`, and RFC2307 attributes if enabled).
- **Create, delete, and manage groups** (write `member` on delegated groups).
- **Create, rename, and delete OUs** inside delegated subtrees (if Admin OU management is used).

Using `samba-tool delegation` / `samba-tool dsacl set` (or RSAT Active Directory Users and Computers -> **Delegate Control** wizard on each OU):

```bash
# Example: grant full control over OU=ManagedUsers to svc-ldapforge (replace SID with actual account SID)
SVC_SID=$(samba-tool user show svc-ldapforge --attributes=objectSid | awk '/objectSid:/{print $2}')

samba-tool dsacl set \
  --objectdn="OU=ManagedUsers,DC=corp,DC=local" \
  --sddl="(OA;CI;CR;00299570-246d-11d0-a768-00aa006e0529;bf967aba-0de6-11d0-a285-00aa003049e2;${SVC_SID})(A;CI;CCDCWPWD;;;${SVC_SID})"
```

## 4. Verify LDAPS & CA Certificate

Export Samba AD's CA certificate (by default `/var/lib/samba/private/tls/ca.pem` or your corporate PKI root CA) and mount it into LDAPForge via `LDAP_CA_CERT_FILE` (or Helm `tls.existingCAConfigMap`). Never disable TLS verification in production.

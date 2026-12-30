#!/bin/bash
set -euo pipefail

REALM="${SAMBA_REALM:-LAB.LOCAL}"
DOMAIN="${SAMBA_DOMAIN:-LAB}"
ADMIN_PASS="${SAMBA_ADMIN_PASS:-AdminPass123!}"
CERTS_DIR="${CERTS_DIR:-/certs}"

if [ ! -f /etc/samba/smb.conf ]; then
  echo "[samba-ad] Provisioning Samba AD DC for ${REALM} with RFC2307..."
  rm -rf /var/lib/samba/private/* /var/lib/samba/sysvol/*

  samba-tool domain provision \
    --use-rfc2307 \
    --host-name=dc1 \
    --realm="${REALM}" \
    --domain="${DOMAIN}" \
    --server-role=dc \
    --dns-backend=SAMBA_INTERNAL \
    --adminpass="${ADMIN_PASS}" \
    --option="vfs objects = dfs_samba4 acl_tdb" \
    --option="dns forwarder = 1.1.1.1" \
    --option="dns update command = /bin/true" \
    --option="tls enabled = yes" \
    --option="tls cafile = /var/lib/samba/private/tls/ca.pem" \
    --option="tls certfile = /var/lib/samba/private/tls/cert.pem" \
    --option="tls keyfile = /var/lib/samba/private/tls/key.pem"

  cp /var/lib/samba/private/krb5.conf /etc/krb5.conf

  # Install shared dev CA and server cert with strict Samba permissions
  mkdir -p /var/lib/samba/private/tls
  cp "${CERTS_DIR}/ca.crt" /var/lib/samba/private/tls/ca.pem
  cp "${CERTS_DIR}/samba-ad.crt" /var/lib/samba/private/tls/cert.pem
  cp "${CERTS_DIR}/samba-ad.key" /var/lib/samba/private/tls/key.pem
  chmod 644 /var/lib/samba/private/tls/ca.pem /var/lib/samba/private/tls/cert.pem
  chmod 600 /var/lib/samba/private/tls/key.pem

  # Seed OUs, groups, and users offline into LDB
  echo "[samba-ad] Seeding OUs, groups, and test accounts..."
  samba-tool ou create "OU=Employees,DC=lab,DC=local" --description="Company Employees"
  samba-tool ou create "OU=IT,DC=lab,DC=local" --description="IT Department"
  samba-tool ou create "OU=Groups,DC=lab,DC=local" --description="Managed Groups"
  samba-tool ou create "OU=Disabled,DC=lab,DC=local" --description="Disabled Users Archive"

  samba-tool group add "LDAPForge-Admins" --groupou="OU=Groups" --description="LDAPForge full administrators"
  samba-tool group add "Helpdesk" --groupou="OU=Groups" --description="Helpdesk password & lockout operators"
  samba-tool group add "HR-Operators" --groupou="OU=Groups" --description="HR onboarding operators"
  samba-tool group add "All-Staff" --groupou="OU=Groups" --description="All employees group" --gid-number=10000 --nis-domain=lab
  samba-tool group add "VPN-Users" --groupou="OU=Groups" --description="Remote VPN access" --gid-number=10001 --nis-domain=lab

  # Service account for LDAPForge
  samba-tool user create svc-ldapforge "SvcPass123!" --use-username-as-cn --given-name="Service" --surname="LDAPForge" --description="LDAPForge Service Account"
  samba-tool user setexpiry svc-ldapforge --noexpiry
  samba-tool group addmembers "Domain Admins" svc-ldapforge

  # Interactive test accounts
  samba-tool user create adminuser "AdminPass123!" --use-username-as-cn --userou="OU=IT" --given-name="Alex" --surname="Admin" --mail-address="admin@lab.local"
  samba-tool group addmembers "LDAPForge-Admins" adminuser

  samba-tool user create helpdeskuser "HelpPass123!" --use-username-as-cn --userou="OU=IT" --given-name="Hannah" --surname="Helpdesk" --mail-address="helpdesk@lab.local"
  samba-tool group addmembers "Helpdesk" helpdeskuser

  samba-tool user create hrop "OperatorPass123!" --use-username-as-cn --userou="OU=Employees" --given-name="Helen" --surname="HR" --mail-address="hr@lab.local"
  samba-tool group addmembers "HR-Operators" hrop

  samba-tool user create alice "AlicePass123!" --use-username-as-cn --userou="OU=Employees" \
    --given-name="Alice" --surname="Smith" --mail-address="alice@lab.local" \
    --uid-number=10001 --gid-number=10000 --unix-home=/home/alice --login-shell=/bin/bash --nis-domain=lab
  samba-tool group addmembers "All-Staff" alice

  echo "[samba-ad] Provisioning & seeding complete."
fi

exec samba -F --no-process-group --debug-stdout

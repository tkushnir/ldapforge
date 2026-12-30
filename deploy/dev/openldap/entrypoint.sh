#!/bin/bash
set -euo pipefail

# OpenLDAP 2.5 allocates an fd table proportional to RLIMIT_NOFILE; cap it for Docker 28+
ulimit -n 1024

CERTS_DIR="${CERTS_DIR:-/certs}"

if [ ! -f /etc/ldap/slapd.d/cn=config.ldif ]; then
  echo "[openldap] Initializing slapd.d with TLS, memberOf, refint, and ppolicy..."
  mkdir -p /etc/ldap/slapd.d /var/lib/ldap /etc/ldap/certs /run/slapd

  cp "${CERTS_DIR}/ca.crt" /etc/ldap/certs/ca.crt
  cp "${CERTS_DIR}/openldap.crt" /etc/ldap/certs/openldap.crt
  cp "${CERTS_DIR}/openldap.key" /etc/ldap/certs/openldap.key
  chown -R openldap:openldap /etc/ldap/certs /etc/ldap/slapd.d /var/lib/ldap /run/slapd
  chmod 644 /etc/ldap/certs/ca.crt /etc/ldap/certs/openldap.crt
  chmod 600 /etc/ldap/certs/openldap.key

  PW_HASH="$(slappasswd -s "AdminPass123!")"

  cat > /tmp/config.ldif <<EOF
dn: cn=config
objectClass: olcGlobal
cn: config
olcPidFile: /run/slapd/slapd.pid
olcArgsFile: /run/slapd/slapd.args
olcTLSCACertificateFile: /etc/ldap/certs/ca.crt
olcTLSCertificateFile: /etc/ldap/certs/openldap.crt
olcTLSCertificateKeyFile: /etc/ldap/certs/openldap.key

dn: cn=module{0},cn=config
objectClass: olcModuleList
cn: module{0}
olcModulePath: /usr/lib/ldap
olcModuleLoad: back_mdb
olcModuleLoad: memberof
olcModuleLoad: refint
olcModuleLoad: ppolicy

dn: cn=schema,cn=config
objectClass: olcSchemaConfig
cn: schema

include: file:///etc/ldap/schema/core.ldif
include: file:///etc/ldap/schema/cosine.ldif
include: file:///etc/ldap/schema/nis.ldif
include: file:///etc/ldap/schema/inetorgperson.ldif

dn: olcDatabase={-1}frontend,cn=config
objectClass: olcDatabaseConfig
objectClass: olcFrontendConfig
olcDatabase: {-1}frontend

dn: olcDatabase={1}mdb,cn=config
objectClass: olcDatabaseConfig
objectClass: olcMdbConfig
olcDatabase: {1}mdb
olcSuffix: dc=lab,dc=local
olcRootDN: cn=admin,dc=lab,dc=local
olcRootPW: ${PW_HASH}
olcDbDirectory: /var/lib/ldap
olcDbIndex: objectClass eq
olcDbIndex: uid,cn,mail eq,sub
olcDbIndex: uidNumber,gidNumber eq
olcAccess: {0}to attrs=userPassword by self write by anonymous auth by dn.exact="cn=admin,dc=lab,dc=local" write by * none
olcAccess: {1}to * by dn.exact="cn=admin,dc=lab,dc=local" write by users read by * none

dn: olcOverlay={0}memberof,olcDatabase={1}mdb,cn=config
objectClass: olcOverlayConfig
objectClass: olcMemberOf
olcOverlay: {0}memberof
olcMemberOfDangling: ignore
olcMemberOfRefInt: TRUE
olcMemberOfGroupOC: groupOfNames
olcMemberOfMemberAD: member
olcMemberOfMemberOfAD: memberOf

dn: olcOverlay={1}refint,olcDatabase={1}mdb,cn=config
objectClass: olcOverlayConfig
objectClass: olcRefintConfig
olcOverlay: {1}refint
olcRefintAttribute: memberof
olcRefintAttribute: member
olcRefintAttribute: manager
olcRefintAttribute: owner

dn: olcOverlay={2}ppolicy,olcDatabase={1}mdb,cn=config
objectClass: olcOverlayConfig
objectClass: olcPPolicyConfig
olcOverlay: {2}ppolicy
olcPPolicyDefault: cn=default,ou=policies,dc=lab,dc=local
EOF

  slapadd -F /etc/ldap/slapd.d -n 0 -l /tmp/config.ldif

  cat > /tmp/seed.ldif <<EOF
dn: dc=lab,dc=local
objectClass: top
objectClass: dcObject
objectClass: organization
o: Lab Corp
dc: lab

dn: ou=policies,dc=lab,dc=local
objectClass: top
objectClass: organizationalUnit
ou: policies

dn: cn=default,ou=policies,dc=lab,dc=local
objectClass: top
objectClass: device
objectClass: pwdPolicy
cn: default
pwdAttribute: userPassword
pwdMinLength: 8
pwdLockout: TRUE
pwdMaxFailure: 5

dn: ou=users,dc=lab,dc=local
objectClass: top
objectClass: organizationalUnit
ou: users

dn: ou=employees,dc=lab,dc=local
objectClass: top
objectClass: organizationalUnit
ou: employees

dn: ou=groups,dc=lab,dc=local
objectClass: top
objectClass: organizationalUnit
ou: groups

dn: ou=disabled,dc=lab,dc=local
objectClass: top
objectClass: organizationalUnit
ou: disabled

dn: uid=adminuser,ou=users,dc=lab,dc=local
objectClass: top
objectClass: person
objectClass: organizationalPerson
objectClass: inetOrgPerson
objectClass: posixAccount
objectClass: shadowAccount
uid: adminuser
cn: Alex Admin
sn: Admin
givenName: Alex
displayName: Alex Admin
mail: admin@lab.local
uidNumber: 10000
gidNumber: 10000
homeDirectory: /home/adminuser
loginShell: /bin/bash
userPassword: ${PW_HASH}

dn: uid=alice,ou=employees,dc=lab,dc=local
objectClass: top
objectClass: person
objectClass: organizationalPerson
objectClass: inetOrgPerson
objectClass: posixAccount
objectClass: shadowAccount
uid: alice
cn: Alice Smith
sn: Smith
givenName: Alice
displayName: Alice Smith
mail: alice@lab.local
uidNumber: 10001
gidNumber: 10000
homeDirectory: /home/alice
loginShell: /bin/bash
userPassword: ${PW_HASH}

dn: cn=LDAPForge-Admins,ou=groups,dc=lab,dc=local
objectClass: top
objectClass: groupOfNames
cn: LDAPForge-Admins
description: Full LDAPForge Administrators
member: uid=adminuser,ou=users,dc=lab,dc=local

dn: cn=All-Staff,ou=groups,dc=lab,dc=local
objectClass: top
objectClass: groupOfNames
cn: All-Staff
description: Company staff group
member: uid=alice,ou=employees,dc=lab,dc=local

dn: cn=devs,ou=groups,dc=lab,dc=local
objectClass: top
objectClass: posixGroup
cn: devs
description: POSIX Developers Group
gidNumber: 10001
memberUid: alice
EOF

  slapadd -F /etc/ldap/slapd.d -n 1 -l /tmp/seed.ldif
  rm -f /tmp/config.ldif /tmp/seed.ldif
  chown -R openldap:openldap /etc/ldap/slapd.d /var/lib/ldap /run/slapd
  echo "[openldap] Initialization complete."
fi

exec slapd -u openldap -g openldap -F /etc/ldap/slapd.d -h "ldap:/// ldaps:///" -d stats

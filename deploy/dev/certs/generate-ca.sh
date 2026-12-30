#!/bin/sh
set -eu

OUT_DIR="${1:-/certs}"
mkdir -p "$OUT_DIR"

if [ -f "$OUT_DIR/ca.crt" ] && [ -f "$OUT_DIR/samba-ad.crt" ] && [ -f "$OUT_DIR/openldap.crt" ]; then
  echo "Dev certificates already exist in $OUT_DIR"
  exit 0
fi

echo "Generating LDAPForge dev Root CA and server TLS certificates..."

openssl genrsa -out "$OUT_DIR/ca.key" 2048
openssl req -x509 -new -nodes -key "$OUT_DIR/ca.key" -sha256 -days 365 \
  -subj "/CN=LDAPForge Dev Root CA" \
  -out "$OUT_DIR/ca.crt"

# Samba AD DC cert
cat > "$OUT_DIR/samba-ad.ext" <<'EOF'
authorityKeyIdentifier=keyid,issuer
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:samba-ad,DNS:dc1.lab.local,DNS:localhost,IP:127.0.0.1
EOF
openssl genrsa -out "$OUT_DIR/samba-ad.key" 2048
openssl req -new -key "$OUT_DIR/samba-ad.key" -subj "/CN=dc1.lab.local" -out "$OUT_DIR/samba-ad.csr"
openssl x509 -req -in "$OUT_DIR/samba-ad.csr" -CA "$OUT_DIR/ca.crt" -CAkey "$OUT_DIR/ca.key" \
  -CAcreateserial -out "$OUT_DIR/samba-ad.crt" -days 365 -sha256 -extfile "$OUT_DIR/samba-ad.ext"

# OpenLDAP cert
cat > "$OUT_DIR/openldap.ext" <<'EOF'
authorityKeyIdentifier=keyid,issuer
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:openldap,DNS:localhost,IP:127.0.0.1
EOF
openssl genrsa -out "$OUT_DIR/openldap.key" 2048
openssl req -new -key "$OUT_DIR/openldap.key" -subj "/CN=openldap" -out "$OUT_DIR/openldap.csr"
openssl x509 -req -in "$OUT_DIR/openldap.csr" -CA "$OUT_DIR/ca.crt" -CAkey "$OUT_DIR/ca.key" \
  -CAcreateserial -out "$OUT_DIR/openldap.crt" -days 365 -sha256 -extfile "$OUT_DIR/openldap.ext"

rm -f "$OUT_DIR"/*.csr "$OUT_DIR"/*.ext "$OUT_DIR"/*.srl
chmod 644 "$OUT_DIR"/ca.crt "$OUT_DIR"/samba-ad.crt "$OUT_DIR"/openldap.crt
chmod 644 "$OUT_DIR"/samba-ad.key "$OUT_DIR"/openldap.key
echo "Dev certificates generated successfully."

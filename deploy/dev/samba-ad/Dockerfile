FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
      samba \
      samba-ad-dc \
      samba-ad-provision \
      samba-dsdb-modules \
      samba-vfs-modules \
      winbind \
      krb5-user \
      ldap-utils \
      ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && rm -f /etc/samba/smb.conf

COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

EXPOSE 389 636
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]

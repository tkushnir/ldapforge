FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
      slapd \
      ldap-utils \
      ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && rm -rf /etc/ldap/slapd.d/* /var/lib/ldap/*

COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

EXPOSE 389 636
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]

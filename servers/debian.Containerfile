FROM docker.io/library/debian:13-slim
RUN apt-get -qq update && DEBIAN_FRONTEND=noninteractive apt-get -qq install -y --no-install-recommends slapd >/dev/null && rm -rf /var/lib/apt/lists/*
ENV SCHEMA=/etc/ldap/schema MODULES=/usr/lib/ldap
COPY slapd.sh /slapd.sh
CMD ["sh", "/slapd.sh"]

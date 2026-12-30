FROM docker.io/library/centos:7
RUN sed -i -e '/^mirrorlist/d' -e 's|^#baseurl=http://mirror.centos.org|baseurl=https://vault.centos.org|' /etc/yum.repos.d/CentOS-*.repo && yum -q -y install openldap-servers >/dev/null && yum clean all >/dev/null
ENV SCHEMA=/etc/openldap/schema MODULES=
COPY slapd.sh /slapd.sh
CMD ["sh", "/slapd.sh"]

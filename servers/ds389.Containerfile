FROM registry.fedoraproject.org/fedora:44
RUN dnf -q -y install --setopt=install_weak_deps=False 389-ds-base openldap-clients >/dev/null && dnf clean all >/dev/null
# The folders and links of the project's own container image.
RUN mkdir -p /data/config /data/ssca /data/run && ln -s /data/config /etc/dirsrv/slapd-localhost && ln -s /data/ssca /etc/dirsrv/ssca && rm -rf /var/run/dirsrv && ln -s /data/run /var/run/dirsrv
COPY ds389.sh /ds389.sh
CMD ["bash", "/ds389.sh"]

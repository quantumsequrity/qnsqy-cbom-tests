FROM registry.fedoraproject.org/fedora:44
RUN dnf -q -y install --setopt=install_weak_deps=False samba-dc samba-dc-provision samba-winbind krb5-server >/dev/null && dnf clean all >/dev/null
COPY samba.sh /samba.sh
CMD ["bash", "/samba.sh"]

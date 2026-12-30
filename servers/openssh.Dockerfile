# An OpenSSH server for one case. Which key exchange it allows comes with the command line.
ARG ALPINE=3.25
FROM alpine:${ALPINE}
RUN apk add --no-cache openssh && ssh-keygen -A && adduser -D tester
ENTRYPOINT ["/usr/sbin/sshd", "-D", "-e", "-o", "LogLevel=DEBUG1", "-o", "MaxStartups=400:30:800"]

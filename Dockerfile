# step-ca twice, as released and built from pull request 2890, with the released "step" and an OpenSSL client.
FROM docker.io/library/golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
ADD https://github.com/smallstep/certificates.git#5622b2e5d9aee734fcc7024d7f267f88819c57d5 /src
RUN cd /src && go version && CGO_ENABLED=0 go build -ldflags "-X main.Version=2890-at-5622b2e" -o /step-ca-2890 ./cmd/step-ca

FROM docker.io/alpine/openssl:3.5.10@sha256:f401ae0371b85a817461243aed367f9381e71189c284c8939d6f0addd97ab002 AS openssl

FROM docker.io/smallstep/step-ca:0.31.0@sha256:6ff9152b060fda4002b866be24f483d2ec306e73ddcf5be7a6b0dea0c4da296a
COPY --from=openssl /usr/bin/openssl /usr/bin/openssl
COPY --from=build /step-ca-2890 /usr/local/bin/step-ca-2890
COPY trial.sh /trial.sh
ENTRYPOINT ["bash", "/trial.sh"]

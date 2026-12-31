# The trial: it needs nothing but Go. The released programs come from GitHub and are checked against their SHA-256.
FROM docker.io/library/golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS trial
COPY trial.go /src/
RUN cd /src && CGO_ENABLED=0 GOTOOLCHAIN=local go build -trimpath -o /trial trial.go
ADD https://github.com/openai/tunnel-client/releases/download/v0.0.23/tunnel-client-v0.0.23-linux-amd64.zip /v0.0.23.zip
ADD https://github.com/openai/tunnel-client/releases/download/v0.0.22/tunnel-client-v0.0.22-linux-amd64.zip /v0.0.22.zip
RUN echo "efec9415c4a565f569d93cb535782428bf53d0ec9566afbb80a352e8525c192f  /v0.0.23.zip" | sha256sum -c && \
    echo "6705617905a007c3985e97833d809d451777ad6288d64d5fcbc08295db644f60  /v0.0.22.zip" | sha256sum -c && \
    unzip -q /v0.0.23.zip -d /v0.0.23 && unzip -q /v0.0.22.zip -d /v0.0.22

FROM docker.io/library/debian:13-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
COPY --from=trial /trial /trial
COPY --from=trial /v0.0.23 /v0.0.23
COPY --from=trial /v0.0.22 /v0.0.22
CMD ["/trial"]

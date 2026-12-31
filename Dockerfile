# The trial is compiled inside Tailscale's source at one commit, because it uses Tailscale's own test servers.
FROM docker.io/library/golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS trial
RUN apk add --no-cache git
ARG COMMIT=b3c6c81757947c70eb17104a2c5403dfbf3580a5
RUN git init -q /src && cd /src && git fetch -q --depth 1 https://github.com/tailscale/tailscale.git $COMMIT && git checkout -q FETCH_HEAD && git log -1 --format='%H %cI %s'
COPY trial_test.go /src/tstest/pqtrial/
RUN cd /src && CGO_ENABLED=0 GOTOOLCHAIN=local go test -c -trimpath -o /trial ./tstest/pqtrial

# The released programs from Docker Hub, by version and digest.
FROM docker.io/tailscale/tailscale:v1.106.6@sha256:b6f00ab1c0a8423591e587847c58ac21f64c043fc644a161a7f85791dbd94f45 AS stable
FROM docker.io/tailscale/tailscale:unstable-v1.107.297@sha256:a8d1fd0e717a61f85a5f7597f5f11ae9dd8d2b3699e42a9d954f221bb2c24898 AS unstable

# Debian 13 has OpenSSL 3.5, the client of the trial.
FROM docker.io/library/debian:13-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends openssl > /dev/null && openssl version
COPY --from=stable /usr/local/bin/tailscale /usr/local/bin/tailscaled /1.106.6/
COPY --from=unstable /usr/local/bin/tailscale /usr/local/bin/tailscaled /1.107.297/
COPY --from=trial /trial /trial
CMD ["/trial"]

FROM debian:13@sha256:44d3090379a2b9c3035efbb6c4176fcd8f10c4ee8cb929b545126f6dc320b02f
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends gcc libc6-dev libssl-dev > /dev/null
COPY openssl.c /
RUN gcc -std=c11 -Wall -Wextra -Werror -O2 -o /openssl-check /openssl.c -lcrypto
ENTRYPOINT ["/openssl-check"]

# Tailscale Serve and Funnel with GODEBUG=tlskex=pq

Go 1.27.5 has a [setting](https://github.com/golang/go/blob/f5502b774a978526436e7e00b1ddcdd37467d183/doc/godebug.md?plain=1#L181-L195) that allows a whole program only TLS 1.3 with a post-quantum key exchange: `GODEBUG=tlskex=pq` in its environment. This trial shows what it does to `tailscaled`.

Two released programs from Docker Hub, by digest: 1.106.6, built with Go 1.27.4, and 1.107.297 of the unstable track, built with Go 1.27.5. They get a small tailnet of their own, in a container that has only a loopback: control server, DERP server and certificate authority are the ones that Tailscale's source has for its tests, taken at commit `b3c6c817`. No server of Tailscale takes part.

What must come out, for Serve and for Funnel alike (the client is OpenSSL 3.5):

| client offers | 1.106.6 with the setting | 1.107.297 without it | 1.107.297 with the setting |
|---|---|---|---|
| X25519MLKEM768 | HTTP 200 | HTTP 200 | HTTP 200 |
| only X25519 | HTTP 200 | HTTP 200 | refused, alert 40 |
| only P-384 | HTTP 200 | HTTP 200 | refused, alert 40 |
| only TLS 1.2 | HTTP 200 | HTTP 200 | refused, alert 70 |

For Funnel, the trial does the part of Tailscale's relay: it asks the node for `/v0/ingress` over the tailnet and passes the bytes on, as [Tailscale's own test](https://github.com/tailscale/tailscale/blob/b3c6c81757947c70eb17104a2c5403dfbf3580a5/tsnet/tsnet_test.go#L1977-L2025) does.

Then one other server at a time offers only X25519. With the setting, the login, the DERP connection and the order of a certificate fail. Without it they work. These are the controls.

## A backend behind Serve, and the renewal of a certificate

Two more connections of 1.107.297, each without and with the setting:

| | without it | with it |
|---|---|---|
| Serve has a backend at `https+insecure://` or `https://` that offers only X25519MLKEM768 | HTTP 200 | HTTP 200 |
| the same, the backend offers only X25519 | HTTP 200 | HTTP 502 |
| the certificate authority checks the node through Funnel (tls-alpn-01) and offers X25519MLKEM768, X25519, P-256 and P-384 | renewed | renewed |
| the same, it offers only X25519, P-256 and P-384 | renewed | refused, alert 40, then renewed by dns-01 |

The check is the one of [RFC 8737](https://www.rfc-editor.org/rfc/rfc8737): the authority speaks only `acme-tls/1`, and the certificate that the node shows must hold the value that follows from the key of its account and the token. Tailscale's test authority offers one way at a time, so the trial lets it offer dns-01 in the order after a refusal. The DNS record itself is not looked at.

## To repeat it

With docker or podman:

    docker build -t tailscale-pq .
    docker run --rm --network none tailscale-pq

It prints one line for each case and ends with `planned 61, measured 61, as expected 61`. If a line differs or is missing, it fails. All keys are made in the container and go away with it.

Not tried: a real tailnet, Tailscale's own servers, Let's Encrypt, domains of one's own with Funnel, macOS and Windows.

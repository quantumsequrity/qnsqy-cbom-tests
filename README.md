# tunnel-client with GODEBUG=tlskex=pq

Can the released `tunnel-client` be told to refuse a server that has no post-quantum key exchange? Version 0.0.23 is built with Go 1.27.5, and that Go knows [the setting `tlskex=pq`](https://github.com/golang/go/blob/f5502b774a978526436e7e00b1ddcdd37467d183/doc/godebug.md?plain=1#L181-L195).

`trial.go` starts the program from the release page (linux-amd64, checked against its SHA-256) against small TLS servers on 127.0.0.1 and writes down what both sides saw:

1. A control plane with one kind of key exchange at a time: X25519MLKEM768, a mix, only X25519, only P-384, only TLS 1.2. Each once without and once with the setting. With it, the last three must be refused: no handshake is finished and no request arrives.
2. What the client offers in its first message.
3. The other connections of the same process: an HTTPS MCP server, an HTTPS proxy. And whether the client still polls the control plane when the MCP server is refused.
4. The programs that it starts: a stdio MCP server and the bundled `cloudflared`.
5. Controls: version 0.0.22 (Go 1.27.4) ignores the setting, a wrong value stops version 0.0.23 at once.

To repeat it, with docker or podman on an amd64 machine:

    docker build -t tunnel-client-pq .
    docker run --rm --network none tunnel-client-pq

It takes a little more than a minute, prints one line for each case and ends with `planned 28, measured 28, as expected 28`. If a line differs or is missing, it fails.

The container has only a loopback, so nothing reaches OpenAI or Cloudflare. The API key and the tunnel token in the trial are made up, the certificate is made at the start and its key stays in memory.

Not tried: a real tunnel, macOS and Windows, Harpoon, an OAuth server.

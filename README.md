# Two nuclei templates for old elliptic curves and Diffie-Hellman groups, tried with the TLS servers that people run

[nuclei-templates 18923](https://github.com/projectdiscovery/nuclei-templates/pull/18923) adds `tls-deprecated-elliptic-curve` and `tls-deprecated-dh-dsa`. Its author tried them with `openssl s_server`. This trial asks
whether they also give the right answer with other TLS libraries.

**How it works.** Every server is started on GitHub's own machine and listens on 127.0.0.1. No other host is asked. Each one is asked twice:

1. The truth: `openssl s_client` 3.5 (3.6 on Windows), one handshake for each curve and TLS version, and `openssl x509` for the certificates. Only a line "Cipher is" with a name counts as accepted.
2. nuclei 3.11.1 from its release, with the two templates at commit 377659b02f98a04cb0e9c54fb15b4e058a093e59.

A case also has to be what its name says: "TLS 1.3 only", "needs SNI" or "cookie in the HelloRetryRequest" is proved with OpenSSL before the templates are asked.

nuclei 3.11.1 does not run JavaScript templates without a signature, so the run signs its own copy with a key that it makes itself (`nuclei -sign`). That adds one line at the end of the file.

**Files.** `try.py` has the servers and the cases, `ask.py` asks OpenSSL and nuclei, `count.py` puts the jobs together, `prepare.sh` makes the certificates, `servers/` holds the small programs for Go, Java, rustls and Windows.
The workflow is `.github/workflows/nuclei-tls-templates.yml`. To repeat it, copy this branch into any repository on GitHub and press "Run workflow". It needs no secrets.

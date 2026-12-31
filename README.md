# ML-DSA signed tokens from authentik, in oauth2-proxy and nginx

For [oauth2-proxy pull request 3644](https://github.com/oauth2-proxy/oauth2-proxy/pull/3644) and [authentik issue 21768](https://github.com/goauthentik/authentik/issues/21768).

authentik 2026.11 can sign its OpenID Connect tokens with ML-DSA, a post-quantum signature. These tokens are larger, and the program that receives them has to know the algorithm. This trial starts the official authentik 2026.11.1 server on one of GitHub's machines and follows one user through whole sign-ins, once for each of five signing keys: RSA (RS256), P-256 (ES256), ML-DSA-44, ML-DSA-65 and ML-DSA-87.

1. **The tokens**: how large are the ID token and the access token, does the published key have the form of [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html), and does OpenSSL 3.5 accept the signatures with that key, and refuse them after one changed character?
2. **oauth2-proxy 7.15.6**, the released image: does the sign-in work?
3. **oauth2-proxy built from pull request 3644** (commit be2da464, Go 1.27.5): does it work, how many session cookies does it set, and how large are they together?
4. **nginx 1.30.9 in front of it**: with its own buffer sizes, with larger ones (`trial/nginx.conf`), and with the sessions of oauth2-proxy in Redis instead of cookies.

## What came out

90 of 90 cases as expected ([run of 31 December 2026](https://github.com/quantumsequrity/qnsqy-cbom-tests/actions/runs/52921561553), its log has one line for each case). OpenSSL verified all ten tokens and refused each of them after one changed character. Sizes in bytes:

| signing key | ID token | access token | oauth2-proxy 7.15.6 | pull request 3644 | session cookies | Cookie header | with Redis |
|---|---:|---:|---|---|---:|---:|---:|
| RS256 | 1,727 | 1,899 | signed in | signed in | 1 | 3,614 | 190 |
| ES256 | 1,130 | 1,302 | signed in | signed in | 1 | 2,014 | 190 |
| ML-DSA-44 | 4,281 | 4,453 | HTTP 500 | signed in | 3 | 10,424 | 190 |
| ML-DSA-65 | 5,466 | 5,638 | HTTP 500 | signed in | 4 | 13,634 | 190 |
| ML-DSA-87 | 7,224 | 7,396 | HTTP 500 | signed in | 5 | 18,384 | 190 |

- With `--oidc-enabled-signing-alg=ML-DSA-44` (65, 87) the released version does not start, the pull request signs in.
- nginx with its own buffer sizes, sessions in cookies: for the three ML-DSA keys the sign-in ends with HTTP 502, and a request with the cookies gets HTTP 400. RS256 and ES256 work.
- With the larger buffers of `trial/nginx.conf`, all five keys work.
- With the sessions in Redis, all five keys sign in through nginx with its own buffer sizes.

## Good to know

- The user is authentik's first admin, a member of one group, with the scopes `openid email profile` and everything else as authentik sets it by itself. More groups make every token larger.
- oauth2-proxy runs with `--insecure-oidc-allow-unverified-email`, because the default email scope of authentik says `email_verified: false`.
- The size of the session cookies changes by some bytes from one sign-in to the next: oauth2-proxy compresses and encrypts the session. RS256 is close to a limit of nginx here (3,998 of 4,096 bytes in the answer that sets the cookie), so for its sign-in through nginx the trial accepts both results. Every other case has one fixed result.
- Everything runs over plain HTTP on one machine, with names that end in `.test`. The passwords are random words made for one run. No token, key or password is printed.

Not tried: a real browser, refresh tokens, HTTP/2, ingress controllers, other clients than oauth2-proxy.

## Files

- `trial/trial.py`: the whole trial, only Python's own library
- `trial/compose.yml`: authentik, its database and Redis
- `trial/nginx.conf`: the two nginx configurations
- `trial/rfc9964.json`: the three examples of the RFC (public parts), to try the checking code itself first
- `.github/workflows/authentik-mldsa.yml`: builds the pull request, starts everything and runs the trial

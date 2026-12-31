# ML-DSA signed tokens from authentik, in oauth2-proxy and nginx

For [oauth2-proxy pull request 3644](https://github.com/oauth2-proxy/oauth2-proxy/pull/3644) and [authentik issue 21768](https://github.com/goauthentik/authentik/issues/21768).

authentik 2026.11 can sign its OpenID Connect tokens with ML-DSA, a post-quantum signature. These tokens are larger, and the program that receives them has to know the algorithm. This trial starts the official authentik 2026.11.1 server on one of GitHub's machines and follows one user through whole sign-ins, once for each of five signing keys: RSA (RS256), P-256 (ES256), ML-DSA-44, ML-DSA-65 and ML-DSA-87.

1. **The tokens**: how large are the ID token and the access token, does the published key have the form of [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html), and does OpenSSL 3.5 accept the signatures with that key, and refuse them after one changed character?
2. **oauth2-proxy 7.15.6**, the released image: does the sign-in work?
3. **oauth2-proxy built from pull request 3644** (commit be2da464, Go 1.27.5): does it work, how many session cookies does it set, and how large are they together?
4. **nginx 1.30.9 in front of it**: with its own buffer sizes, with larger ones (`trial/nginx.conf`), and with the sessions of oauth2-proxy in Redis instead of cookies.

## What came out

The table stands on the page of the run, under "trial summary". Its log has one line for each of the 90 cases, with what was expected and what came.

## Good to know

- The user is authentik's first admin, a member of one group, with the scopes `openid email profile` and everything else as authentik sets it by itself. More groups make every token larger.
- oauth2-proxy runs with `--insecure-oidc-allow-unverified-email`, because the default email scope of authentik says `email_verified: false`.
- The size of the session cookies changes by some bytes from one sign-in to the next: oauth2-proxy compresses and encrypts the session.
- Everything runs over plain HTTP on one machine, with names that end in `.test`. The passwords are random words made for one run. No token, key or password is printed.

Not tried: a real browser, refresh tokens, HTTP/2, ingress controllers, other clients than oauth2-proxy.

## Files

- `trial/trial.py`: the whole trial, only Python's own library
- `trial/compose.yml`: authentik, its database and Redis
- `trial/nginx.conf`: the two nginx configurations
- `trial/rfc9964.json`: the three examples of the RFC (public parts), to try the checking code itself first
- `.github/workflows/authentik-mldsa.yml`: builds the pull request, starts everything and runs the trial

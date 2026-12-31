# P-384 issuer certificates from cert-manager 1.22 in Linkerd

For [linkerd2 issue 15887](https://github.com/linkerd/linkerd2/issues/15887) and [pull request 15888](https://github.com/linkerd/linkerd2/pull/15888).

A kind cluster on one of GitHub's machines, with the certificates of [Linkerd's page about rotating certificates](https://github.com/linkerd/website/blob/0d339124c311c40e4688b3386ba85098eee0cdb1/linkerd.io/content/2-edge/tasks/automatically-rotating-control-plane-tls-credentials.md), unchanged:

1. cert-manager 1.21.1 and Linkerd edge-26.12.5: issuer and trust anchor on P-256
2. cert-manager is upgraded to 1.22.0
3. the issuer is renewed while the pods run: P-384
4. `size: 256` on the issuer, and back
5. a new P-384 trust anchor beside the old one, then alone

After each step: `linkerd check` of the released command line tool and of the one from the pull request (d8380961), and whether two pods still talk with mutual TLS.

`trial/linkerd-trial.sh` is the whole trial, `.github/workflows/linkerd.yml` runs it. Every case prints what was expected and what came.

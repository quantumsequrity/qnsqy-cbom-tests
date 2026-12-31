# P-384 issuer certificates from cert-manager 1.22 in Linkerd

For [linkerd2 issue 15887](https://github.com/linkerd/linkerd2/issues/15887) and [pull request 15888](https://github.com/linkerd/linkerd2/pull/15888).

A kind cluster on one of GitHub's machines, with the certificates of [Linkerd's page about rotating certificates](https://github.com/linkerd/website/blob/0d339124c311c40e4688b3386ba85098eee0cdb1/linkerd.io/content/2-edge/tasks/automatically-rotating-control-plane-tls-credentials.md), unchanged:

1. cert-manager 1.21.1 and Linkerd edge-26.12.5: issuer and trust anchor on P-256
2. cert-manager is upgraded to 1.22.0
3. the issuer is renewed while the pods run: P-384
4. `size: 256` on the issuer, and back
5. a new P-384 trust anchor beside the old one, then alone

After each step: `linkerd check` of the released command line tool and of the one built from the pull request (d8380961), and whether two pods still talk with mutual TLS. The control plane is the released one in every step.

## What came out

29 of 29 cases as expected ([run of 31 December 2026](https://github.com/quantumsequrity/qnsqy-cbom-tests/actions/runs/52910186251), its output is in `results/output.txt`):

| state | `linkerd check`, edge-26.12.5 | `linkerd check`, pull request | mutual TLS |
|---|---|---|---|
| P-256 issuer, P-256 anchor | passes | passes | yes |
| P-384 issuer, P-256 anchor | issuer refused | passes | yes, old and new pods |
| issuer back on P-256 with `size: 256` | passes | passes | not looked at |
| P-384 issuer, both anchors | issuer refused | passes | yes |
| only P-384 | anchor and issuer refused | passes | yes |

- The upgrade of cert-manager alone changes no key: the new curve comes with the next renewal.
- With the P-384 issuer, `linkerd upgrade` of edge-26.12.5 ends with an error, the one of the pull request does not.
- `linkerd check` takes the trust anchors from the Secret of the issuer, so it sees a new anchor only after the issuer was renewed.
- The client sent a request every 0.2 seconds. None failed while the issuer was renewed, and none until the pods were restarted for the new anchor.

Not tried: Helm, high availability, several clusters, arm64, a proxy built from source.

## Files

`trial/linkerd-trial.sh` is the whole trial, `.github/workflows/linkerd.yml` runs it. Every case prints what was expected and what came.

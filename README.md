# Test vectors for key blinding with Ed448 and Ed448ph

[draft-irtf-cfrg-signature-key-blinding](https://github.com/cfrg/draft-irtf-cfrg-signature-key-blinding) describes key
blinding for Ed25519, Ed448 and ECDSA. Section 10 has test vectors for Ed25519 and for ECDSA with P-384. We made vectors
for section 5, Ed448 and Ed448ph, in the same form and for the same four cases.

| File | What it is |
|---|---|
| `ed448.txt` | four vectors for Ed448 and four for Ed448ph, two sections in the form of section 10.1 of the draft's source |
| `ed448.json` | the same values |
| `make.py` | makes both files, with Python's standard library and its own arithmetic |
| `verify.go` | computes every value again with the curve of [CIRCL](https://github.com/cloudflare/circl), written from the text of the draft, nothing is taken from `make.py` |
| `openssl/` | a C program that asks OpenSSL 3.5 whether each signature is an ordinary Ed448 or Ed448ph signature under `pkR` |

The text of the draft is the one of 29 December 2026, commit
[a34da0ef](https://github.com/cfrg/draft-irtf-cfrg-signature-key-blinding/blob/a34da0ef71327a6cf87c955ccd806364be9a0cb2/draft-irtf-cfrg-signature-key-blinding.md).

## Which context

`context` is the `ctx` of the draft. It goes into `blind_ctx = concat(bk, 0x00, ctx)` and nowhere else.

Ed448 has a context string of its own: C in section 5.2.6 of RFC 8032, a part of `dom4`. Here it is always empty, its
default, so the signatures verify under `pkR` with any Ed448 or Ed448ph and no further input. The Ed25519 vectors of
section 10.1 are made the same way: `ctx` is in `blind_ctx` only, and the signatures are Ed25519, not Ed25519ctx.

## Where the values come from

Nothing is random. `skS`, `bk` and `context` are the SHAKE256 of a sentence, 57, 57 and 32 octets of it:

    draft-irtf-cfrg-signature-key-blinding, Ed448 test vector 1, skS
    draft-irtf-cfrg-signature-key-blinding, Ed448 test vector 1, bk
    draft-irtf-cfrg-signature-key-blinding, Ed448 test vector 2, skS
    draft-irtf-cfrg-signature-key-blinding, Ed448 test vector 3, skS
    draft-irtf-cfrg-signature-key-blinding, Ed448 test vector 3, bk
    draft-irtf-cfrg-signature-key-blinding, Ed448 test vector 3, context
    draft-irtf-cfrg-signature-key-blinding, Ed448 test vector 4, skS
    draft-irtf-cfrg-signature-key-blinding, Ed448 test vector 4, context

For Ed448ph the sentences say Ed448ph in place of Ed448. In vectors 2 and 4 `bk` is zero, in vectors 1 and 2 `context`
is empty. The message is "hello world", as in the draft. To see one of them:

    printf %s 'draft-irtf-cfrg-signature-key-blinding, Ed448 test vector 1, skS' | openssl dgst -shake256 -xoflen 57

All keys here are public. Use them for tests only.

## Make them again

    draft=https://raw.githubusercontent.com/cfrg/draft-irtf-cfrg-signature-key-blinding/a34da0ef71327a6cf87c955ccd806364be9a0cb2
    curl -o draft.md $draft/draft-irtf-cfrg-signature-key-blinding.md
    curl -O https://www.rfc-editor.org/rfc/rfc8032.txt
    python3 make.py draft.md rfc8032.txt .

    go run . ed448.json ed448.txt

    docker build -t ed448-openssl openssl
    jq -r '.[] | "\(.algorithm) \(.pkR) \(.message) \(.signature)"' ed448.json | docker run -i --rm --network none ed448-openssl

## What is checked

- `make.py` starts with published vectors: the four of section 10.1, and all of Ed448 and Ed448ph in sections 7.4 and 7.5
  of RFC 8032. When one of them does not come back octet for octet, it writes nothing.
- `make.py` and `verify.go` compare `skS`, `pkS`, `bk`, `pkR` and the signature, get `pkS` back from `pkR` with
  UnblindPublicKey, and verify the signature under `pkR`.
- All three programs change every octet of the message, of the signature and of `pkR`, one at a time, `make.py` and
  `verify.go` also those of `bk` and `context`. Each change has to be refused or to give another value.
- Each program knows how many comparisons there have to be, and fails when one is missing or different.

The workflow does all of this on every push and puts the numbers into its summary.

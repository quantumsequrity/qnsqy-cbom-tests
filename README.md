# Teleport: the default SSH key exchanges, and the list in the manual

The [config reference of Teleport](https://goteleport.com/docs/reference/deployment/config/) has a list under "Default key exchange algorithms (KEX) for SSH" ([the source of the page](https://github.com/gravitational/teleport/blob/1283425b60ec5f60d509ba4c791183d452923ff7/docs/pages/includes/config-reference/auth-service.yaml#L82-L90)). Is it the list that Teleport really uses, and what happens when somebody copies it into `teleport.yaml`?

Two jobs run side by side, one for each version:

- 19.1.0: the newest open-source package on 31 December 2026.
- 19.0.2: the newest version whose source is public (tag v19.0.2). There the reason can be read in the code: the default comes from [`golang.org/x/crypto`](https://github.com/golang/crypto/blob/v0.42.0/ssh/common.go#L97-L105), which puts the hybrid first since v0.42.0.

**What happens in each job.** Teleport comes from cdn.teleport.dev and is checked against its SHA-256. It writes its own starting configuration (`teleport configure`).
Then it is started three times, with the auth, proxy and SSH services in one process:

| Name in the output | `kex_algos` in teleport.yaml |
|---|---|
| default | not there |
| documented | the list of the config reference, word for word |
| changed | the same list with one line more, `mlkem768x25519-sha256` |

Each time the SSH client of Debian 13 (OpenSSH 10.0) connects to port 3022, once as it comes and once with only the hybrid. It has no account on this Teleport and is sent away at the
end. That does not matter: the key exchange comes before the sign-in. The machine's own OpenSSH 9.6 does not know this hybrid, so it is not used.

**What must come out,** in both jobs:

| | client as it comes | client with only the hybrid |
|---|---|---|
| default | `mlkem768x25519-sha256` | `mlkem768x25519-sha256` |
| documented | `curve25519-sha256` | refused: "no matching key exchange method found" (the control: here it has to fail) |
| changed | `mlkem768x25519-sha256` | `mlkem768x25519-sha256` |

After that the lists as a whole: the documented one is the default without its first entry, and the documented ciphers are the default ones in another order. The step ends with
`planned 17, measured 17, BAD 0`, and both jobs are green. Every check is a line "ok" or "BAD". One BAD line, or a check that was not reached, makes the job red.

Not tried: other platforms than linux-amd64, Teleport Enterprise, FIPS mode, Teleport's own client `tsh`.

The whole trial stands in `.github/workflows/teleport-kex.yml`. To repeat it, copy that file into `.github/workflows/` of any repository on GitHub and press "Run workflow". It needs no secrets.

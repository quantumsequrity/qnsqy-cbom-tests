# DBX pull request 18455, tried on Linux

[t8y2/dbx#18455](https://github.com/t8y2/dbx/pull/18455) moves DBX from russh 0.60.3 to 0.67.1, so that it can connect to SSH servers that allow only `sntrup761x25519-sha512`. We compared two builds on 31 December 2026:

* **before**: main, [8d34775](https://github.com/t8y2/dbx/commit/8d34775edf88ffd7a510bb6cc5904cca8ccacfe7), the commit that the pull request starts from
* **after**: the pull request, [ef59cf6](https://github.com/t8y2/dbx/commit/ef59cf668e037e6d236445a6fb95340b8a3d0793)

The servers were OpenSSH 9.6p1, built from source, and PostgreSQL 16 in a container, all on the same Linux machine. The programs call the functions of DBX itself.

| Trial | before | after | Output |
|---|---|---|---|
| Server that allows only sntrup, SQLite file over SSH | no common key exchange | works | [servers.txt](results/servers.txt) |
| Servers with only group 16, only old methods, only group 1, the defaults | work | work | [servers.txt](results/servers.txt) |
| Login keys: RSA, P-256, P-384 in several file formats | work | work | [keys.txt](results/keys.txt) |
| 61 newly made ECDSA P-521 login keys | 18 rejected | all accepted | [p521-61-keys.txt](results/p521-61-keys.txt) |
| One connection in the tunnel stops reading, another one asks for 1,000 rows | no answer within 10 s | answer in 9 ms | [tunnel.txt](results/tunnel.txt) |
| Result of 256 MB through the tunnel, two at once, a cancelled query, `RekeyLimit 10M` | work | work | [tunnel.txt](results/tunnel.txt) |
| Tests of `dbx-drivers` and `dbx-driver-support` | 527 and 126 pass | 528 and 126 pass | [tests-after.txt](results/tests-after.txt) |

The line `ed_pkcs8` in keys.txt fails in both builds because our server did not have that key at the time.

## Why some P-521 keys were rejected

About one P-521 key in four has a private number that is stored in 65 bytes instead of 66. The key library that russh 0.60.3 uses puts these 65 bytes at the wrong end of the 66 (`internal-russh-forked-ssh-key` 0.6.18, `src/private/ecdsa.rs`), so the signature is made with another key. ssh-key 0.7.1, which russh 0.67.1 uses, adds the missing zero in front. [scalar_len.py](programs/scalar_len.py) shows the length for a key.

## Why one connection could stop the others

russh 0.60.3 waits until a channel has room for the next piece of data (`src/client/encrypted.rs`, `CHANNEL_DATA`), and while it waits, no other channel of the same session gets anything. The queue of 0.67.1 joins the data of a channel instead (`src/channels/queue.rs`). The mode `sockstall` of [tunnel_pg.rs](programs/tunnel_pg.rs) shows it.

## Not tried

The desktop app, Windows, macOS, jump hosts, SSH agents, and other SSH servers than OpenSSH 9.6.

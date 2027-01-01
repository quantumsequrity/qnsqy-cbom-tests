# cloud-init: P-384 and RSA 4096 SSH host keys, tried in real boots

[Issue 7333 of cloud-init](https://github.com/canonical/cloud-init/issues/7333) asks for a way to choose the size of the SSH host keys, and shows a workaround with `runcmd`. This trial boots official cloud images in QEMU/KVM with different user data and looks what comes out: from outside with `ssh-keyscan` and a sign-in, from inside with `cloud-init status --long`, `cloud-init schema --system` and `ls -l /etc/ssh`.

Seven jobs run side by side: Ubuntu 24.04, 26.04 and 26.10 and Debian 13, each image from its dated folder and checked against its published checksum. Each image runs with its own cloud-init, and the three of Ubuntu once more with the main branch of cloud-init (f8677636, the newest commit on 1 January 2027) in the place of the package's Python code. Each boot says which one ran. Each job boots 22 times:

| user data | file in `user-data/` | what must come out |
|---|---|---|
| default settings | `none.yaml` | P-256, Ed25519, RSA 3072 |
| `bootcmd`: first boot, second boot, new instance-id, an image that already has host keys | `bootcmd.yaml` | only P-384 and RSA 4096, written before port 22 opens. The same keys in the second boot, new ones for a new instance-id, none of the image's keys |
| `bootcmd` and the `write_files` part of the issue, with both keys and with the P-384 key only | `bootcmd-and-write_files.yaml`, `bootcmd-p384-only-and-write_files.yaml` | sshd offers only P-384 |
| controls: `bootcmd.yaml` without the line `ssh_deletekeys`, or without the line `ssh_genkeytypes` | made by the script | P-256 and RSA 3072 again, or an Ed25519 key beside the two others |
| the workaround of the issue, word for word: 8 first boots, in 4 of them a client asks from power-on on; then a second boot | `issue-workaround.yaml` | the P-384 key is there, the schema check fails. Whether port 22 is open at the end is counted: sshd and `runcmd` run side by side, and sshd gives up after five starts without a host key |
| the same on an image that already has host keys | `issue-workaround.yaml` | the old keys stay, nobody can sign in |
| the option that the issue asks for, with cloud-init as released | `request.yaml` | the schema check fails, P-256 and RSA 3072 |
| the same with the two files of [pull request 7426](https://github.com/canonical/cloud-init/pull/7426) in the image, then a new instance-id | `request.yaml` | only P-384 and RSA 4096, written before port 22 opens |

"An image that already has host keys" is the disk of the first boot after its shutdown, started again with another instance-id. Every check is a line "ok" or "BAD". The job is green only if all planned boots and checks were made and none is BAD. The table of each job stands on the summary page of the run.

Images and user data are used as they are. The reports come from `vendor-data.sh`, a small script that goes in as vendor data. All host keys are made inside machines that are thrown away; the log shows public fingerprints only.

To run it: copy these files into a repository on GitHub and push them to a branch `cloud-init-hostkeys`. It needs no secrets. Not tried: a real cloud, other distributions, FIPS mode, other architectures than amd64.

# cloud-init: P-384 and RSA 4096 SSH host keys, tried in real boots

[Issue 7333 of cloud-init](https://github.com/canonical/cloud-init/issues/7333) asks for a way to choose the size of the SSH host keys, and shows a workaround with `runcmd`. This trial boots official cloud images in QEMU/KVM with different user data and looks what comes out: from outside with `ssh-keyscan` and a sign-in, from inside with `cloud-init status --long`, `cloud-init schema --system` and `ls -l /etc/ssh`.

Four jobs run side by side: Ubuntu 24.04, 26.04 and 26.10 and Debian 13, each image by its dated folder and checked against its published checksum. Each job boots 15 times:

| user data | file in `user-data/` |
|---|---|
| default settings | `none.yaml` |
| the workaround of the issue, word for word: nobody connects during the boot, or a client asks from power-on on, then a second boot, then an image that already has host keys | `issue-workaround.yaml` |
| the same with `bootcmd`: first boot, second boot, new instance-id, an image that already has host keys | `bootcmd.yaml` |
| `bootcmd` with the sshd settings of the issue | `bootcmd-with-sshd-settings.yaml` |
| two controls: `bootcmd.yaml` without the line `ssh_deletekeys`, and without the line `ssh_genkeytypes` | made by the script |
| the option that the issue asks for, with cloud-init as released, and with the two files of [pull request 7426](https://github.com/canonical/cloud-init/pull/7426) in the image | `request.yaml` |

"An image that already has host keys" is the disk of the first boot after its shutdown, started again with another instance-id. What must come out stands in `hostkeys.sh`, one line `look` for each boot. Every check is a line "ok" or "BAD", and the job is green only if all planned boots and checks were made and none is BAD. The table of each job stands on the summary page of the run.

The image and the user data stay as they are. The reports come from `vendor-data.sh`, a small script that goes in as vendor data. All host keys are made inside machines that are thrown away; the log shows public fingerprints only.

To run it: copy these files into a repository on GitHub and push them to a branch `cloud-init-hostkeys`. It needs no secrets. Not tried: a real cloud, other distributions, FIPS mode, other architectures than amd64.

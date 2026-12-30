# Two Android apps and a server that takes only X25519MLKEM768

A trial that anybody can repeat: push this branch to a repository of your own and GitHub runs it.

- `tools/build.sh`: gets the public source of jellyfin-android and floccus at one commit and builds each twice, as it is and with the one line of `patches/`.
- `tools/run.sh`: one Android version in an emulator, both apps, three servers.
- `tools/nginx.conf`: the servers, OpenSSL 3.5. One takes everything, one takes only X25519MLKEM768, one does not know it.
- `tools/apps.py`: what a user would do. In Jellyfin it types the address into the first screen, in floccus it makes a WebDAV profile and syncs it.
- `tools/record.py`: a relay in front of the servers that writes down the ClientHello and the answer.

The Jellyfin server of the trial and the emulator reach only this machine. The built apps are not offered for download.

The emulator has the Conscrypt module that came with its system image. A phone can have a newer one from a Google Play system update.

In the runs 52763388457 and 52767347722 floccus waited for the permission to show notifications, so its sync never started. What their tables say about the sync of floccus is a fault of our trial and says nothing about floccus. Newer runs give the permission first.

In the run 52771771505 the sync of floccus was measured on Android 13 only. On 16 and 17 floccus also asked for the permission to set alarms, and our trial did not answer, so those rows say "not measured". Newer runs give this permission first too.

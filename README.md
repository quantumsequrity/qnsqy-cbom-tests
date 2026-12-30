# Which key exchanges does an Android app offer in TLS?

A trial that anybody can repeat: push this branch to a repository of your own and GitHub runs it.

- `app/`: a small app that makes one HTTPS request with HttpsURLConnection, OkHttp, the WebView or HttpEngine, with Android's own TLS library or with Conscrypt in the app.
- `tools/nginx.conf`: the servers, OpenSSL 3.5. One takes everything, one takes only X25519MLKEM768, one does not know it, one speaks only TLS 1.2.
- `tools/record.py`: a relay in front of them that writes down the ClientHello and the answer.
- `tools/run.sh` does everything for one Android version: `tools/measure.py` asks for one connection after the other, `tools/table.py` makes the tables.

The emulator has the Conscrypt module that came with its system image. A phone can have a newer one from a Google Play system update.

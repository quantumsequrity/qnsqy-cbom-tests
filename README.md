# Bruno and HTTPS servers with ML-DSA certificates

The workflow of this branch starts HTTPS servers that accept TLS 1.3 with a hybrid key exchange and ML-DSA signatures only, sends requests to them with [Bruno](https://github.com/usebruno/bruno), and writes a table into the summary of the run. It tries the released app 4.4.0 on Windows, and the main branch with `change.patch` on Windows, macOS and Linux. Everything runs on the machine of the workflow, nothing is published. The keys of the servers are made from a seed of 32 zero bytes, for these trials only.

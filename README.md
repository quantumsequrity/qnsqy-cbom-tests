# Nexterm and post-quantum SSH servers

The workflow of this branch starts SSH servers that allow one key exchange each, connects to them with [Nexterm](https://github.com/gnmyt/Nexterm) over its web API, and writes a table into the summary of the run. It compares the released image, the same image with a newer [libssh2](https://github.com/libssh2/libssh2) (`Dockerfile`), the image of the separate engine with the same file, and a build from source with an optional switch (`source.patch`). Everything runs on the machine of the workflow, nothing is published.

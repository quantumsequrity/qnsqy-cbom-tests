# trivy-plugin-qnsqy-cbom

**Open source (Apache-2.0), for Linux, macOS and Windows.**

A plugin for [Trivy](https://trivy.dev) that shows what to migrate from classical to post-quantum cryptography, and where it stands. It lists the cryptography in your source code, your settings and your container images: algorithms, keys, certificates, protocols and libraries, each with the file and, in text files, the line. The result is a CBOM (Cryptography Bill of Materials) in CycloneDX 1.7.

## Install

```sh
trivy plugin install github.com/quantumsequrity/trivy-plugin-qnsqy-cbom
```

## Use

```sh
# the folder of a project
trivy qnsqy-cbom scan . --output my-app.cbom.json

# a container image
docker save my-app:latest -o my-app.tar
trivy qnsqy-cbom scan my-app.tar --output my-image.cbom.json

# what to change first
trivy qnsqy-cbom plan my-app.cbom.json
```

Everything after `trivy qnsqy-cbom` goes to the program [qnsqy-cbom](https://github.com/quantumsequrity/qnsqy-cbom). Its [guide](https://github.com/quantumsequrity/qnsqy-cbom/blob/main/docs/GUIDE.md) shows more, such as stopping a pipeline on a new finding.

## Good to know

* The scan opens no network connection and sends nothing.
* Trivy fetches the program from the [release page](https://github.com/quantumsequrity/qnsqy-cbom/releases) of qnsqy-cbom. `plugin.yaml` holds the SHA-256 of each file, and a file with another sum is not installed.
* A CBOM names files and weak places. Treat it as confidential, and look at it before you pass it on.

This is an independent plugin by Quantum Sequrity. Questions and wishes are welcome in the [issues](https://github.com/quantumsequrity/qnsqy-cbom/issues) of qnsqy-cbom.

License: Apache-2.0

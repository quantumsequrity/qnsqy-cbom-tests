# The Windows package, installed by Windows' own package manager

The three files under `manifests/` describe the published Windows package of [qnsqy-cbom](https://github.com/quantumsequrity/qnsqy-cbom) for `winget`. The run checks them, installs the package on two Windows machines, starts the program by its name, scans a small file and removes the package again.

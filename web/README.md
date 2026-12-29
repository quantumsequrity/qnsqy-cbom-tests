# qnsqy-cbom in a browser

The page in `site` scans the files that a visitor chooses, on the visitor's own computer. It is the same code as the program, compiled to WebAssembly.

* **No file leaves the device.** The page has no server that could take one, and its [policy](site/index.html) tells the browser to refuse connections to other places. To see it for yourself, load the page, switch the network off, and scan.
* **A file is read a piece at a time.** A container image of several gigabytes does not have to fit into memory.
* **What it cannot do:** read a whole server, a running system or a device, and follow a git repository. For those there is [the program](../README.md#install).

## Make it

```
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version 0.2.131 --locked
web/build.sh
python3 -m http.server --directory web/site
```

## The letters

The title is set in [Departure Mono](https://departuremono.com) by Helena Zhang, under the [SIL Open Font License 1.1](site/fonts/OFL.txt).

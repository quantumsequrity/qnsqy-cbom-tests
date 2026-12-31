// MLKEM1024-P384 (HPKE KEM 0x0051) of @noble/post-quantum against the test vector of draft-ietf-hpke-pq-05.
// The KEM comes from the library, everything after it (HKDF-SHA384, AES-256-GCM) from Web Crypto.
// One file for all places: Node.js and Bun run it, and a page from http://localhost loads it in a browser.
//
//   node skysend-kem.mjs vectors.json here                       this Node.js or Bun
//   node skysend-kem.mjs vectors.json chromium firefox webkit    the browsers of Playwright
import { ml_kem1024_p384 as kem, QSF_ml_kem1024_p384 as older } from "@noble/post-quantum/hybrid.js";

const s = globalThis.crypto.subtle;
const EMPTY = new Uint8Array(0);
const text = (x) => new TextEncoder().encode(x);
const bytes = (hex) => Uint8Array.from(hex.match(/../g) ?? [], (x) => parseInt(x, 16));
const hex = (b) => Array.from(new Uint8Array(b), (x) => x.toString(16).padStart(2, "0")).join("");
const int = (value, length) => bytes(value.toString(16).padStart(2 * length, "0"));
const cat = (...parts) => bytes(parts.map(hex).join(""));

// The key schedule of RFC 9180, section 5.1, base mode.
const SUITE = cat(text("HPKE"), int(0x0051, 2), int(0x0002, 2), int(0x0002, 2)); // MLKEM1024-P384, HKDF-SHA384, AES-256-GCM
const HASH_LENGTH = 48;
async function hmac(key, data) {
  const k = await s.importKey("raw", key.length ? key : new Uint8Array(HASH_LENGTH), { name: "HMAC", hash: "SHA-384" }, false, ["sign"]);
  return new Uint8Array(await s.sign("HMAC", k, data));
}
const extract = (salt, label, ikm) => hmac(salt, cat(text("HPKE-v1"), SUITE, text(label), ikm));
async function expand(prk, label, info, length) { // never more than 48 bytes here, so one block is enough
  return (await hmac(prk, cat(int(length, 2), text("HPKE-v1"), SUITE, text(label), info, int(1, 1)))).slice(0, length);
}
async function schedule(sharedSecret, info) {
  const context = cat(int(0, 1), await extract(EMPTY, "psk_id_hash", EMPTY), await extract(EMPTY, "info_hash", info));
  const secret = await extract(sharedSecret, "secret", EMPTY);
  return { key: await expand(secret, "key", context, 32), nonce: await expand(secret, "base_nonce", context, 12), exporter: await expand(secret, "exp", context, HASH_LENGTH) };
}
async function aes(what, key, nonce, m, data) {
  const k = await s.importKey("raw", key, "AES-GCM", false, [what]);
  return hex(await s[what]({ name: "AES-GCM", iv: nonce, additionalData: bytes(m.aad) }, k, bytes(data)));
}
// Opens the first message of the vector with another enc, and says which step refuses it.
async function openWith(enc, v) {
  let step = "the KEM";
  try {
    const sharedSecret = kem.decapsulate(enc, bytes(v.skRm));
    const { key, nonce } = await schedule(sharedSecret, bytes(v.info));
    step = "AES-GCM";
    await aes("decrypt", key, nonce, v.encryptions[0], v.encryptions[0].ct);
    return "opened";
  } catch {
    return step;
  }
}
// What Web Crypto has by itself, tried and not looked up.
async function webCrypto() {
  const yes = async (f) => { try { return (await f()) ? "yes" : "no"; } catch { return "no"; } };
  const p384 = { name: "ECDH", namedCurve: "P-384" }, name = "ML-KEM-1024";
  return "P-384 " + await yes(async () => {
    const k = await s.generateKey(p384, false, ["deriveBits"]);
    return (await s.deriveBits({ name: "ECDH", public: k.publicKey }, k.privateKey, 384)).byteLength === 48;
  }) + ", ML-KEM-1024 " + await yes(async () => {
    const k = await s.generateKey({ name }, false, ["encapsulateBits", "decapsulateBits"]);
    const { sharedKey, ciphertext } = await s.encapsulateBits({ name }, k.publicKey);
    return hex(sharedKey) === hex(await s.decapsulateBits({ name }, k.privateKey, ciphertext));
  }) + ", SHA3-256 " + await yes(async () => hex(await s.digest("SHA3-256", EMPTY)) === "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a");
}

// All cases in one place. Each row: what, expected, measured.
export async function measure(v, expectedWebCrypto) {
  const rows = [], AS = "as in the draft";
  const same = (got, wanted) => (hex(got) === wanted ? AS : `differs (${got.length} bytes)`);
  const mustFit = (what, got, wanted) => rows.push([what, AS, same(got, wanted)]);

  const pair = kem.keygen(bytes(v.skRm));
  mustFit("public key from the secret key", pair.publicKey, v.pkRm);
  const sent = kem.encapsulate(bytes(v.pkRm), bytes(v.ikmE)); // with the randomness of the vector
  mustFit("encapsulate: enc", sent.cipherText, v.enc);
  mustFit("encapsulate: shared secret", sent.sharedSecret, v.shared_secret);
  const received = kem.decapsulate(bytes(v.enc), bytes(v.skRm));
  mustFit("decapsulate: shared secret", received, v.shared_secret);

  const { key, nonce, exporter } = await schedule(received, bytes(v.info));
  mustFit("key schedule: key", key, v.key);
  mustFit("key schedule: base nonce", nonce, v.base_nonce);
  mustFit("key schedule: exporter secret", exporter, v.exporter_secret);
  let sealed = 0, opened = 0, exported = 0;
  for (const [i, m] of v.encryptions.entries()) {
    const n = nonce.map((x, at) => (at === 11 ? x ^ i : x)); // the base nonce XOR the number of the message
    if ((await aes("encrypt", key, n, m, m.pt)) === m.ct) sealed++;
    if ((await aes("decrypt", key, n, m, m.ct)) === m.pt) opened++;
  }
  for (const x of v.exports) if (hex(await expand(exporter, "sec", bytes(x.exporter_context), x.L)) === x.exported_value) exported++;
  rows.push(["messages sealed as in the draft", "10 of 10", `${sealed} of ${v.encryptions.length}`]);
  rows.push(["messages opened", "10 of 10", `${opened} of ${v.encryptions.length}`]);
  rows.push(["exported values as in the draft", "5 of 5", `${exported} of ${v.exports.length}`]);

  // enc is the ML-KEM ciphertext (1568 bytes) and then the P-384 point (04, x, y: 97 bytes).
  const refused = { "the KEM": 0, "AES-GCM": 0, opened: 0 };
  for (let i = 0; i < v.enc.length / 2; i++) {
    const enc = bytes(v.enc); enc[i] ^= 1 << (i % 8);
    refused[await openWith(enc, v)]++;
  }
  rows.push(["one bit changed, in each byte of enc in turn", "1665 refused (97 by the KEM, 1568 by AES-GCM), 0 opened",
    `${refused["the KEM"] + refused["AES-GCM"]} refused (${refused["the KEM"]} by the KEM, ${refused["AES-GCM"]} by AES-GCM), ${refused.opened} opened`]);
  // -P has the same x as P, so ECDH alone gives the same secret. It has to fail because the combiner hashes the point.
  const p = 2n ** 384n - 2n ** 128n - 2n ** 96n + 2n ** 32n - 1n, y = BigInt("0x" + v.enc.slice(-96));
  rows.push(["the P-384 point of enc negated", "refused by AES-GCM", `refused by ${await openWith(bytes(v.enc.slice(0, -96) + (p - y).toString(16).padStart(96, "0")), v)}`]);

  const { publicKey, secretKey } = kem.keygen();
  const { cipherText, sharedSecret } = kem.encapsulate(publicKey);
  const equal = hex(kem.decapsulate(cipherText, secretKey)) === hex(sharedSecret);
  rows.push(["a new key: length of public key, secret key, enc, shared secret", "1665 32 1665 32, both sides have the same secret",
    `${publicKey.length} ${secretKey.length} ${cipherText.length} ${sharedSecret.length}, both sides have ${equal ? "the same secret" : "different secrets"}`]);
  // The control: the older construction in the same package must not fit.
  rows.push(["control, the older QSF_ml_kem1024_p384: public key", "differs (1617 bytes)", same(older.keygen(bytes(v.skRm)).publicKey, v.pkRm)]);
  rows.push(["Web Crypto without the library", expectedWebCrypto, await webCrypto()]);

  const t = performance.now(); for (let i = 0; i < 50; i++) kem.encapsulate(publicKey);
  return { rows, ms: ((performance.now() - t) / 50).toFixed(1) };
}

const EXPECTED_WEB_CRYPTO = {
  chromium: "P-384 yes, ML-KEM-1024 yes, SHA3-256 no",
  firefox: "P-384 yes, ML-KEM-1024 no, SHA3-256 no",
  webkit: "P-384 yes, ML-KEM-1024 no, SHA3-256 no",
  "Node.js": "P-384 yes, ML-KEM-1024 yes, SHA3-256 yes",
  Bun: "P-384 yes, ML-KEM-1024 yes, SHA3-256 yes",
};

async function inBrowser(place, vector) {
  const { createServer } = await import("node:http"), { readFile } = await import("node:fs/promises"), playwright = await import("playwright");
  // The browser gets the files of the npm packages as they are, nothing is bundled.
  const imports = Object.fromEntries(["post-quantum", "curves", "hashes"].map((x) => [`@noble/${x}/`, `/node_modules/@noble/${x}/`]));
  const page = `<!doctype html><meta charset="utf-8"><title>trial</title><script type="importmap">${JSON.stringify({ imports })}</script>
<script type="module">import { measure } from "/skysend-kem.mjs";
globalThis.result = fetch("/vector").then((r) => r.json()).then((v) => measure(v, ${JSON.stringify(EXPECTED_WEB_CRYPTO[place])}));</script>`;
  const server = createServer(async (request, response) => {
    const path = request.url, file = /^\/(skysend-kem\.mjs|node_modules\/@noble\/(?:[\w-]+\/)+[\w-]+\.js)$/.test(path);
    const send = (type, body) => response.writeHead(200, { "content-type": type }).end(body);
    if (path === "/") send("text/html", page);
    else if (path === "/vector") send("application/json", JSON.stringify(vector));
    else if (file) send("text/javascript", await readFile(new URL("." + path, import.meta.url)));
    else response.writeHead(404).end();
  });
  await new Promise((done) => server.listen(0, "127.0.0.1", done));
  const browser = await playwright[place].launch();
  try {
    const tab = await browser.newPage();
    tab.on("pageerror", (e) => console.log(`page error: ${e.message}`));
    await tab.goto(`http://localhost:${server.address().port}/`);
    await tab.waitForFunction(() => globalThis.result !== undefined);
    return { name: `${place} ${browser.version()}`, ...(await tab.evaluate(() => globalThis.result)) };
  } finally {
    await browser.close(); server.close(); server.closeAllConnections();
  }
}

if (globalThis.process?.versions?.node) {
  const [file, ...places] = process.argv.slice(2);
  const { readFile } = await import("node:fs/promises");
  const vectors = JSON.parse(await readFile(file, "utf8")).filter((x) => x.kem_id === 0x0051);
  if (vectors.length !== 1 || vectors[0].kdf_id !== 2 || vectors[0].aead_id !== 2) throw new Error("not the vector file that this trial was made for");
  let bad = 0;
  for (const place of places) {
    const runtime = globalThis.Bun ? "Bun" : "Node.js";
    const { name, rows, ms } = place === "here"
      ? { name: `${runtime} ${globalThis.Bun?.version ?? process.versions.node}`, ...(await measure(vectors[0], EXPECTED_WEB_CRYPTO[runtime])) }
      : await inBrowser(place, vectors[0]);
    console.log(`\n######## ${name}`);
    for (const [what, wanted, got] of rows) {
      if (got === wanted) console.log(`CASE ok   ${what}: ${got}`);
      else { bad++; console.log(`CASE BAD  ${what}: expected '${wanted}', got '${got}'`); }
    }
    console.log(`NOTE one encapsulation takes ${ms} ms here`);
  }
  process.exitCode = bad ? 1 : 0;
}

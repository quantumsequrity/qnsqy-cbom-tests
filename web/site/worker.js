// The scan runs here, beside the page, so that the page can be used meanwhile.
import start, { scan, version } from './pkg/qnsqy_cbom_web.js';

let found = null;
let lit = [];
let told = 0;

// The scan calls these two while it runs.
self.filesRead = (count) => {
  const now = performance.now();
  if (now - told < 40) return;
  told = now;
  self.postMessage({ read: count, lit: lit.splice(0) });
};
self.fileHolds = (number, path) => { lit.push([number, path]); };

const ready = start();
ready.then(() => self.postMessage({ ready: version() }), () => self.postMessage({ unusable: true }));

self.onmessage = async ({ data }) => {
  try {
    await ready;
    if (data.scan) {
      const { label, names, files } = data.scan;
      lit = [];
      if (found) { found.free(); found = null; }
      found = scan(label, names, files, Math.floor(Date.now() / 1000));
      self.postMessage({
        done: {
          files: found.files, entries: found.entries, findings: found.findings, whole: found.whole,
          squares: JSON.parse(found.squares()), report: text(found.write('html')),
        },
        lit: lit.splice(0),
      });
    } else if (data.save && found) {
      const bytes = found.write(data.save);
      self.postMessage({ save: { format: data.save, bytes } }, [bytes.buffer]);
    }
  } catch (error) {
    // A stop inside the scanner has no text that would help a visitor.
    self.postMessage({ failed: error instanceof WebAssembly.RuntimeError ? '' : String(error?.message ?? error) });
  }
};

function text(bytes) { return new TextDecoder().decode(bytes); }

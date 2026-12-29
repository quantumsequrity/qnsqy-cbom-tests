// The page: takes files, hands them to the scan in worker.js, shows the result.
const at = (id) => document.getElementById(id);
const canvas = at('squares');
const field = at('field');
const tip = at('tip');
const what = at('what');

let worker;
let label = '';
let waiting = null; // a scan that was asked for before the scanner was there
let ready = false;
let busy = false;
const map = { count: 0, findings: 0, lit: new Map(), cell: 12, columns: 1, each: 1, squares: 0 };

function begin() {
  ready = false;
  worker = new Worker('worker.js', { type: 'module' });
  worker.onmessage = ({ data }) => heard(data);
  worker.onerror = () => (ready ? failed('') : unusable());
}

function heard(data) {
  if (data.ready) {
    ready = true;
    at('version').textContent = data.ready;
    if (waiting) { send(waiting); waiting = null; }
    return;
  }
  if (data.unusable) return unusable();
  if (data.lit) for (const [number, path] of data.lit) map.lit.set(number, { path, state: 'keep', names: [] });
  if (data.read) {
    map.count = Math.max(map.count, data.read);
    what.textContent = `${several(map.count, 'file')} read`;
    draw();
  }
  if (data.done) done(data.done);
  if (data.save) save(data.save);
  if (data.failed !== undefined) failed(data.failed);
}

function number(value) { return value.toLocaleString('en-US'); }
function several(value, name) { return `${number(value)} ${name}${value === 1 ? '' : 's'}`; }

function unusable() {
  waiting = null;
  what.textContent = 'The scanner could not start in this browser. The program for your computer does the same: npx qnsqy-cbom scan .';
}

// A scan: names and contents in the same order.
function scan(name, names, files) {
  // A new choice ends the scan that still runs.
  if (busy) { worker.terminate(); begin(); }
  label = name;
  map.count = 0;
  map.lit.clear();
  tip.hidden = true;
  at('result').hidden = true;
  at('part').hidden = true;
  what.textContent = ready ? `Reading ${name}` : 'Loading the scanner';
  draw();
  const task = { label: name, names, files };
  if (ready) send(task); else waiting = task;
}
function send(task) {
  busy = true;
  what.textContent = `Reading ${task.label}`;
  worker.postMessage({ scan: task });
}

function done(result) {
  busy = false;
  map.count = result.files;
  map.findings = result.findings;
  for (const { number: at, path, change, names } of result.squares) {
    map.lit.set(at, { path, state: change ? 'change' : 'keep', names });
  }
  draw();
  const holding = map.lit.size;
  const parts = [`${label}: ${several(result.files, 'file')} read`];
  parts.push(holding ? `${number(holding)} with cryptography` : 'no cryptography found');
  if (result.findings) parts.push(several(result.findings, 'finding'));
  what.textContent = parts.join(', ');
  at('part').hidden = result.whole;
  show(result.report);
  at('result').hidden = false;
}

// The report is the program's own page. It stands in a tree of its own, so
// that its style and that of this page do not touch each other.
function show(html) {
  const page = new DOMParser().parseFromString(html, 'text/html');
  const host = at('report');
  const root = host.shadowRoot ?? host.attachShadow({ mode: 'open' });
  const style = document.createElement('style');
  style.textContent = [...page.querySelectorAll('style')].map((s) => s.textContent).join('\n') + OURS;
  root.replaceChildren(style, ...page.querySelectorAll('main'));
}
const OURS = `
:host{display:block;color:var(--ink);font:16px/1.55 var(--text)}
main{max-width:none;padding:0}
main>h1,main>.sub{display:none}
h2{font:400 22px/1.2 var(--display);border:0;margin:40px 0 8px}
.tile{border-radius:0;border-width:0 0 0 3px;background:none}
.tile b{font:400 30px/1.1 var(--display)}
@media (max-width:640px){table,tbody,tr,td{display:block}tr:has(th){display:none}td,td.num{border:0;padding:2px 0;text-align:left;white-space:normal}tr{padding:12px 0;border-bottom:1px solid var(--line)}}
`;

function failed(why) {
  what.textContent = `The scan of ${label || 'these files'} stopped${why ? `: ${why}` : ''}. The program for your computer may read them: npx qnsqy-cbom scan .`;
  busy = false;
  worker.terminate();
  begin();
}

// Saving
const NAMES = { cyclonedx: 'cbom.json', 'cyclonedx-1.6': 'cbom-1.6.json', html: 'report.html', spdx: 'cbom.spdx.json', 'spdx-3.0.1': 'cbom.spdx3.json', sarif: 'cbom.sarif', csv: 'cbom.csv', markdown: 'cbom.md' };
function save({ format, bytes }) { keep(new Blob([bytes]), NAMES[format]); }
function keep(blob, name) {
  const link = document.createElement('a');
  link.href = URL.createObjectURL(blob);
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 10000);
}
// A picture of the result for others: the name that was chosen, the numbers
// and the squares, and no name of a file that was found.
async function picture() {
  const colours = { none: '#dedbd4', keep: '#0a0a0a', change: '#ff6b00', empty: '#f4f2ee' };
  const sheet = document.createElement('canvas');
  [sheet.width, sheet.height] = [1200, 630];
  const pen = sheet.getContext('2d');
  await document.fonts.load('22px "Departure Mono"');
  const write = (text, size, x, y) => {
    pen.font = `${size}px "Departure Mono", monospace`;
    pen.fillStyle = colours.keep;
    pen.fillText(text, x, y);
    return x + pen.measureText(text).width;
  };
  pen.fillStyle = '#fff';
  pen.fillRect(0, 0, 1200, 630);
  // 1,100 pixels hold 31 letters of this size.
  const letters = [...label];
  write(letters.length > 31 ? `${letters.slice(0, 18).join('')}...${letters.slice(-10).join('')}` : label, 55, 50, 88);
  const files = several(map.count, 'file');
  const holding = map.count === 1 && map.findings ? several(map.findings, 'finding') : `${number(map.lit.size)} with cryptography`;
  write(`${files}, ${map.lit.size ? holding : 'no cryptography found'}`, 33, 50, 142);
  const squares = plan(1100, () => 340);
  pen.save();
  pen.translate(50, 184);
  paint(pen, squares, Math.floor(340 / squares.cell), colours);
  pen.restore();
  let x = 50;
  for (const [colour, text] of [[colours.change, 'has to change'], [colours.keep, 'other cryptography']]) {
    pen.fillStyle = colour;
    pen.fillRect(x, 568, 16, 16);
    x = write(text, 22, x + 28, 584) + 28;
  }
  const from = 'quantumsequrity.github.io/qnsqy-cbom';
  write(from, 22, 1150 - pen.measureText(from).width, 584);
  sheet.toBlob((blob) => keep(blob, 'cryptography.png'));
}
at('picture').onclick = picture;
for (const button of document.querySelectorAll('[data-save]')) {
  button.onclick = () => worker.postMessage({ save: button.dataset.save });
}
at('format').onchange = (event) => {
  if (event.target.value) worker.postMessage({ save: event.target.value });
  event.target.value = '';
};

// Choosing
function chosen(list) {
  const files = [...list];
  if (!files.length) return;
  const names = files.map((file) => file.webkitRelativePath || file.name);
  const top = names[0].split('/')[0];
  const folder = names[0].includes('/') && names.every((name) => name.startsWith(`${top}/`));
  scan(files.length === 1 ? files[0].name : folder ? top : `${number(files.length)} files`,
    folder ? names.map((name) => name.slice(top.length + 1)) : names, files);
}
for (const id of ['files', 'folder']) at(id).onchange = (event) => { chosen(event.target.files); event.target.value = ''; };

// Dropping, anywhere on the page. A folder is read with what is in it.
async function inside(entry, path, out) {
  if (entry.isFile) {
    out.push([path, await new Promise((good, bad) => entry.file(good, bad))]);
  } else if (entry.isDirectory) {
    const reader = entry.createReader();
    for (;;) {
      const some = await new Promise((good, bad) => reader.readEntries(good, bad));
      if (!some.length) break;
      for (const one of some) await inside(one, path ? `${path}/${one.name}` : one.name, out);
    }
  }
}
addEventListener('dragover', (event) => { event.preventDefault(); field.classList.add('over'); });
addEventListener('dragleave', (event) => { if (!event.relatedTarget) field.classList.remove('over'); });
addEventListener('drop', async (event) => {
  event.preventDefault();
  field.classList.remove('over');
  const entries = [...event.dataTransfer.items].map((item) => item.webkitGetAsEntry?.()).filter(Boolean);
  if (!entries.length) return chosen(event.dataTransfer.files);
  what.textContent = 'Reading the list of files';
  const out = [];
  const one = entries.length === 1 && entries[0];
  try {
    for (const entry of entries) await inside(entry, one && one.isDirectory ? '' : entry.name, out);
  } catch (error) {
    what.textContent = `The browser could not open all of it (${error.name}). Choose the files instead.`;
    return;
  }
  if (!out.length) { what.textContent = 'There is no file in it.'; return; }
  scan(one ? one.name : `${number(entries.length)} things`, out.map(([name]) => name), out.map(([, file]) => file));
});

// Examples
const EXAMPLES = {
  image: ['shop-image.tar', ['shop-image.tar']],
  nginx: ['nginx.conf', ['nginx.conf']],
  ssh: ['sshd_config', ['etc/ssh/sshd_config']],
};
async function example(name) {
  const [title, names] = EXAMPLES[name];
  const files = await Promise.all(names.map(async (one) => (await fetch(`examples/${one}`)).blob()));
  scan(title, names, files);
}
at('examples').onclick = (event) => { if (event.target.dataset.example) example(event.target.dataset.example); };

// The squares: one for each file, in the order in which they are read. When
// there are more files than room, one stands for several. `most` says how high
// the field may be with squares of a size.
function plan(wide, most) {
  const count = Math.max(map.count, 1);
  let cell = 48;
  let each = 1;
  const high = () => Math.ceil(count / each / Math.floor(wide / cell)) * cell;
  while (cell > 8 && high() > most(cell)) cell -= 2;
  while (high() > most(0)) each += 1;
  return { cell, each, columns: Math.floor(wide / cell), squares: Math.ceil(map.count / each) };
}
function paint(pen, { cell, each, columns, squares }, rows, { none, keep, change, empty }) {
  const size = cell - Math.max(2, Math.round(cell / 6));
  const box = (index, fill) => {
    pen.fillStyle = fill;
    pen.fillRect((index % columns) * cell, Math.floor(index / columns) * cell, size, size);
  };
  for (let index = 0; index < rows * columns; index += 1) box(index, index < squares ? none : empty);
  const order = [...map.lit].sort((one, other) => (one[1].state === 'change') - (other[1].state === 'change'));
  for (const [at, { state }] of order) box(Math.floor((at - 1) / each), state === 'change' ? change : keep);
}
function draw() {
  const ratio = devicePixelRatio || 1;
  const wide = field.clientWidth;
  Object.assign(map, plan(wide, (cell) => (cell > 24 ? 100 : cell ? 320 : 420)));
  const rows = Math.max(Math.ceil(map.squares / map.columns), Math.round(120 / map.cell));
  canvas.width = wide * ratio;
  canvas.height = rows * map.cell * ratio;
  canvas.style.height = `${rows * map.cell}px`;
  const pen = canvas.getContext('2d');
  pen.scale(ratio, ratio);
  const colour = getComputedStyle(document.documentElement);
  const [none, keep, change, empty] = ['--none', '--ink', '--change', '--empty'].map((name) => colour.getPropertyValue(name));
  paint(pen, map, rows, { none, keep, change, empty });
}
new ResizeObserver(draw).observe(field);
matchMedia('(prefers-color-scheme: dark)').addEventListener('change', draw);

canvas.onpointermove = (event) => {
  const { left, top } = canvas.getBoundingClientRect();
  const index = Math.floor((event.clientY - top) / map.cell) * map.columns + Math.floor((event.clientX - left) / map.cell);
  const here = [];
  for (let at = index * map.each + 1; at <= (index + 1) * map.each; at += 1) if (map.lit.has(at)) here.push(map.lit.get(at));
  tip.hidden = !here.length;
  if (!here.length) return;
  tip.replaceChildren(...here.slice(0, 4).map(({ path, names }) => {
    const line = document.createElement('span');
    const place = document.createElement('b');
    place.textContent = path;
    line.append(place, names.length ? ` ${names.slice(0, 5).join(', ')}${names.length > 5 ? ` and ${names.length - 5} more` : ''}` : '');
    return line;
  }));
  const wide = field.clientWidth;
  tip.style.left = `${Math.min(event.clientX - left, wide - Math.min(420, wide))}px`;
  tip.style.top = `${event.clientY - top + 22}px`;
};
canvas.onpointerleave = () => { tip.hidden = true; };

begin();
example('image');

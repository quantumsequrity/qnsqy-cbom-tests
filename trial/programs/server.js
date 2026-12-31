// A web server with the defaults of Node.js. Arguments: port, certificate, key.
const https = require('https');
const fs = require('fs');
const [, , port, cert, key] = process.argv;
if (!port) {
  console.log(`Node.js ${process.version}, OpenSSL ${process.versions.openssl}`);
} else {
  https.createServer({ cert: fs.readFileSync(cert), key: fs.readFileSync(key) }, (request, answer) => answer.end('ok\n')).listen(Number(port));
}

// One request with the defaults of Node.js. Arguments: port, and "1.2" for TLS 1.2 at most.
const https = require('https');
const [, , port, max] = process.argv;
if (!port) {
  console.log(`Node.js ${process.version}, OpenSSL ${process.versions.openssl}`);
} else {
  const options = { host: 'localhost', port, rejectUnauthorized: false }; // the certificate of the trial, the key exchange stays as it is
  if (max) options.maxVersion = 'TLSv1.2';
  https.get(options, (answer) => {
    answer.resume();
    answer.on('end', () => console.log(`HTTP ${answer.statusCode}`));
  }).on('error', (error) => { console.log(`no connection: ${error.message}`); process.exitCode = 1; });
}

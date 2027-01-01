const Pulsar = require('pulsar-client');
(async () => {
  const client = new Pulsar.Client({ serviceUrl: process.argv[2], tlsTrustCertsFilePath: process.argv[3], tlsValidateHostname: true, operationTimeoutSeconds: 8 });
  try {
    const producer = await client.createProducer({ topic: 'node' });
    console.log('sent', (await producer.send({ data: Buffer.from('x') })).toString());
  } catch (e) { console.log('FAIL', e.message); }
  await client.close();
  process.exit(0);
})();

#include <pulsar/Client.h>
#include <iostream>
int main(int, char** argv) {
    pulsar::ClientConfiguration conf;
    conf.setTlsTrustCertsFilePath(argv[2]).setValidateHostName(true).setOperationTimeoutSeconds(8);
    pulsar::Client client(argv[1], conf);
    pulsar::Producer producer;
    pulsar::Result result = client.createProducer("cpp", producer);
    if (result == pulsar::ResultOk) result = producer.send(pulsar::MessageBuilder().setContent("x").build());
    std::cout << (result == pulsar::ResultOk ? "sent" : "FAIL ") << (result == pulsar::ResultOk ? "" : pulsar::strResult(result)) << std::endl;
    client.close();
}

import java.util.concurrent.TimeUnit;
import org.apache.pulsar.client.api.PulsarClient;

/** A released Java client: sends one message. usage: Released URL CA */
public class Released {
    public static void main(String[] args) {
        try (PulsarClient client = PulsarClient.builder().serviceUrl(args[0]).tlsTrustCertsFilePath(args[1]).enableTlsHostnameVerification(true)
                .operationTimeout(8, TimeUnit.SECONDS).connectionTimeout(5, TimeUnit.SECONDS).build(); var producer = client.newProducer().topic("java").create()) {
            System.out.println("sent " + producer.send("x".getBytes()));
        } catch (Exception e) {
            System.out.println("FAIL " + e.getClass().getSimpleName());
        }
        System.exit(0);
    }
}

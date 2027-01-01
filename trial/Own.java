import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.util.List;
import java.util.concurrent.TimeUnit;
import org.apache.pulsar.client.admin.PulsarAdmin;
import org.apache.pulsar.client.api.PulsarClient;

/** The Java client and the admin client of the same commit as the server. One case for each line of the input: number kind url engine groups. */
public class Own {
    public static void main(String[] args) throws Exception {
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in));
        for (String line; (line = in.readLine()) != null; ) {
            String[] c = line.split(" ");
            List<String> groups = c[4].equals("-") ? List.of() : List.of(c[4].split(","));
            String result;
            try {
                if (c[1].equals("client")) {
                    var b = PulsarClient.builder().serviceUrl(c[2]).tlsTrustCertsFilePath(args[0]).enableTlsHostnameVerification(true)
                            .operationTimeout(8, TimeUnit.SECONDS).connectionTimeout(5, TimeUnit.SECONDS).tlsNamedGroups(groups);
                    if (!c[3].equals("-")) b.sslProvider(c[3]);
                    try (PulsarClient client = b.build(); var producer = client.newProducer().topic("own").create()) {
                        producer.send("x".getBytes());
                        result = "sent";
                    }
                } else {
                    var b = PulsarAdmin.builder().serviceHttpUrl(c[2]).tlsTrustCertsFilePath(args[0]).enableTlsHostnameVerification(true)
                            .connectionTimeout(5, TimeUnit.SECONDS).requestTimeout(10, TimeUnit.SECONDS).tlsNamedGroups(groups);
                    if (!c[3].equals("-")) b.sslProvider(c[3]);
                    try (PulsarAdmin admin = b.build()) {
                        result = admin.clusters().getClusters().contains("standalone") ? "answered" : "other answer";
                    }
                }
            } catch (Throwable t) {
                Throwable last = t;
                while (last.getCause() != null && last.getCause() != last) last = last.getCause();
                result = "failed: " + String.valueOf(last.getMessage()).replaceAll("\\s+", " ");
            }
            System.out.println("CASE " + c[0] + " " + result);
        }
        System.exit(0);
    }
}

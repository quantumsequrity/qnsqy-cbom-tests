import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.util.Properties;
import org.apache.kafka.clients.producer.KafkaProducer;
import org.apache.kafka.clients.producer.ProducerRecord;

/** The Java client of the same commit as the broker. One case for each line of the input: number bootstrap provider groups. */
public class Own {
    public static void main(String[] args) throws Exception {
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in));
        for (String line; (line = in.readLine()) != null; ) {
            String[] c = line.split(" ");
            Properties p = new Properties();
            p.put("bootstrap.servers", c[1]);
            p.put("security.protocol", "SSL");
            p.put("ssl.truststore.type", "PEM");
            p.put("ssl.truststore.location", args[0]);
            if (!c[2].equals("JDK")) { p.put("security.providers", "ConscryptCreator"); p.put("ssl.provider", c[2]); }
            if (!c[3].equals("-")) p.put("ssl.named.groups", c[3]);
            p.put("max.block.ms", "8000");
            p.put("request.timeout.ms", "5000");
            p.put("delivery.timeout.ms", "8000");
            p.put("key.serializer", "org.apache.kafka.common.serialization.StringSerializer");
            p.put("value.serializer", "org.apache.kafka.common.serialization.StringSerializer");
            String result;
            try (KafkaProducer<String, String> producer = new KafkaProducer<>(p)) {
                producer.send(new ProducerRecord<>("own", "x")).get();
                result = "sent";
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

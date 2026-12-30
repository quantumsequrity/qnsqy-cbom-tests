import com.foxdebug.acode.sftp.MlKemKeyExchange;
import com.sshtools.client.SshClient;
import com.sshtools.client.SshClient.SshClientBuilder;
import com.sshtools.common.publickey.SshKeyUtils;
import com.sshtools.common.ssh.components.SshKeyPair;
import com.sshtools.common.ssh.components.jce.JCEProvider;
import java.io.ByteArrayInputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.Security;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/** Logs in again and again with the new key exchange and runs one command each time. */
public class Many {
    public static void main(String[] args) throws Exception {
        int port = Integer.parseInt(args[0]);
        int rounds = Integer.parseInt(args[1]);
        System.setProperty("maverick.log.nothread", "true");
        Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME);
        Security.insertProviderAt(new BouncyCastleProvider(), 1);
        JCEProvider.enableBouncyCastle(true);
        SshKeyPair key = SshKeyUtils.getPrivateKey(new ByteArrayInputStream(Files.readAllBytes(Path.of("t/key"))), "");

        AtomicInteger good = new AtomicInteger();
        Map<String, Integer> other = new TreeMap<>();
        long start = System.nanoTime();
        try (var threads = Executors.newFixedThreadPool(4)) {
            for (int i = 0; i < rounds; i++) {
                String word = "round-" + i;
                threads.submit(() -> {
                    String result;
                    try (SshClient client = SshClientBuilder.create().withHostname("127.0.0.1").withPort(port)
                            .withConnectTimeout(30000).withUsername("tester").withIdentities(key)
                            .onConfigure(context -> {
                                context.supportedKeyExchanges().add(new MlKemKeyExchange.Factory());
                                context.setPreferredKeyExchange(MlKemKeyExchange.NAME);
                                context.setHostKeyVerification((host, hostKey) -> true);
                            }).build()) {
                        StringBuffer answer = new StringBuffer();
                        client.executeCommandWithResult("echo " + word, answer);
                        String kex = client.getConnection().getKeyExchangeInUse();
                        result = answer.toString().trim().equals(word) && kex.equals(MlKemKeyExchange.NAME) ? null : "answer: " + answer + ", " + kex;
                    } catch (Throwable error) {
                        result = error.toString();
                    }
                    if (result == null) good.incrementAndGet();
                    else synchronized (other) { other.merge(result, 1, Integer::sum); }
                });
            }
            threads.shutdown();
            threads.awaitTermination(15, TimeUnit.MINUTES);
        }
        System.out.printf("%d of %d connections with %s, %d s%n", good.get(), rounds, MlKemKeyExchange.NAME, (System.nanoTime() - start) / 1_000_000_000L);
        other.forEach((text, n) -> System.out.println(n + " x " + text));
        System.exit(good.get() == rounds ? 0 : 1);
    }
}

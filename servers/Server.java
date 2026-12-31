// Server.java: a TLS server of Java's own library (JSSE). Arguments: PORT, client certificate wanted (true or false), protocols (- for Java's own choice), key stores.
import java.io.*;
import java.net.*;
import java.nio.file.*;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import javax.net.ssl.*;

public class Server {
    public static void main(String[] a) throws Exception {
        char[] pw = "changeit".toCharArray();
        KeyStore keys = KeyStore.getInstance("PKCS12"), trust = KeyStore.getInstance("PKCS12");
        keys.load(null, null);
        trust.load(null, null);
        for (int i = 3; i < a.length; i++) {
            KeyStore one = KeyStore.getInstance("PKCS12");
            try (InputStream in = new FileInputStream(a[i])) { one.load(in, pw); }
            String alias = one.aliases().nextElement();
            keys.setKeyEntry("key" + i, one.getKey(alias, pw), pw, one.getCertificateChain(alias));
        }
        try (InputStream in = new FileInputStream("certs/client.crt")) {
            trust.setCertificateEntry("client", CertificateFactory.getInstance("X.509").generateCertificate(in));
        }
        KeyManagerFactory k = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        k.init(keys, pw);
        TrustManagerFactory t = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        t.init(trust);
        SSLContext c = SSLContext.getInstance("TLS");
        c.init(k.getKeyManagers(), t.getTrustManagers(), null);
        SSLServerSocket s = (SSLServerSocket) c.getServerSocketFactory().createServerSocket(Integer.parseInt(a[0]), 50, InetAddress.getByName("127.0.0.1"));
        s.setNeedClientAuth(Boolean.parseBoolean(a[1]));
        if (!a[2].equals("-")) s.setEnabledProtocols(a[2].split(","));
        while (true) {
            Socket x = s.accept();
            new Thread(() -> {
                try (x) {
                    x.setSoTimeout(10000);
                    ((SSLSocket) x).startHandshake();
                    x.getOutputStream().write("HTTP/1.0 200 OK\r\n\r\nok\n".getBytes());
                } catch (IOException e) { }
            }).start();
        }
    }
}

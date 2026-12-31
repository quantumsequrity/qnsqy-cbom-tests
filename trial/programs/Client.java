import java.io.InputStream;
import java.security.cert.X509Certificate;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

/** One connection with the defaults of Java. Arguments: port, and "1.2" for TLS 1.2 only. */
public class Client {
    public static void main(String[] args) throws Exception {
        if (args.length == 0) {
            System.out.println("Java " + System.getProperty("java.version") + ", " + System.getProperty("java.vendor"));
            return;
        }
        TrustManager any = new X509TrustManager() { // the certificate of the trial, the key exchange stays as it is
            public void checkClientTrusted(X509Certificate[] chain, String type) { }
            public void checkServerTrusted(X509Certificate[] chain, String type) { }
            public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
        };
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(null, new TrustManager[] {any}, null);
        SSLSocket socket = (SSLSocket) context.getSocketFactory().createSocket("localhost", Integer.parseInt(args[0]));
        if (args.length > 1) {
            socket.setEnabledProtocols(new String[] {"TLSv1.2"});
        }
        socket.startHandshake();
        System.out.println(socket.getSession().getProtocol() + " " + socket.getSession().getCipherSuite());
        socket.getOutputStream().write("GET / HTTP/1.0\r\n\r\n".getBytes("US-ASCII"));
        socket.getOutputStream().flush();
        InputStream in = socket.getInputStream();
        byte[] buffer = new byte[4096];
        int all = 0;
        for (int n = in.read(buffer); n > 0; n = in.read(buffer)) {
            all += n;
        }
        System.out.println("bytes received: " + all);
        socket.close();
    }
}

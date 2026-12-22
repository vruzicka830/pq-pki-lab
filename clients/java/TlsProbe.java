// Usage: java TlsProbe.java HOST PORT ROOTS.pem REQUEST_ID [SNI], or --defaults
// Same fields as probe.py; JSSE has no public API for the group, so that one is empty.
import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.util.Base64;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;

public class TlsProbe {
    public static void main(String[] args) throws Exception {
        if (args.length == 1 && args[0].equals("--defaults")) {
            SSLParameters p = SSLContext.getDefault().getDefaultSSLParameters();
            System.out.println("groups\t" + String.join(";", p.getNamedGroups()));
            // getSignatureSchemes() returns null when the provider's defaults apply.
            String[] schemes = p.getSignatureSchemes();
            System.out.println("signature_schemes\t"
                    + (schemes == null ? "provider defaults (not listed by the API)" : String.join(";", schemes)));
            return;
        }
        String host = args[0];
        int port = Integer.parseInt(args[1]);
        String id = args[3];
        String sni = args.length > 4 ? args[4] : host;

        // Load each root separately and count the roots Java can't parse.
        KeyStore roots = KeyStore.getInstance(KeyStore.getDefaultType());
        roots.load(null, null);
        CertificateFactory factory = CertificateFactory.getInstance("X.509");
        String pem = Files.readString(Path.of(args[2]));
        Matcher m = Pattern.compile("-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", Pattern.DOTALL).matcher(pem);
        int count = 0;
        int skipped = 0;
        while (m.find()) {
            try {
                Certificate cert = factory.generateCertificate(
                        new ByteArrayInputStream(m.group().getBytes(StandardCharsets.US_ASCII)));
                roots.setCertificateEntry("root" + count++, cert);
            } catch (Exception e) {
                skipped++;
            }
        }
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(roots);
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(null, tmf.getTrustManagers(), null);

        String version = "";
        String leaf = "";
        String error = "";
        try (SSLSocket socket = (SSLSocket) context.getSocketFactory().createSocket()) {
            socket.connect(new java.net.InetSocketAddress(host, port), 10000);
            socket.setSoTimeout(10000);
            SSLParameters params = socket.getSSLParameters();
            params.setServerNames(List.of(new SNIHostName(sni)));
            params.setEndpointIdentificationAlgorithm("HTTPS");
            socket.setSSLParameters(params);
            socket.startHandshake();
            version = socket.getSession().getProtocol();
            Certificate[] chain = socket.getSession().getPeerCertificates();
            leaf = Base64.getEncoder().encodeToString(chain[0].getEncoded());
            OutputStream out = socket.getOutputStream();
            out.write(("GET /?id=" + id + " HTTP/1.1\r\nHost: " + sni + "\r\nConnection: close\r\n\r\n")
                    .getBytes(StandardCharsets.US_ASCII));
            out.flush();
            InputStream in = socket.getInputStream();
            byte[] buf = new byte[64];
            int n = in.read(buf);
            String status = n > 0 ? new String(buf, 0, n, StandardCharsets.US_ASCII).split("\r\n")[0] : "";
            if (!status.startsWith("HTTP/1.1 200")) {
                error = "unexpected response: " + status;
            }
        } catch (Exception e) {
            error = e.getClass().getSimpleName() + ": " + e.getMessage();
        }
        String notes = skipped > 0 ? skipped + " root(s) unreadable by this Java" : "";
        System.out.println(String.join("\t", version, "", leaf, error, notes));
    }
}

package org.com;

import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.Getter;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.com.crypto.CertificateService;
import org.com.crypto.CsrService;
import org.com.crypto.KeyPairGeneratorService;
import org.com.crypto.PemService;
import org.com.dto.CertificateResponse;
import org.com.dto.RegisterRequest;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.KeyPair;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.time.Duration;

@Getter
public class Client {
    private KeyPair keys;
    private PKCS10CertificationRequest clientCsr;
    private X509Certificate caCertificate;
    private X509Certificate clientCertificate;

    private final HttpClient client;
    private final String username;
    private final ObjectMapper mapper = new ObjectMapper();

    static {
        Security.addProvider(new BouncyCastleProvider());
    }

    public Client(String username) {
        this.client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();
        this.username = username;

        try {
            System.out.println("Generating %s keys...".formatted(username));
            keys = KeyPairGeneratorService.generateRSAKeyPair();
            System.out.println("Generating %s csr...".formatted(username));
            clientCsr = CsrService.generateCsr(keys, username);
        }
        catch (Exception e) {
            e.printStackTrace();
        }
    }

    public void registerClient() throws Exception {
        String csrPem = PemService.toPem(clientCsr);
        byte[] payload = mapper.writeValueAsBytes(new RegisterRequest(username, csrPem));

        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create("http://localhost:8081/api/ttp/register/user"))
                .header("Content-Type", "application/json")
                .header("Accept", "application/json")
                .POST(HttpRequest.BodyPublishers.ofByteArray(payload))
                .build();

        HttpResponse<byte[]> response = client.send(request, HttpResponse.BodyHandlers.ofByteArray());

        if (response.statusCode() != 200) {
            throw new Exception("Failed | HTTP error code : " + response.statusCode());
        }

        CertificateResponse certificateResponse = mapper.readValue(response.body(), CertificateResponse.class);
        clientCertificate = PemService.convertPemToCertificate(certificateResponse.certificatePem());
        System.out.println("Client Certificate | %s : %s |".formatted(CertificateService.getCommonName(clientCertificate), CertificateService.getRole(clientCertificate)));
    }

    public void requestCaCertificate() throws Exception {
        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create("http://localhost:8081/api/ttp/ca"))
                .header("Accept", "application/json")
                .GET()
                .build();

        HttpResponse<byte[]> response = client.send(request, HttpResponse.BodyHandlers.ofByteArray());

        if (response.statusCode() != 200) {
            throw new Exception("Failed | HTTP error code : " + response.statusCode());
        }

        CertificateResponse certificateResponse = mapper.readValue(response.body(), CertificateResponse.class);
        caCertificate = PemService.convertPemToCertificate(certificateResponse.certificatePem());
        System.out.println("Ca Certificate : %s".formatted(CertificateService.getCommonName(caCertificate)));
    }
}

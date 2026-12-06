package org.com.crypto;

import lombok.AccessLevel;
import lombok.NoArgsConstructor;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.openssl.PEMKeyPair;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaMiscPEMGenerator;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.util.io.pem.PemWriter;

import java.io.*;
import java.security.PrivateKey;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;

@NoArgsConstructor(access = AccessLevel.PRIVATE)
public final class PemService {
    public static String toPem(Object keyOrCert) throws IOException {
        StringWriter stringWriter = new StringWriter();
        try (PemWriter pemWriter = new PemWriter(stringWriter)) {
            pemWriter.writeObject(new JcaMiscPEMGenerator(keyOrCert));
        }
        return stringWriter.toString();
    }

    public static X509Certificate convertPemToCertificate(String certificate) throws Exception {
        InputStream in = new ByteArrayInputStream(certificate.getBytes());
        return (X509Certificate) CertificateFactory.getInstance("X509").generateCertificate(in);
    }

    public static PrivateKey convertPemToPrivateKey(String pem) throws IOException {
        try (PEMParser parser = new PEMParser(new StringReader(pem))) {
            Object object = parser.readObject();
            JcaPEMKeyConverter converter = new JcaPEMKeyConverter();
            if (object instanceof PEMKeyPair keyPair) return converter.getKeyPair(keyPair).getPrivate();
            if (object instanceof PrivateKeyInfo info) return converter.getPrivateKey(info);
            throw new IllegalArgumentException("PEM does not contain a private key");
        }
    }

    public static PKCS10CertificationRequest convertPemToCsr(String pem) throws IOException {
        try (PEMParser parser = new PEMParser(new StringReader(pem))) {
            if (parser.readObject() instanceof PKCS10CertificationRequest csr) return csr;
            throw new IllegalArgumentException("PEM does not contain a CSR");
        }
    }
}

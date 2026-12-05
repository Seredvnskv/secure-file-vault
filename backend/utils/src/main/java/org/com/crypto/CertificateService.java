package org.com.crypto;

import lombok.AccessLevel;
import lombok.NoArgsConstructor;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;

@NoArgsConstructor(access = AccessLevel.PRIVATE)
public final class CertificateService {
    public static X509Certificate generateRootCertificate(KeyPair keys, String role) throws Exception {
        X500Name subject = new X500Name("CN=" + role);
        Instant now = Instant.now();
        Date notBefore = Date.from(now);
        Date notAfter = Date.from(now.plus(365, ChronoUnit.DAYS));

        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(subject,
                BigInteger.valueOf(System.currentTimeMillis()), notBefore, notAfter, subject, keys.getPublic());
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
        builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign));

        ContentSigner signer = new JcaContentSignerBuilder(Constants.ALGORITHM_SHA)
                .setProvider(Constants.PROVIDER).build(keys.getPrivate());

        return new JcaX509CertificateConverter().setProvider(Constants.PROVIDER).getCertificate(builder.build(signer));
    }

    public static X509Certificate sign(PKCS10CertificationRequest csr, X509Certificate caCertificate, PrivateKey caPrivateKey) throws Exception {
        if (!CsrService.verify(csr)) {
            throw new IllegalArgumentException("Invalid CSR signature");
        }

        Instant now = Instant.now();
        Date notBefore = Date.from(now);
        Date notAfter = Date.from(now.plus(365, ChronoUnit.DAYS));
        X500Name issuer = X500Name.getInstance(caCertificate.getSubjectX500Principal().getEncoded());

        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(issuer,
                BigInteger.valueOf(System.currentTimeMillis()), notBefore, notAfter, csr.getSubject(), csr.getSubjectPublicKeyInfo());
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
        builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature));

        ContentSigner signer = new JcaContentSignerBuilder(Constants.ALGORITHM_SHA).setProvider(Constants.PROVIDER).build(caPrivateKey);

        return new JcaX509CertificateConverter().setProvider(Constants.PROVIDER).getCertificate(builder.build(signer));
    }
}

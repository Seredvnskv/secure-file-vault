package org.com.crypto;

import lombok.AccessLevel;
import lombok.NoArgsConstructor;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.X500NameBuilder;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x500.style.IETFUtils;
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
import java.time.Duration;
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

    public static X509Certificate sign(PKCS10CertificationRequest csr, String role, X509Certificate caCertificate, PrivateKey caPrivateKey) throws Exception {
        if (!CsrService.verify(csr)) {
            throw new IllegalArgumentException("Invalid CSR signature");
        }

        String commonName = getValue(csr.getSubject(), BCStyle.CN);
        X500Name subject = new X500NameBuilder()
                .addRDN(BCStyle.CN, commonName)
                .addRDN(BCStyle.OU, role)
                .build();

        Instant now = Instant.now();
        Date notBefore = Date.from(now.minusSeconds(60));
        Date notAfter = Date.from(now.plus(365, ChronoUnit.DAYS));
        X500Name issuer = X500Name.getInstance(caCertificate.getSubjectX500Principal().getEncoded());

        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(issuer,
                BigInteger.valueOf(System.currentTimeMillis()), notBefore, notAfter, subject, csr.getSubjectPublicKeyInfo());
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
        builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature | KeyUsage.keyEncipherment));

        ContentSigner signer = new JcaContentSignerBuilder(Constants.ALGORITHM_SHA).setProvider(Constants.PROVIDER).build(caPrivateKey);

        return new JcaX509CertificateConverter().setProvider(Constants.PROVIDER).getCertificate(builder.build(signer));
    }

    public static boolean verify(X509Certificate certificate, X509Certificate caCertificate) {
        try {
            certificate.checkValidity(Date.from(Instant.now()));
            certificate.verify(caCertificate.getPublicKey());
            return certificate.getIssuerX500Principal().equals(caCertificate.getSubjectX500Principal())
                    && certificate.getBasicConstraints() == -1;
        }
        catch (Exception e) {
            return false;
        }
    }

    public static String getCommonName(X509Certificate certificate) {
        return getValue(subjectOf(certificate), BCStyle.CN);
    }

    public static String getRole(X509Certificate certificate) {
        return getValue(subjectOf(certificate), BCStyle.OU);
    }

    private static X500Name subjectOf(X509Certificate certificate) {
        return X500Name.getInstance(certificate.getSubjectX500Principal().getEncoded());
    }

    private static String getValue(X500Name name, ASN1ObjectIdentifier field) {
        RDN[] rdns = name.getRDNs(field);
        if (rdns.length == 0) {
            throw new IllegalArgumentException("Missing " + BCStyle.INSTANCE.oidToDisplayName(field) + " in " + name);
        }
        return IETFUtils.valueToString(rdns[0].getFirst().getValue());
    }
}

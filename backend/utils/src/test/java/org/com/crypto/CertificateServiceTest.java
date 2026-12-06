package org.com.crypto;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.X500NameBuilder;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.security.KeyPair;
import java.security.Security;
import java.security.cert.X509Certificate;

import static org.junit.jupiter.api.Assertions.*;

public class CertificateServiceTest {

    @BeforeAll
    static void setUp() {
        Security.addProvider(new BouncyCastleProvider());
    }

    @Test
    public void simulateGeneratingUserCertificate() throws Exception {
        KeyPair ttpKeyPair = KeyPairGeneratorService.generateRSAKeyPair();
        X509Certificate caCertificate = CertificateService.generateRootCertificate(ttpKeyPair, Roles.TTP);

        KeyPair userKeyPair = KeyPairGeneratorService.generateRSAKeyPair();
        PKCS10CertificationRequest csr = CsrService.generateCsr(userKeyPair, "alice");
        X509Certificate userCertificate = CertificateService.sign(csr, Roles.USER, caCertificate, ttpKeyPair.getPrivate());

        userCertificate.verify(ttpKeyPair.getPublic());
        userCertificate.checkValidity();
        assertEquals(userKeyPair.getPublic(), userCertificate.getPublicKey());
        assertEquals("alice", CertificateService.getCommonName(userCertificate));
        assertEquals(Roles.USER, CertificateService.getRole(userCertificate));
    }

    @Test
    public void roleIsAssignedByTtpNotByRequester() throws Exception {
        KeyPair ttpKeyPair = KeyPairGeneratorService.generateRSAKeyPair();
        X509Certificate caCertificate = CertificateService.generateRootCertificate(ttpKeyPair, Roles.TTP);

        KeyPair userKeyPair = KeyPairGeneratorService.generateRSAKeyPair();
        X500Name forgedSubject = new X500NameBuilder()
                .addRDN(BCStyle.CN, "test")
                .addRDN(BCStyle.OU, Roles.SERVER)
                .build();
        ContentSigner signer = new JcaContentSignerBuilder(Constants.ALGORITHM_SHA)
                .setProvider(Constants.PROVIDER).build(userKeyPair.getPrivate());
        PKCS10CertificationRequest csr = new JcaPKCS10CertificationRequestBuilder(forgedSubject, userKeyPair.getPublic())
                .build(signer);

        X509Certificate certificate = CertificateService.sign(csr, Roles.USER, caCertificate, ttpKeyPair.getPrivate());

        assertEquals("test", CertificateService.getCommonName(certificate));
        assertEquals(Roles.USER, CertificateService.getRole(certificate));
    }

    @Test
    public void simulateUserAuthentication() throws Exception {
        KeyPair ttpKeyPair = KeyPairGeneratorService.generateRSAKeyPair();
        X509Certificate caCertificate = CertificateService.generateRootCertificate(ttpKeyPair, Roles.TTP);
        KeyPair userKeyPair = KeyPairGeneratorService.generateRSAKeyPair();
        PKCS10CertificationRequest csr = CsrService.generateCsr(userKeyPair, "alice");

        X509Certificate userCertificate = CertificateService.sign(csr, Roles.USER, caCertificate, ttpKeyPair.getPrivate());
        userCertificate.verify(caCertificate.getPublicKey());
        userCertificate.checkValidity();

        byte[] challenge = NonceGeneratorService.generateNonce();
        byte[] signedChallenge = SignatureService.sign(challenge, userKeyPair.getPrivate());
        boolean authenticated = SignatureService.verify(challenge, signedChallenge, userCertificate.getPublicKey());

        assertTrue(authenticated);
    }
}

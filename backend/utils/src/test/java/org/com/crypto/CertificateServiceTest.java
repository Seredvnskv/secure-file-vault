package org.com.crypto;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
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
        PKCS10CertificationRequest csr = CsrService.generateCsr(userKeyPair, Roles.USER);
        X509Certificate userCertificate = CertificateService.sign(csr, caCertificate, ttpKeyPair.getPrivate());

        userCertificate.verify(ttpKeyPair.getPublic());
        userCertificate.checkValidity();
        assertEquals(userKeyPair.getPublic(), userCertificate.getPublicKey());
    }
}

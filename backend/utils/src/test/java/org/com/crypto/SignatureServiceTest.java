package org.com.crypto;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.security.KeyPair;
import java.security.Security;

import static org.junit.jupiter.api.Assertions.*;

public class SignatureServiceTest {
    @BeforeAll
    static void setUp() {
        Security.addProvider(new BouncyCastleProvider());
    }

    @Test
    public void simulateSigning() throws Exception {
        KeyPair keys = KeyPairGeneratorService.generateRSAKeyPair();
        byte[] bytes = NonceGeneratorService.generateNonce();
        byte[] signed = SignatureService.sign(bytes, keys.getPrivate());
        assertTrue(SignatureService.verify(bytes, signed, keys.getPublic()));
    }
}

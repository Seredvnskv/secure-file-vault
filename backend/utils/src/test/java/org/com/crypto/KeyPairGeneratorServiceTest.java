package org.com.crypto;

import org.junit.jupiter.api.Test;

import java.security.KeyPair;
import java.security.interfaces.RSAPublicKey;

import static org.junit.jupiter.api.Assertions.*;

public class KeyPairGeneratorServiceTest {

    @Test
    public void generateRSAKeyPair() throws Exception {
        KeyPair keys = KeyPairGeneratorService.generateRSAKeyPair();

        assertEquals("RSA", keys.getPublic().getAlgorithm());
        RSAPublicKey pub = (RSAPublicKey) keys.getPublic();
        assertEquals(4096, pub.getModulus().bitLength());
    }

    @Test
    void everyCallGivesDifferentKeys() throws Exception {
        assertNotEquals(KeyPairGeneratorService.generateRSAKeyPair().getPublic(),
                KeyPairGeneratorService.generateRSAKeyPair().getPublic());
    }
}

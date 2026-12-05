package org.com.crypto;

import lombok.AccessLevel;
import lombok.NoArgsConstructor;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;

@NoArgsConstructor(access = AccessLevel.PRIVATE)
public final class KeyPairGeneratorService {
    public static KeyPair generateRSAKeyPair() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance(Constants.ALGORITHM_RSA);
        generator.initialize(Constants.RSA_KEY_SIZE);
        return generator.generateKeyPair();
    }
}

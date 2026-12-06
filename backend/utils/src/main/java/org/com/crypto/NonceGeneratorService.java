package org.com.crypto;

import lombok.AccessLevel;
import lombok.NoArgsConstructor;

import java.security.SecureRandom;

@NoArgsConstructor(access = AccessLevel.PRIVATE)
public final class NonceGeneratorService {
    private static final SecureRandom RANDOM = new SecureRandom();

    public static byte[] generateNonce() {
        byte[] nonce = new byte[Constants.NONCE_SIZE];
        RANDOM.nextBytes(nonce);
        return nonce;
    }
}

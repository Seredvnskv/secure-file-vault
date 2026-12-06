package org.com.crypto;

import lombok.AccessLevel;
import lombok.NoArgsConstructor;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import java.security.SecureRandom;

@NoArgsConstructor(access = AccessLevel.PRIVATE)
public final class AESKeyGeneratorService {
    public static SecretKey generateAESKey() throws Exception {
        KeyGenerator generator = KeyGenerator.getInstance(Constants.ALGORITHM_AES, Constants.PROVIDER);
        generator.init(Constants.AES_KEY_SIZE, new SecureRandom());
        return generator.generateKey();
    }
}

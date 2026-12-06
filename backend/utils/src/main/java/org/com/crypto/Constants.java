package org.com.crypto;

import lombok.AccessLevel;
import lombok.NoArgsConstructor;

@NoArgsConstructor(access = AccessLevel.PRIVATE)
public final class Constants {
    public static final String PROVIDER = "BC";
    public static final String ALGORITHM_SHA = "SHA256withRSA";
    public static final String ALGORITHM_RSA = "RSA";
    public static final String ALGORITHM_AES = "AES";
    public static final String ALGORITHM_ENCRYPT = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";
    public static final int RSA_KEY_SIZE = 4096;
    public static final int AES_KEY_SIZE = 256;
    public static final int NONCE_SIZE = 32;
}

package org.com.crypto;

import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.MGF1ParameterSpec;

public class EncryptionService {
    private static final OAEPParameterSpec OAEP_PARAMS =
            new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);

    public static byte[] encrypt(byte[] data, PublicKey publicKey) throws Exception {
        Cipher cipher = Cipher.getInstance(Constants.ALGORITHM_ENCRYPT, Constants.PROVIDER);
        cipher.init(Cipher.ENCRYPT_MODE, publicKey, OAEP_PARAMS);
        return cipher.doFinal(data);
    }

    public static byte[] decrypt(byte[] data, PrivateKey privateKey) throws Exception {
        Cipher cipher = Cipher.getInstance(Constants.ALGORITHM_ENCRYPT, Constants.PROVIDER);
        cipher.init(Cipher.DECRYPT_MODE, privateKey, OAEP_PARAMS);
        return cipher.doFinal(data);
    }
}

package org.com.crypto;

import lombok.AccessLevel;
import lombok.NoArgsConstructor;

import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;

@NoArgsConstructor(access = AccessLevel.PRIVATE)
public final class SignatureService {

    public static byte[] sign(byte[] data, PrivateKey privateKey) throws Exception {
        Signature signature = Signature.getInstance(Constants.ALGORITHM_SHA, Constants.PROVIDER);
        signature.initSign(privateKey);
        signature.update(data);
        return signature.sign();
    }

    public static boolean verify(byte[] data, byte[] signed, PublicKey publicKey) throws Exception {
        Signature signature = Signature.getInstance(Constants.ALGORITHM_SHA, Constants.PROVIDER);
        signature.initVerify(publicKey);
        signature.update(data);
        return signature.verify(signed);
    }
}

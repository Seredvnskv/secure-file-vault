package org.com.crypto;

import lombok.AccessLevel;
import lombok.NoArgsConstructor;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.X500NameBuilder;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;

import java.security.KeyPair;

@NoArgsConstructor(access = AccessLevel.PRIVATE)
public final class CsrService {

    public static PKCS10CertificationRequest generateCsr(KeyPair keys, String name) throws OperatorCreationException {
        X500Name subject = new X500NameBuilder().addRDN(BCStyle.CN, name).build();
        ContentSigner signer = new JcaContentSignerBuilder(Constants.ALGORITHM_SHA).setProvider(Constants.PROVIDER).build(keys.getPrivate());
        return new JcaPKCS10CertificationRequestBuilder(subject, keys.getPublic()).build(signer);
    }

    public static boolean verify(PKCS10CertificationRequest csr) throws Exception {
        return csr.isSignatureValid(new JcaContentVerifierProviderBuilder().setProvider(Constants.PROVIDER).build(csr.getSubjectPublicKeyInfo()));
    }
}

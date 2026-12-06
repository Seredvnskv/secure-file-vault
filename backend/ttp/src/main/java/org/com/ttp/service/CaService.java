package org.com.ttp.service;

import lombok.Getter;
import lombok.extern.log4j.Log4j2;
import org.com.crypto.CertificateService;
import org.com.crypto.KeyPairGeneratorService;
import org.com.crypto.PemService;
import org.com.crypto.Roles;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.stereotype.Service;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;

@Service
@Getter
@Log4j2
public class CaService implements ApplicationRunner {
    private final Path certFile;
    private final Path keyFile;

    private PrivateKey caPrivateKey;
    private X509Certificate caCertificate;

    public CaService(@Value("${ttp.storage}") String directory) {
        this.certFile = Path.of(directory, "ca.crt").normalize().toAbsolutePath();
        this.keyFile  = Path.of(directory, "ca.key").normalize().toAbsolutePath();
    }

    @Override
    public void run(ApplicationArguments args) throws Exception {
        if (Files.exists(certFile) && Files.exists(keyFile)) {
            log.info("Loading CA from {}", certFile);
            caCertificate = PemService.convertPemToCertificate(Files.readString(certFile));
            caPrivateKey  = PemService.convertPemToPrivateKey(Files.readString(keyFile));
        } else {
            log.info("Generating new CA...");
            KeyPair keys  = KeyPairGeneratorService.generateRSAKeyPair();
            caCertificate = CertificateService.generateRootCertificate(keys, Roles.TTP);
            caPrivateKey  = keys.getPrivate();

            Files.createDirectories(certFile.getParent());
            Files.writeString(certFile, PemService.toPem(caCertificate));
            Files.writeString(keyFile,  PemService.toPem(caPrivateKey));
            log.info("CA saved to {}", certFile);
        }
    }


}

package org.com.ttp.controller;

import lombok.extern.log4j.Log4j2;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.com.crypto.CertificateService;
import org.com.crypto.PemService;
import org.com.crypto.Roles;
import org.com.dto.CertificateResponse;
import org.com.dto.RegisterRequest;
import org.com.ttp.service.CaService;
import org.springframework.web.bind.annotation.*;

import java.security.cert.X509Certificate;

@RestController
@RequestMapping("/api/ttp/")
@Log4j2
public class TtpController {

    private final CaService caService;

    public TtpController(CaService caService) {
        this.caService = caService;
    }

    @PostMapping("register/user")
    public CertificateResponse register(@RequestBody RegisterRequest registerRequest) {
        try {
            PKCS10CertificationRequest csr = PemService.convertPemToCsr(registerRequest.csrPem());
            X509Certificate cert = CertificateService.sign(csr, Roles.USER, caService.getCaCertificate(), caService.getCaPrivateKey());
            return new CertificateResponse(PemService.toPem(cert));
        } catch (Exception e) {
            log.error("Registration for %s failed : %s".formatted(registerRequest.username(), e.getMessage()));
            throw new IllegalStateException("Registration for %s failed : %s".formatted(registerRequest.username(), e.getMessage()));
        }
    }

    @GetMapping("ca")
    public CertificateResponse getCaCertificate() {
        try {
            X509Certificate cert = caService.getCaCertificate();
            return new CertificateResponse(PemService.toPem(cert));
        }
        catch (Exception e) {
            log.error("Error while getting ca certificate : %s".formatted(e.getMessage()));
            throw new IllegalStateException("Error while getting ca certificate : %s".formatted(e.getMessage()));
        }
    }
}

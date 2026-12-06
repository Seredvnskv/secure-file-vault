package org.com;

import org.com.crypto.CertificateService;

public class Main {
    public static void main(String[] args) {
        Client client = new Client("alice");

        try {
            client.registerClient();
            client.requestCaCertificate();

            boolean isVerified = CertificateService.verify(client.getClientCertificate(), client.getCaCertificate());
            if (isVerified) {
                System.out.println("Certificate verified");
            }
            else {
                System.out.println("Certificate not verified");
            }
        }
        catch (Exception e) {
            System.out.println(e.getMessage());
        }
    }
}

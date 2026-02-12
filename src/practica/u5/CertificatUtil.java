package practica.u5;

import java.io.*;
import java.security.*;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Date;

public class CertificatUtil {

    public static KeyStore carregarKeyStore(String pathKeystore, String password) throws Exception {
        KeyStore ks = KeyStore.getInstance("JKS");
        try (FileInputStream fis = new FileInputStream(pathKeystore)) {
            ks.load(fis, password.toCharArray());
        }
        return ks;
    }

    public static X509Certificate obtenirCertificat(KeyStore ks, String alias) throws KeyStoreException {
        java.security.cert.Certificate cert = ks.getCertificate(alias);
        if (cert instanceof X509Certificate) {
            return (X509Certificate) cert;
        }
        return null;
    }

    public static byte[] certificatABytes(X509Certificate cert) throws CertificateException, IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        bos.write(cert.getEncoded());
        return bos.toByteArray();
    }

    public static X509Certificate bytesACertificat(byte[] certBytes) throws CertificateException {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        return (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(certBytes));
    }

    public static boolean validarCertificatAutofirmat(X509Certificate cert) {
        try {
            Date ara = new Date();
            cert.checkValidity(ara);
            cert.verify(cert.getPublicKey());
            return true;
        } catch (Exception e) {
            System.err.println("Validació del certificat fallida: " + e.getMessage());
            return false;
        }
    }
}

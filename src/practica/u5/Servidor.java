package practica.u5;

import java.io.*;
import java.net.ServerSocket;
import java.net.Socket;
import java.security.Key;
import java.security.KeyStore;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

public class Servidor {
    private static final int PORT = 5555;

    private static String bytesToHex(byte[] data, int maxBytes) {
        if (data == null || data.length == 0) return "(buit)";
        StringBuilder sb = new StringBuilder();
        int n = Math.min(data.length, maxBytes);
        for (int i = 0; i < n; i++) sb.append(String.format("%02X", data[i]));
        if (data.length > maxBytes) sb.append("...");
        return sb.toString();
    }
    private static final String ACK_MSG = "DataRecived";
    private static final String KEYSTORE_PATH = "server.jks";
    private static final String KEYSTORE_PASS = "storepass";
    private static final String KEY_ALIAS = "server";

    public static void main(String[] args) {
        boolean usarCertificat = args.length > 0 && "cert".equalsIgnoreCase(args[0]);

        KeyPair parellaClaus = null;
        PrivateKey clauPrivada = null;
        byte[] certificatBytes = null;
        X509Certificate cert = null;

        if (usarCertificat) {
            try {
                KeyStore ks = CertificatUtil.carregarKeyStore(KEYSTORE_PATH, KEYSTORE_PASS);
                cert = CertificatUtil.obtenirCertificat(ks, KEY_ALIAS);
                if (cert == null) {
                    System.err.println("No s'ha trobat el certificat amb alias '" + KEY_ALIAS + "'. Genera server.jks amb keytool.");
                    return;
                }
                certificatBytes = CertificatUtil.certificatABytes(cert);
                Key key = ks.getKey(KEY_ALIAS, KEYSTORE_PASS.toCharArray());
                if (key instanceof PrivateKey) {
                    clauPrivada = (PrivateKey) key;
                }
            } catch (Exception e) {
                System.err.println("Error carregant certificat/keystore: " + e.getMessage());
                return;
            }
        }

        if (!usarCertificat || clauPrivada == null) {
            parellaClaus = RSA_Asimetric.randomGenerate(2048);
            if (parellaClaus == null) {
                System.err.println("Error generant parella de claus RSA.");
                return;
            }
            clauPrivada = parellaClaus.getPrivate();
        }

        try (ServerSocket serverSocket = new ServerSocket(PORT)) {
            System.out.println("Servidor escoltant al port " + PORT + (usarCertificat ? " (amb certificat)" : "") + ". Esperant client...");

            try (Socket socket = serverSocket.accept();
                 ObjectOutputStream out = new ObjectOutputStream(socket.getOutputStream());
                 ObjectInputStream in = new ObjectInputStream(socket.getInputStream())) {

                if (usarCertificat && certificatBytes != null) {
                    out.writeObject(certificatBytes);
                } else {
                    byte[] pubBytes = parellaClaus.getPublic().getEncoded();
                    System.out.println("Enviant clau pública al client (fingerprint): " + bytesToHex(pubBytes, 20));
                    out.writeObject(parellaClaus.getPublic());
                }
                out.flush();

                packet paquetClau = (packet) in.readObject();
                byte[] desxifrat = RSA_Asimetric.decryptData(paquetClau.message, clauPrivada);
                if (desxifrat == null || desxifrat.length < 32) {
                    System.err.println("Error desxifrant la clau simètrica.");
                    return;
                }
                int keyLen = desxifrat.length - 32;
                byte[] keyBytes = new byte[keyLen];
                byte[] hashRebut = new byte[32];
                System.arraycopy(desxifrat, 0, keyBytes, 0, keyLen);
                System.arraycopy(desxifrat, keyLen, hashRebut, 0, 32);

                byte[] hashGenerat = Hash.hashData(keyBytes);
                if (!Hash.compareHashBytes(hashRebut, hashGenerat)) {
                    System.err.println("Integritat de la clau simètrica no verificada. Es tanca la connexió.");
                    return;
                }

                SecretKey clauSimetrica = new SecretKeySpec(keyBytes, "AES");
                System.out.println("Clau simètrica rebuda i verificada. A l'espera de missatges...");

                while (true) {
                    packet paquet = (packet) in.readObject();
                    byte[] missatgeDesxifrat = AES_Simetric.decryptData(clauSimetrica, paquet.message);
                    byte[] hashMissatgeDesxifrat = AES_Simetric.decryptData(clauSimetrica, paquet.hash);
                    if (missatgeDesxifrat == null || hashMissatgeDesxifrat == null) {
                        System.err.println("Error desxifrant missatge.");
                        break;
                    }
                    byte[] hashCalculat = Hash.hashData(missatgeDesxifrat);
                    if (!Hash.compareHashBytes(hashMissatgeDesxifrat, hashCalculat)) {
                        System.err.println("Integritat del missatge no verificada.");
                        break;
                    }
                    String paraula = new String(missatgeDesxifrat, "UTF-8");
                    System.out.println("Paraula rebuda: " + paraula);
                    if ("adeu".equalsIgnoreCase(paraula.trim())) {
                        System.out.println("Client ha dit adeu. Tancant connexió.");
                        break;
                    }

                    byte[] ackBytes = ACK_MSG.getBytes("UTF-8");
                    byte[] hashAck = Hash.hashData(ackBytes);
                    byte[] ackXifrat = AES_Simetric.encryptData(clauSimetrica, ackBytes);
                    byte[] hashAckXifrat = AES_Simetric.encryptData(clauSimetrica, hashAck);
                    out.writeObject(new packet(ackXifrat, hashAckXifrat));
                    out.flush();
                }
            } catch (EOFException e) {
                System.out.println("Client tancat.");
            } catch (IOException | ClassNotFoundException e) {
                System.err.println("Servidor: " + e.getMessage());
            }
        } catch (IOException e) {
            System.err.println("Servidor: " + e.getMessage());
        }
    }
}

package practica.u5;

import java.io.*;
import java.net.Socket;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.util.Scanner;
import javax.crypto.SecretKey;

public class Client {
    private static final String HOST = "localhost";

    private static String bytesToHex(byte[] data, int maxBytes) {
        if (data == null || data.length == 0) return "(buit)";
        StringBuilder sb = new StringBuilder();
        int n = Math.min(data.length, maxBytes);
        for (int i = 0; i < n; i++) sb.append(String.format("%02X", data[i]));
        if (data.length > maxBytes) sb.append("...");
        return sb.toString();
    }
    private static final int PORT = 5555;
    private static final String PARAULA_SORTIDA = "adeu";

    public static void main(String[] args) {
        boolean usarCertificat = args.length > 0 && "cert".equalsIgnoreCase(args[0]);
        boolean simularCertificatFals = args.length > 1 && "fake".equalsIgnoreCase(args[1]);

        try (Socket socket = new Socket(HOST, PORT);
             ObjectOutputStream out = new ObjectOutputStream(socket.getOutputStream());
             ObjectInputStream in = new ObjectInputStream(socket.getInputStream());
             Scanner teclat = new Scanner(System.in, "UTF-8")) {

            Object rebut = in.readObject();
            PublicKey clauPublicaServidor = null;

            if (rebut instanceof byte[]) {
                X509Certificate cert = CertificatUtil.bytesACertificat((byte[]) rebut);
                if (simularCertificatFals) {
                    System.out.println("[Simulació d'atac] Certificat rebutjat (simulació de certificat fals).");
                    return;
                }
                if (!CertificatUtil.validarCertificatAutofirmat(cert)) {
                    System.err.println("El certificat no és vàlid. Es tanca la connexió.");
                    return;
                }
                clauPublicaServidor = cert.getPublicKey();
                System.out.println("Certificat del servidor validat. Clau pública obtinguda.");
            } else if (rebut instanceof PublicKey) {
                clauPublicaServidor = (PublicKey) rebut;
                System.out.println("Clau pública rebuda del servidor (fingerprint): " + bytesToHex(clauPublicaServidor.getEncoded(), 20));
            }

            if (clauPublicaServidor == null) {
                System.err.println("No s'ha pogut obtenir la clau pública.");
                return;
            }

            SecretKey clauSimetrica = AES_Simetric.keygenKeyGeneration(128);
            byte[] keyBytes = clauSimetrica.getEncoded();
            byte[] hashClau = Hash.hashData(keyBytes);
            byte[] payload = new byte[keyBytes.length + hashClau.length];
            System.arraycopy(keyBytes, 0, payload, 0, keyBytes.length);
            System.arraycopy(hashClau, 0, payload, keyBytes.length, hashClau.length);
            byte[] payloadXifrat = RSA_Asimetric.encryptData(payload, clauPublicaServidor);
            out.writeObject(new packet(payloadXifrat, new byte[0]));
            out.flush();

            System.out.println("Clau simètrica enviada. Escriu paraules (escriu '" + PARAULA_SORTIDA + "' per acabar).");
            System.out.println("Per cada paraula pots enviar-la correcte (c) o simular alteració (a) per provar que el servidor detecta l'intent de 'robar' o modificar les dades.");

            while (true) {
                String paraula = teclat.nextLine();
                if (paraula == null || paraula.trim().isEmpty()) continue;
                if (PARAULA_SORTIDA.equalsIgnoreCase(paraula.trim())) {
                    System.out.println("Tancant connexió.");
                    break;
                }

                System.out.print("Enviar correcte (c) o simular alteració del hash (a) per provar detecció? [c] ");
                String mode = teclat.nextLine();
                if (mode == null) mode = "";
                boolean simularAlteracio = mode.trim().equalsIgnoreCase("a") || mode.trim().equalsIgnoreCase("alteracio");

                byte[] paraulaBytes = paraula.getBytes("UTF-8");
                byte[] hashParaula = Hash.hashData(paraulaBytes);
                byte[] paraulaXifrada = AES_Simetric.encryptData(clauSimetrica, paraulaBytes);
                byte[] hashParaulaXifrat;
                if (simularAlteracio) {
                    byte[] hashFals = Hash.hashData("hash_alterat_trampa".getBytes("UTF-8"));
                    hashParaulaXifrat = AES_Simetric.encryptData(clauSimetrica, hashFals);
                    System.out.println("[Simulació] Enviant paraula amb hash ALTERAT. El servidor ha de detectar-ho.");
                } else {
                    hashParaulaXifrat = AES_Simetric.encryptData(clauSimetrica, hashParaula);
                }
                out.writeObject(new packet(paraulaXifrada, hashParaulaXifrat));
                out.flush();

                try {
                    packet paquetAck = (packet) in.readObject();
                    byte[] ackDesxifrat = AES_Simetric.decryptData(clauSimetrica, paquetAck.message);
                    byte[] hashAckDesxifrat = AES_Simetric.decryptData(clauSimetrica, paquetAck.hash);
                    if (ackDesxifrat != null && hashAckDesxifrat != null) {
                        byte[] hashAckCalculat = Hash.hashData(ackDesxifrat);
                        if (Hash.compareHashBytes(hashAckDesxifrat, hashAckCalculat)) {
                            System.out.println("Acús de rebut: " + new String(ackDesxifrat, "UTF-8"));
                        }
                    }
                } catch (EOFException e) {
                    if (simularAlteracio) {
                        System.out.println("[Simulació] El servidor ha detectat la alteració i ha tancat la connexió (integritat no verificada).");
                        break;
                    } else {
                        throw e;
                    }
                } catch (IOException e) {
                    if (simularAlteracio && (e.getMessage() == null || e.getMessage().toLowerCase().contains("reset") || e.getMessage().toLowerCase().contains("closed"))) {
                        System.out.println("[Simulació] El servidor ha detectat la alteració i ha tancat la connexió.");
                        break;
                    } else {
                        throw e;
                    }
                }
            }
        } catch (Exception e) {
            System.err.println("Client: " + e.getMessage());
        }
    }
}

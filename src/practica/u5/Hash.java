package practica.u5;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

public class Hash {
    public static SecretKey passwordKeyGeneration(String text, int keySize) {
        SecretKey sKey = null;
        if ((keySize == 128) || (keySize == 192) || (keySize == 256)) {
            try {
                byte[] data = text.getBytes("UTF-8");
                MessageDigest md = MessageDigest.getInstance("SHA-256");
                byte[] hash = md.digest(data);
                byte[] key = Arrays.copyOf(hash, keySize / 8);
                sKey = new SecretKeySpec(key, "AES");
            } catch (Exception ex) {
                System.err.println("Error generant la clau:" + ex);
            }
        }
        return sKey;
    }

    public static boolean compareHash(SecretKey hashclient, SecretKey hashserver) {
        if (new String(hashclient.getEncoded(), StandardCharsets.UTF_8).equals(new String(hashserver.getEncoded(), StandardCharsets.UTF_8))) {
            System.out.println("Hash correcte, el missatge no ha estat modificat");
            return true;
        } else {
            System.out.println("Hash incorrecte, el missatge ha estat modificat");
            return false;
        }
    }

    public static byte[] hashData(byte[] data) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return md.digest(data);
        } catch (Exception ex) {
            System.err.println("Error generant hash: " + ex);
            return null;
        }
    }

    private static String fingerprintHex(byte[] data, int maxBytes) {
        if (data == null || data.length == 0) return "(buit)";
        StringBuilder sb = new StringBuilder();
        int n = Math.min(data.length, maxBytes);
        for (int i = 0; i < n; i++) {
            sb.append(String.format("%02X", data[i]));
        }
        if (data.length > maxBytes) sb.append("...");
        return sb.toString();
    }

    public static boolean compareHashBytes(byte[] hashRebut, byte[] hashGenerat) {
        if (hashRebut != null && hashGenerat != null && Arrays.equals(hashRebut, hashGenerat)) {
            System.out.println("Hash correcte, el missatge no ha estat modificat. Fingerprint (hex): " + fingerprintHex(hashGenerat, 16));
            return true;
        } else {
            System.out.println("Hash incorrecte, el missatge ha estat modificat. Rebut: " + fingerprintHex(hashRebut, 8) + " | Calculat: " + fingerprintHex(hashGenerat, 8));
            return false;
        }
    }
}

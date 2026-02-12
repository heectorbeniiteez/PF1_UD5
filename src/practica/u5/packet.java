package practica.u5;

import java.io.Serializable;

public class packet implements Serializable {
    public byte[] message;
    public byte[] hash;

    public packet(byte[] m, byte[] k) {
        message = m;
        hash = k;
    }
}

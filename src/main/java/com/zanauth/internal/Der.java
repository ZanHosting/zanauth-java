package com.zanauth.internal;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.util.Arrays;

/** Minimal DER helpers to convert JWKs into JDK keys and convert ECDSA signatures between JOSE and DER formats. */
public final class Der {
    private Der() {}

    public static byte[] item(int tag, byte[]... contents) {
        ByteArrayOutputStream content = new ByteArrayOutputStream();
        for (byte[] part : contents) {
            content.write(part, 0, part.length);
        }
        int length = content.size();
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(tag);
        if (length < 128) {
            out.write(length);
        } else {
            byte[] bytes = BigInteger.valueOf(length).toByteArray();
            int skip = bytes[0] == 0 ? 1 : 0;
            out.write(0x80 | (bytes.length - skip));
            out.write(bytes, skip, bytes.length - skip);
        }
        out.write(content.toByteArray(), 0, length);
        return out.toByteArray();
    }

    public static byte[] integer(byte[] unsigned) {
        return item(0x02, new BigInteger(1, unsigned).toByteArray());
    }

    /** Wraps key data in a SubjectPublicKeyInfo structure. */
    public static byte[] publicKey(byte[] algorithm, byte[] key) {
        return item(0x30, item(0x30, algorithm), item(0x03, new byte[] {0}, key));
    }

    /** JWS concatenates raw r and s values; the JDK verifies and signs DER-encoded ECDSA signatures. */
    public static byte[] ecdsaFromRaw(byte[] raw) {
        int size = raw.length / 2;
        return item(0x30, integer(Arrays.copyOfRange(raw, 0, size)), integer(Arrays.copyOfRange(raw, size, raw.length)));
    }

    public static byte[] ecdsaToRaw(byte[] der, int size) {
        int at = (der[1] & 0xff) == 0x81 ? 3 : 2;
        byte[] raw = new byte[2 * size];
        for (int i = 0; i < 2; i++) {
            int length = der[at + 1] & 0xff;
            int from = at + 2;
            int take = Math.min(length, size);
            System.arraycopy(der, from + length - take, raw, (i + 1) * size - take, take);
            at = from + length;
        }
        return raw;
    }
}

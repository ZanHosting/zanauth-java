package com.zanauth.internal;

import java.util.Base64;

public final class Base64Url {
    private Base64Url() {}

    public static String encode(byte[] data) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(data);
    }

    /** Returns null for anything other than canonical unpadded base64url. */
    public static byte[] decode(String value) {
        try {
            byte[] decoded = Base64.getUrlDecoder().decode(value);
            return encode(decoded).equals(value) ? decoded : null;
        } catch (IllegalArgumentException error) {
            return null;
        }
    }
}

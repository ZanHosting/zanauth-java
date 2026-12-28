package com.zanauth.internal;

import java.security.SecureRandom;

public final class Random {
    private static final SecureRandom SOURCE = new SecureRandom();

    private Random() {}

    public static byte[] bytes(int length) {
        byte[] out = new byte[length];
        SOURCE.nextBytes(out);
        return out;
    }
}

package com.zanauth;

import java.util.List;
import java.util.Map;
import java.util.Objects;

/** Cookies to set (by name) and leftover cookie names to clear. */
public final class SealedCookies {
    private final Map<String, String> cookies;
    private final List<String> clear;

    SealedCookies(Map<String, String> cookies, List<String> clear) {
        this.cookies = cookies;
        this.clear = clear;
    }

    public Map<String, String> cookies() {
        return cookies;
    }

    public List<String> clear() {
        return clear;
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof SealedCookies that
            && Objects.equals(cookies, that.cookies)
            && Objects.equals(clear, that.clear);
    }

    @Override
    public int hashCode() {
        return Objects.hash(cookies, clear);
    }

    @Override
    public String toString() {
        return "SealedCookies[cookies=" + cookies.keySet() + ", clear=" + clear + "]";
    }
}

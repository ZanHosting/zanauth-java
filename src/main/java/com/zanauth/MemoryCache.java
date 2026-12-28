package com.zanauth;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** In-process cache used by default when no custom {@link Cache} is supplied. */
public final class MemoryCache implements Cache {
    private final Map<String, Map<String, Object>> entries = new ConcurrentHashMap<>();

    @Override
    public Map<String, Object> get(String key) {
        return entries.get(key);
    }

    @Override
    public void set(String key, Map<String, Object> value) {
        entries.put(key, value);
    }
}

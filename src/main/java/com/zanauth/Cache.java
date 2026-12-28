package com.zanauth;

import java.util.Map;

/**
 * Cache for discovery metadata, signing keys, and machine tokens. Entries are
 * maps of strings, numbers, booleans, lists, and maps. Because anything that can
 * write here controls which keys tokens are verified against, keep this store
 * private to your application.
 */
public interface Cache {
    /** Returns the cached entry, or null if absent. */
    Map<String, Object> get(String key);

    void set(String key, Map<String, Object> value);
}

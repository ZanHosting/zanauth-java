package com.zanauth.api;

import java.util.Map;

/**
 * What a {@code client.api} or {@code client.account} call may be given besides what it needs, such as
 * {@code new CallOptions().idempotencyKey("order-7")}.
 */
public final class CallOptions {
    private String idempotencyKey;
    private Map<String, String> query;

    /** Sent with a write; the SDK makes one when none is given. */
    public CallOptions idempotencyKey(String value) {
        idempotencyKey = value;
        return this;
    }

    /** Optional query parameters by name. */
    public CallOptions query(Map<String, String> values) {
        query = values;
        return this;
    }

    String idempotencyKey() {
        return idempotencyKey;
    }

    Map<String, String> query() {
        return query;
    }
}

package com.zanauth.internal;

import java.io.IOException;
import java.net.URI;
import java.time.Duration;
import java.util.Map;

/** Sends a single HTTP request and returns its response without following redirects. */
public interface Transport {
    /** HTTP response; {@code large} is true when the body exceeded the size limit and was discarded. */
    record Answer(int status, Map<String, String> headers, byte[] body, boolean large) {}

    Answer send(String method, URI url, Map<String, String> headers, byte[] body, int limit, Duration timeout)
        throws IOException, InterruptedException;

    /** Uses java.net.http when available; Android only provides HttpURLConnection. */
    static Transport platform() {
        try {
            Class.forName("java.net.http.HttpClient");
        } catch (ClassNotFoundException absent) {
            return new UrlConnectionTransport();
        }
        return new HttpClientTransport();
    }
}

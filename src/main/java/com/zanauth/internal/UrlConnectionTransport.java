package com.zanauth.internal;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URI;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/** Android fallback transport. The JDK's HttpURLConnection does not support PATCH, so java.net.http is preferred elsewhere. */
public final class UrlConnectionTransport implements Transport {
    @Override
    public Answer send(String method, URI url, Map<String, String> headers, byte[] body, int limit, Duration timeout)
        throws IOException {
        long deadline = System.nanoTime() + timeout.toNanos();
        int milliseconds = (int) Math.min(Integer.MAX_VALUE, Math.max(1, timeout.toMillis()));
        HttpURLConnection connection = (HttpURLConnection) url.toURL().openConnection();
        try {
            connection.setInstanceFollowRedirects(false);
            connection.setUseCaches(false);
            connection.setConnectTimeout(milliseconds);
            connection.setReadTimeout(milliseconds);
            connection.setRequestMethod(method);
            headers.forEach(connection::setRequestProperty);
            if (body != null) {
                connection.setDoOutput(true);
                connection.setFixedLengthStreamingMode(body.length);
                try (OutputStream out = connection.getOutputStream()) {
                    out.write(body);
                }
            }
            int status = connection.getResponseCode();
            Map<String, String> found = new LinkedHashMap<>();
            for (Map.Entry<String, List<String>> header : connection.getHeaderFields().entrySet()) {
                if (header.getKey() != null) {
                    found.put(header.getKey().toLowerCase(Locale.ROOT), header.getValue().get(0));
                }
            }
            ByteArrayOutputStream kept = new ByteArrayOutputStream();
            boolean large = false;
            try (InputStream in = status >= 400 ? connection.getErrorStream() : connection.getInputStream()) {
                byte[] chunk = new byte[8192];
                for (int read = in == null ? -1 : in.read(chunk); read >= 0; read = in.read(chunk)) {
                    if (kept.size() + read > limit) {
                        large = true;
                        break;
                    }
                    if (System.nanoTime() > deadline) {
                        throw new IOException("timed out");
                    }
                    kept.write(chunk, 0, read);
                }
            }
            return new Answer(status, found, kept.toByteArray(), large);
        } finally {
            connection.disconnect();
        }
    }
}

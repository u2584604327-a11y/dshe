package com.dsh.android.engine;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Locale;

/** The bounded v138 Platform browser callback and PKCE fields. */
final class NextAccountProtocol {
    static final String ORIGIN = "https://platform.deepseek.com";
    static final String CALLBACK = "/oauth/callback";
    private static final SecureRandom RANDOM = new SecureRandom();

    static String nonce() {
        byte[] bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    static String challenge(String verifier) throws IOException {
        try {
            return Base64.getUrlEncoder().withoutPadding().encodeToString(
                    MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII)));
        } catch (NoSuchAlgorithmException failure) {
            throw new IOException("NEXT_ACCOUNT_PKCE_REQUIRED");
        }
    }

    static URI platformPage(String value, String path) throws IOException {
        try {
            if (value.length() > 4096) throw denied();
            URI page = URI.create(value);
            if (page.isOpaque() || !"https".equals(page.getScheme()) ||
                    !"platform.deepseek.com".equals(page.getRawAuthority()) ||
                    !path.equals(page.getRawPath()) || page.getRawFragment() != null) throw denied();
            return page;
        } catch (IllegalArgumentException failure) {
            throw denied();
        }
    }

    static String callback(BufferedInputStream input, int port, String expectedState, long deadline)
            throws IOException {
        String request = line(input, 4096, deadline);
        String[] parts = request.split(" ", -1);
        if (parts.length != 3 || !"GET".equals(parts[0]) || !"HTTP/1.1".equals(parts[2]) ||
                !parts[1].startsWith(CALLBACK + "?") || parts[1].indexOf('#') >= 0) throw denied();
        boolean host = false;
        int total = 0;
        for (;;) {
            String header = line(input, 1024, deadline);
            total += header.length() + 2;
            if (total > 8192) throw denied();
            if (header.isEmpty()) break;
            int colon = header.indexOf(':');
            if (colon <= 0 || !header.substring(0, colon).matches("[A-Za-z0-9-]+")) throw denied();
            String name = header.substring(0, colon).toLowerCase(Locale.ROOT);
            if ("host".equals(name)) {
                if (host || !("127.0.0.1:" + port).equals(header.substring(colon + 1).trim())) throw denied();
                host = true;
            } else if ("transfer-encoding".equals(name) || "content-length".equals(name)) throw denied();
        }
        if (!host) throw denied();
        String state = null, code = null;
        try {
            String[] parameters = parts[1].substring(CALLBACK.length() + 1).split("&", -1);
            if (parameters.length > 16) throw denied();
            for (String parameter : parameters) {
                int equals = parameter.indexOf('=');
                if (equals < 1) throw denied();
                String name = URLDecoder.decode(parameter.substring(0, equals), "UTF-8");
                String value = URLDecoder.decode(parameter.substring(equals + 1), "UTF-8");
                if ("state".equals(name)) {
                    if (state != null) throw denied();
                    state = value;
                } else if ("code".equals(name)) {
                    if (code != null) throw denied();
                    code = value;
                }
            }
        } catch (IllegalArgumentException malformed) {
            throw denied();
        }
        if (state == null || !state.matches("[A-Za-z0-9_-]{43}") ||
                !MessageDigest.isEqual(state.getBytes(StandardCharsets.US_ASCII),
                        expectedState.getBytes(StandardCharsets.US_ASCII)) ||
                code == null || !code.matches("[!-~]{1,1024}")) throw denied();
        return code;
    }

    private static String line(BufferedInputStream input, int bound, long deadline) throws IOException {
        ByteArrayOutputStream text = new ByteArrayOutputStream();
        for (;;) {
            if (deadline - System.nanoTime() <= 0) throw denied();
            int next = input.read();
            if (next == -1) throw new EOFException("NEXT_ACCOUNT_CALLBACK");
            if (next == '\r') {
                if (input.read() != '\n') throw denied();
                return text.toString("US-ASCII");
            }
            if (next < 32 || next > 126 || text.size() >= bound) throw denied();
            text.write(next);
        }
    }

    private static IOException denied() { return new IOException("NEXT_ACCOUNT_CALLBACK_OR_ORIGIN"); }
}

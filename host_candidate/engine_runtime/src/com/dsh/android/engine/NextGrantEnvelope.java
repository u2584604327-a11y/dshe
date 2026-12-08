package com.dsh.android.engine;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;

/** Versioned authenticated record for the one selected Platform account. */
final class NextGrantEnvelope {
    private static final byte VERSION = 1;
    private static final int IV = 12, TAG = 16, SCOPE = 64, MAX_TOKEN = 8192;
    static final int MAX_BYTES = 1 + IV + SCOPE + MAX_TOKEN + TAG;
    private static final byte[] DOMAIN = ("DSH Next Platform grant v1\n" + NextAccountProtocol.ORIGIN)
            .getBytes(StandardCharsets.US_ASCII);

    static final class Record {
        final String scope, token;

        Record(String scope, String token) throws IOException {
            if (scope == null || !scope.matches("[a-f0-9]{64}") || token == null ||
                    !token.matches("[!-~]{1,8192}") || token.startsWith("dsh_mock_") ||
                    "dsh-host-grant-reference".equals(token)) throw invalid();
            this.scope = scope;
            this.token = token;
        }
    }

    static byte[] seal(SecretKey key, long serial, Record record) throws GeneralSecurityException, IOException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        byte[] iv = cipher.getIV();
        if (iv == null || iv.length != IV) throw invalid();
        bind(cipher, serial);
        byte[] token = record.token.getBytes(StandardCharsets.US_ASCII);
        byte[] bytes = ByteBuffer.allocate(SCOPE + token.length)
                .put(record.scope.getBytes(StandardCharsets.US_ASCII)).put(token).array();
        try {
            return ByteBuffer.allocate(1 + IV + bytes.length + TAG).put(VERSION).put(iv)
                    .put(cipher.doFinal(bytes)).array();
        } finally {
            Arrays.fill(token, (byte) 0);
            Arrays.fill(bytes, (byte) 0);
        }
    }

    static Record open(SecretKey key, long serial, byte[] encoded) throws GeneralSecurityException, IOException {
        if (encoded.length <= 1 + IV + SCOPE + TAG || encoded.length > MAX_BYTES || encoded[0] != VERSION)
            throw invalid();
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG * 8, encoded, 1, IV));
        bind(cipher, serial);
        byte[] decoded = cipher.doFinal(encoded, 1 + IV, encoded.length - 1 - IV);
        try {
            return new Record(new String(decoded, 0, SCOPE, StandardCharsets.US_ASCII),
                    new String(decoded, SCOPE, decoded.length - SCOPE, StandardCharsets.US_ASCII));
        } finally { Arrays.fill(decoded, (byte) 0); }
    }

    private static void bind(Cipher cipher, long serial) throws IOException {
        if (serial < 0) throw invalid();
        cipher.updateAAD(DOMAIN);
        cipher.updateAAD(ByteBuffer.allocate(Long.BYTES).putLong(serial).array());
    }

    private static IOException invalid() { return new IOException("NEXT_ACCOUNT_VAULT_RECORD"); }
}

package com.dsh.android.engine;

import java.io.BufferedInputStream;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.concurrent.TimeUnit;
import javax.crypto.AEADBadTagException;
import javax.crypto.KeyGenerator;

/** The Platform login callback accepts only the exact loopback lease. */
public final class NextAccountProtocolTest {
    private static final String STATE = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ";
    private static final int PORT = 41731;

    private static String callback(String query, String host, String extra, long deadline) throws IOException {
        String request = "GET /oauth/callback?" + query + " HTTP/1.1\r\nHost: " + host + "\r\n" + extra + "\r\n";
        return NextAccountProtocol.callback(new BufferedInputStream(
                new ByteArrayInputStream(request.getBytes(StandardCharsets.US_ASCII))), PORT, STATE, deadline);
    }

    private static void denied(Checked action) throws Exception {
        try { action.run(); } catch (IOException accepted) { return; }
        throw new AssertionError("invalid_callback_or_url_accepted");
    }

    @FunctionalInterface private interface Checked { void run() throws Exception; }

    public static void main(String[] args) throws Exception {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        String valid = "state=" + STATE + "&code=opaque%2Bcode";
        String loopback = "127.0.0.1:" + PORT;
        if (!"opaque+code".equals(callback(valid, loopback, "", deadline))) throw new AssertionError("callback_code");
        if (!"opaque+code".equals(callback(valid + "&iss=platform", loopback, "", deadline)))
            throw new AssertionError("original_callback_extra_parameters");
        denied(() -> callback(valid.replace(STATE, "b" + STATE.substring(1)), loopback, "", deadline));
        denied(() -> callback(valid + "&st%61te=" + STATE, loopback, "", deadline));
        denied(() -> callback(valid + "&code=duplicate", loopback, "", deadline));
        denied(() -> callback(valid, "other.invalid:" + PORT, "", deadline));
        denied(() -> callback(valid, loopback, "Host: " + loopback + "\r\n", deadline));
        denied(() -> callback(valid, loopback, "Content-Length: 0\r\n", deadline));
        denied(() -> callback(valid, loopback, "", System.nanoTime() - 1));
        denied(() -> callback("state=" + STATE + "&code=%0d%0a", loopback, "", deadline));
        NextAccountProtocol.platformPage("https://platform.deepseek.com/dsh/authorize?example=ok", "/dsh/authorize");
        denied(() -> NextAccountProtocol.platformPage("https://platform.deepseek.com.attacker.invalid/dsh/authorize", "/dsh/authorize"));
        denied(() -> NextAccountProtocol.platformPage("https://a@platform.deepseek.com/dsh/authorize", "/dsh/authorize"));
        denied(() -> NextAccountProtocol.platformPage("https://platform.deepseek.com/dsh/authorized", "/dsh/authorize"));
        if (!"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".equals(NextAccountProtocol.challenge(
                "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"))) throw new AssertionError("pkce_s256");
        System.out.println("NEXT_ACCOUNT_PKCE_CALLBACK_SCOPE_AND_REJECTION=PASS_HOST");

        byte[] data = DurableSessionSnapshotTest.snapshot("/dsh-home/guest", new byte[]{1,2,3});
        try (DurableSessionSnapshot guest = DurableSessionSnapshot.temporaryGuest();
             DurableSessionSnapshot next = DurableSessionSnapshot.temporaryGuest()) {
            guest.bindLaunch(new Object());
            denied(() -> guest.requireLaunch(new Object()));
            denied(() -> guest.commitInitialImport(data));
            if (guest.commit(0, data) != 1 || !Arrays.equals(data, guest.read().bytes))
                throw new AssertionError("private_guest_snapshot");
            if (next.read().version != 0 || Arrays.equals(next.read().bytes, data))
                throw new AssertionError("different_guest_must_start_empty");
            guest.close();
            denied(guest::read);
        }
        System.out.println("NEXT_GUEST_VOLATILE_STORE_SCOPE_AND_REVOCATION=PASS_HOST");
        envelope();
    }

    private static void envelope() throws Exception {
        KeyGenerator keys = KeyGenerator.getInstance("AES");
        keys.init(256);
        javax.crypto.SecretKey key = keys.generateKey(), wrong = keys.generateKey();
        String scope = String.format("%064x", 1);
        NextGrantEnvelope.Record grant = new NextGrantEnvelope.Record(scope, "local-fixture-grant");
        byte[] ciphertext = NextGrantEnvelope.seal(key, 3, grant);
        NextGrantEnvelope.Record recovered = NextGrantEnvelope.open(key, 3, ciphertext);
        if (!scope.equals(recovered.scope) || !grant.token.equals(recovered.token) ||
                Arrays.equals(ciphertext, NextGrantEnvelope.seal(key, 3, grant)) ||
                new String(ciphertext, StandardCharsets.US_ASCII).contains(grant.token))
            throw new AssertionError("grant_roundtrip_and_fresh_iv");
        tagDenied(() -> NextGrantEnvelope.open(wrong, 3, ciphertext));
        tagDenied(() -> NextGrantEnvelope.open(key, 4, ciphertext));
        ciphertext[ciphertext.length - 1] ^= 1;
        tagDenied(() -> NextGrantEnvelope.open(key, 3, ciphertext));
        denied(() -> NextGrantEnvelope.open(key, 3, Arrays.copyOf(ciphertext, 5)));
        denied(() -> new NextGrantEnvelope.Record(scope, "dsh-host-grant-reference"));
        System.out.println("NEXT_ACCOUNT_AUTHENTICATED_GRANT_ENVELOPE=PASS_HOST");
    }

    private static void tagDenied(Checked action) throws Exception {
        try { action.run(); } catch (AEADBadTagException rejected) { return; }
        throw new AssertionError("grant_tag_or_owner_accepted");
    }
}

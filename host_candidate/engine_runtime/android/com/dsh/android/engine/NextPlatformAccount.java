package com.dsh.android.engine;

import android.content.Context;
import android.net.Uri;
import android.os.Build;

import org.json.JSONException;
import org.json.JSONObject;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Locale;
import java.util.TimeZone;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import javax.net.ssl.HttpsURLConnection;

/** Android owns Platform PKCE, verifies the live profile and holds its bearer grant. */
final class NextPlatformAccount {
    private static final String GRANT_HEADER = "x-dsh-auth-token";
    private static final int MAX_ENVELOPE = 65_536;
    private static Attempt attempt;
    private static Grant selected;
    private static Object restoring;
    private static Restore restore = Restore.UNCHECKED;

    enum Restore { UNCHECKED, CHECKING, RETRY, COMPLETE, REAUTHENTICATE, ERASURE_FAILED }

    static final class Grant implements OriginalAccountModelEgress.Credential {
        final Context application;
        final String accountScope;
        private final byte[] profile;
        private volatile String token;

        private Grant(Context application, String token, String identifier, JSONObject projection)
                throws IOException {
            this.application = application;
            this.token = token;
            accountScope = scopeFor(identifier);
            profile = projection.toString().getBytes(StandardCharsets.UTF_8);
        }

        @Override public String currentToken() throws IOException {
            synchronized (NextPlatformAccount.class) {
                if (selected != this || token == null) throw new IOException("MODEL_ACCOUNT_GRANT_CHANGED");
                return token;
            }
        }

        @Override public byte[] profileEnvelope() throws IOException {
            currentToken();
            return profile.clone();
        }

        @Override public void rejected() { revoke(this, false); }

        @Override public void signOut() { revoke(this, true); }
    }

    static synchronized Grant selected(Context app) {
        return selected != null && selected.application == app ? selected : null;
    }

    static synchronized boolean signingIn() { return attempt != null; }

    static synchronized Restore restoreState() { return restore; }

    static void restore(Context context, boolean retry) throws IOException {
        Context app = NextLocalEngine.requireHost(context);
        Object ticket = new Object();
        synchronized (NextPlatformAccount.class) {
            if (selected != null || attempt != null || restoring != null ||
                    (restore != Restore.UNCHECKED && !(retry && restore == Restore.RETRY))) return;
            restoring = ticket;
            restore = Restore.CHECKING;
        }
        new Thread(() -> restoreVerified(app, ticket), "dsh-next-platform-restore").start();
    }

    private static void restoreVerified(Context app, Object ticket) {
        Grant verified = null;
        boolean invalid = false, retry = false;
        try {
            NextGrantEnvelope.Record record;
            synchronized (NextPlatformAccount.class) {
                if (restoring != ticket) return;
                record = NextAccountVault.read(app);
            }
            if (record != null) {
                verified = fetchGrant(app, null, record.token);
                if (!record.scope.equals(verified.accountScope)) {
                    verified = null;
                    invalid = true;
                }
            }
        } catch (Expired | ProfileIdentity | NextAccountVault.Invalid rejected) {
            invalid = true;
        } catch (IOException | JSONException | RuntimeException unavailable) {
            retry = true;
        }
        synchronized (NextPlatformAccount.class) {
            if (restoring != ticket) return;
            restoring = null;
            selected = verified;
            if (invalid) restore = NextAccountVault.erase(app) ? Restore.REAUTHENTICATE : Restore.ERASURE_FAILED;
            else restore = retry ? Restore.RETRY : Restore.COMPLETE;
        }
    }

    static void verifyForLaunch(Grant exact) throws IOException {
        try {
            JSONObject profile = data(request(null, "/auth-api/v0/users/current", "GET", null, exact.currentToken()));
            if (!exact.accountScope.equals(scopeFor(profileId(profile)))) {
                revoke(exact, false);
                throw new IOException("NEXT_ACCOUNT_PROFILE_CHANGED");
            }
            exact.currentToken();
        } catch (Expired | ProfileIdentity invalid) {
            revoke(exact, false);
            throw invalid;
        } catch (JSONException malformed) {
            throw new IOException("NEXT_ACCOUNT_PROFILE_REQUIRED");
        }
    }

    static final class BrowserLaunch {
        final Uri uri;
        private final Attempt owner;

        private BrowserLaunch(Attempt owner, Uri uri) { this.owner = owner; this.uri = uri; }

        boolean isCurrent() {
            synchronized (NextPlatformAccount.class) { return attempt == owner && !owner.cancelled; }
        }

        void cancel() { NextPlatformAccount.cancel(owner); }
    }

    static void begin(Context context, Consumer<BrowserLaunch> browser, Consumer<Boolean> finished) throws IOException {
        Context app = NextLocalEngine.requireHost(context);
        Attempt pending;
        synchronized (NextPlatformAccount.class) {
            if (attempt != null) throw new IOException("NEXT_ACCOUNT_SIGN_IN_PENDING");
            pending = new Attempt(app);
            attempt = pending;
            if (restoring != null) {
                restoring = null;
                restore = Restore.RETRY;
            }
        }
        new Thread(() -> {
            boolean authorized = false;
            try {
                Grant grant = pending.exchange(browser);
                Grant previous;
                synchronized (NextPlatformAccount.class) {
                    if (attempt != pending || pending.cancelled) throw new IOException("NEXT_ACCOUNT_CANCELLED");
                    NextAccountVault.save(app, new NextGrantEnvelope.Record(grant.accountScope, grant.token));
                    previous = selected;
                    selected = grant;
                    restore = Restore.COMPLETE;
                }
                retire(previous, false);
                authorized = true;
            } catch (IOException | JSONException | RuntimeException denied) {
                // Protocol and browser errors contain opaque request details; report only completion status.
            } finally {
                pending.close();
                synchronized (NextPlatformAccount.class) {
                    if (attempt == pending) attempt = null;
                }
                finished.accept(authorized);
            }
        }, "dsh-next-platform-login").start();
    }

    static void cancel() {
        Attempt pending;
        synchronized (NextPlatformAccount.class) { pending = attempt; }
        cancel(pending);
    }

    private static void cancel(Attempt exact) {
        synchronized (NextPlatformAccount.class) {
            if (exact == null || attempt != exact) return;
            attempt = null;
        }
        exact.close();
    }

    static boolean signOut(Context app) {
        cancel();
        Grant previous;
        boolean erased;
        synchronized (NextPlatformAccount.class) {
            restoring = null;
            previous = selected(app);
            selected = null;
            erased = NextAccountVault.erase(app);
            restore = erased ? Restore.COMPLETE : Restore.ERASURE_FAILED;
        }
        retire(previous, true);
        return erased;
    }

    private static void revoke(Grant exact, boolean remoteLogout) {
        synchronized (NextPlatformAccount.class) {
            if (selected != exact) return;
            selected = null;
            if (!NextAccountVault.erase(exact.application)) restore = Restore.ERASURE_FAILED;
            else restore = remoteLogout ? Restore.COMPLETE : Restore.REAUTHENTICATE;
        }
        retire(exact, remoteLogout);
    }

    private static void retire(Grant exact, boolean remoteLogout) {
        if (exact == null) return;
        String retiredToken = exact.token;
        exact.token = null;
        NextLocalEngine.revokeAccount(exact);
        if (remoteLogout && retiredToken != null) {
            new Thread(() -> {
                try { request(null, "/auth-api/v0/users/logout", "POST", null, retiredToken); }
                catch (IOException | JSONException | RuntimeException unavailable) { /* Local access is already revoked. */ }
            }, "dsh-next-platform-logout").start();
        }
    }

    private static String scopeFor(String identifier) throws IOException {
        byte[] scope = (NextAccountProtocol.ORIGIN + "\n" + identifier).getBytes(StandardCharsets.UTF_8);
        return OriginalClientPlugin.sha(scope, scope.length);
    }

    private static String profileId(JSONObject profile) throws ProfileIdentity {
        Object value = profile.opt("id");
        if (!(value instanceof String) || ((String) value).trim().isEmpty() || ((String) value).length() > 256)
            throw new ProfileIdentity();
        return (String) value;
    }

    private static Grant fetchGrant(Context app, Attempt owner, String token) throws IOException, JSONException {
        if (token == null || token.startsWith("dsh_mock_") || "dsh-host-grant-reference".equals(token) ||
                !token.matches("[!-~]{1,8192}")) throw new IOException("NEXT_ACCOUNT_GRANT_REQUIRED");
        JSONObject profile = data(request(owner, "/auth-api/v0/users/current", "GET", null, token));
        String identifier = profileId(profile);
        JSONObject verified = new JSONObject().put("id", identifier).put("email", profile.getString("email"));
        JSONObject identity = profile.optJSONObject("id_profile");
        if (identity != null) verified.put("id_profile", new JSONObject()
                .put("name", identity.optString("name", "")).put("picture", JSONObject.NULL));
        JSONObject projection = new JSONObject().put("code", 0).put("data", new JSONObject()
                .put("biz_code", 0).put("biz_data", verified));
        return new Grant(app, token, identifier, projection);
    }

    private static final class Expired extends IOException {
        Expired() { super("NEXT_ACCOUNT_TOKEN_EXPIRED"); }
    }

    private static final class ProfileIdentity extends IOException {
        ProfileIdentity() { super("NEXT_ACCOUNT_PROFILE_REQUIRED"); }
    }

    private static final class Attempt {
        final Context app;
        final ServerSocket listener;
        final String redirect, verifier = NextAccountProtocol.nonce(), state = NextAccountProtocol.nonce();
        volatile boolean cancelled;
        private HttpsURLConnection connection;

        Attempt(Context app) throws IOException {
            this.app = app;
            listener = new ServerSocket();
            try { listener.bind(new InetSocketAddress(InetAddress.getByAddress(new byte[]{127, 0, 0, 1}), 0), 4); }
            catch (IOException failure) { listener.close(); throw failure; }
            redirect = "http://127.0.0.1:" + listener.getLocalPort() + NextAccountProtocol.CALLBACK;
        }

        Grant exchange(Consumer<BrowserLaunch> browser) throws IOException, JSONException {
            JSONObject init = data(request(this, "/auth-api/v0/dsh/auth_init", "POST", new JSONObject()
                    .put("code_challenge", NextAccountProtocol.challenge(verifier)).put("code_challenge_method", "S256")
                    .put("state", state).put("redirect_uri", redirect).put("locale", locale())
                    .put("login_source", "web"), null));
            String authorizeId = init.getString("authorize_id");
            if (!authorizeId.matches("[!-~]{1,1024}")) throw new IOException("NEXT_ACCOUNT_AUTHORIZE_ID");
            long seconds = Math.min(init.getLong("expires_in"), 600);
            if (seconds <= 0) throw new IOException("NEXT_ACCOUNT_ATTEMPT_EXPIRED");
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(seconds);
            Uri page = Uri.parse(NextAccountProtocol.platformPage(init.getString("authorize_url"), "/dsh/authorize").toString());
            boolean exchanged = false;
            try {
                browser.accept(new BrowserLaunch(this, page));
                for (int invalid = 0; invalid < 16 && !cancelled; invalid++) {
                    int timeout = remaining(deadline);
                    listener.setSoTimeout(timeout);
                    try (Socket callback = listener.accept()) {
                        callback.setSoTimeout(Math.min(timeout, 1500));
                        String code;
                        try {
                            code = NextAccountProtocol.callback(new BufferedInputStream(callback.getInputStream()),
                                    listener.getLocalPort(), state, deadline);
                        } catch (IOException denied) {
                            reply(callback, "400 Bad Request", "Invalid callback", null);
                            continue;
                        }
                        // The validated state permits exactly one exchange, including a failed exchange.
                        listener.close();
                        remaining(deadline);
                        JSONObject answer = data(request(this, "/auth-api/v0/dsh/auth_exchange", "POST", new JSONObject()
                                .put("code", code).put("code_verifier", verifier).put("redirect_uri", redirect)
                                .put("device_id", deviceId(app)).put("device_model", "android-" + Build.SUPPORTED_ABIS[0])
                                .put("os_version", "android " + Build.VERSION.RELEASE), null));
                        String completion = NextAccountProtocol.platformPage(answer.getString("authorized_url"),
                                "/dsh/authorized").toASCIIString();
                        Object token = answer.opt("token");
                        if (!(token instanceof String)) throw new IOException("NEXT_ACCOUNT_GRANT_REQUIRED");
                        Grant grant = fetchGrant(app, this, (String) token);
                        remaining(deadline);
                        exchanged = true;
                        reply(callback, "303 See Other", "", completion);
                        return grant;
                    }
                }
                throw new IOException("NEXT_ACCOUNT_CANCELLED_OR_CALLBACK_LIMIT");
            } finally {
                if (!exchanged) {
                    try { request(null, "/auth-api/v0/dsh/auth_cancel", "POST",
                            new JSONObject().put("authorize_id", authorizeId).put("code_verifier", verifier), null); }
                    catch (IOException | JSONException | RuntimeException unavailable) { /* Platform expiry bounds the attempt. */ }
                }
            }
        }

        synchronized void attach(HttpsURLConnection next) throws IOException {
            if (cancelled) throw new IOException("NEXT_ACCOUNT_CANCELLED");
            connection = next;
        }

        synchronized void detach(HttpsURLConnection exact) { if (connection == exact) connection = null; }

        void close() {
            HttpsURLConnection active;
            synchronized (this) { cancelled = true; active = connection; }
            try { listener.close(); } catch (IOException ignored) { }
            if (active != null) active.disconnect();
        }
    }

    private static int remaining(long deadline) throws IOException {
        long milliseconds = TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime());
        if (milliseconds <= 0) throw new SocketTimeoutException("NEXT_ACCOUNT_ATTEMPT_EXPIRED");
        return (int) milliseconds;
    }

    private static String deviceId(Context app) throws IOException {
        android.content.SharedPreferences prefs = app.getSharedPreferences("dsh_next_platform", Context.MODE_PRIVATE);
        String id = prefs.getString("device_id", null);
        if (id != null) return id;
        id = UUID.randomUUID().toString();
        if (!prefs.edit().putString("device_id", id).commit()) throw new IOException("NEXT_ACCOUNT_DEVICE_STORAGE");
        return id;
    }

    private static JSONObject request(Attempt owner, String path, String method, JSONObject json, String token)
            throws IOException, JSONException {
        HttpsURLConnection connection = (HttpsURLConnection) new URL(NextAccountProtocol.ORIGIN + path)
                .openConnection(Proxy.NO_PROXY);
        try {
            if (owner != null) owner.attach(connection);
            connection.setInstanceFollowRedirects(false);
            connection.setConnectTimeout(12_000);
            connection.setReadTimeout(12_000);
            connection.setUseCaches(false);
            connection.setRequestMethod(method);
            connection.setRequestProperty("Accept", "application/json");
            connection.setRequestProperty("Accept-Encoding", "identity");
            connection.setRequestProperty("x-client-platform", "web");
            connection.setRequestProperty("x-client-bundle-id", "");
            connection.setRequestProperty("x-client-version", "0.4.1");
            connection.setRequestProperty("x-client-locale", locale());
            connection.setRequestProperty("x-client-timezone-offset",
                    Long.toString(TimeZone.getDefault().getOffset(System.currentTimeMillis()) / 1000L));
            if (token != null) connection.setRequestProperty(GRANT_HEADER, token);
            if (json != null) {
                byte[] body = json.toString().getBytes(StandardCharsets.UTF_8);
                try {
                    connection.setRequestProperty("Content-Type", "application/json");
                    connection.setFixedLengthStreamingMode(body.length);
                    connection.setDoOutput(true);
                    try (java.io.OutputStream output = connection.getOutputStream()) { output.write(body); }
                } finally { Arrays.fill(body, (byte) 0); }
            }
            int status = connection.getResponseCode();
            if (status == 401 && token != null) throw new Expired();
            if (status < 200 || status >= 300) throw new IOException("NEXT_ACCOUNT_PLATFORM_REJECTED");
            ByteArrayOutputStream response = new ByteArrayOutputStream();
            try (InputStream input = connection.getInputStream()) {
                byte[] block = new byte[4096];
                try {
                    for (int n; (n = input.read(block)) != -1;) {
                        if (n > MAX_ENVELOPE - response.size()) throw new IOException("NEXT_ACCOUNT_PLATFORM_BOUND");
                        response.write(block, 0, n);
                    }
                } finally { Arrays.fill(block, (byte) 0); }
            }
            return new JSONObject(response.toString("UTF-8"));
        } finally {
            if (owner != null) owner.detach(connection);
            connection.disconnect();
        }
    }

    private static JSONObject data(JSONObject response) throws JSONException, IOException {
        if (Integer.valueOf(40003).equals(response.get("code"))) throw new Expired();
        if (!Integer.valueOf(0).equals(response.get("code"))) throw new IOException("NEXT_ACCOUNT_PLATFORM_CODE");
        JSONObject envelope = response.getJSONObject("data");
        if (!Integer.valueOf(0).equals(envelope.get("biz_code"))) throw new IOException("NEXT_ACCOUNT_PLATFORM_BUSINESS");
        return envelope.getJSONObject("biz_data");
    }

    private static String locale() { return "zh".equals(Locale.getDefault().getLanguage()) ? "zh_CN" : "en_US"; }

    private static void reply(Socket peer, String status, String body, String location) {
        String response = "HTTP/1.1 " + status + "\r\nCache-Control: no-store\r\n"
                + "Referrer-Policy: no-referrer\r\nConnection: close\r\nContent-Type: text/plain\r\n"
                + (location == null ? "" : "Location: " + location + "\r\n")
                + "Content-Length: " + body.length() + "\r\n\r\n" + body;
        try { peer.getOutputStream().write(response.getBytes(StandardCharsets.US_ASCII)); }
        catch (IOException disconnected) { /* Browser shutdown cannot replay a callback. */ }
    }
}

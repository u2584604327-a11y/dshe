package com.dsh.android.engine;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.Collections;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/** Host TLS for the two default v138 DeepSeek Account inference endpoints. An
 * authenticated transport must supply an exact launch owner and generation. */
final class OriginalAccountModelEgress implements AutoCloseable {
    static final String HOST = "api.deepseek.com";
    static final int TOOL_CHANGES = 1, COMPACTION = 2;
    static final int MESSAGE_OPTIONS = TOOL_CHANGES | COMPACTION;
    private static final int MAX_REQUEST = 8 * 1024 * 1024;
    private static final long MAX_RESPONSE = 64L * 1024 * 1024;
    private static final long RATE_WINDOW = TimeUnit.MINUTES.toNanos(1);
    private static final long MAX_LIFETIME = TimeUnit.MINUTES.toNanos(20);
    private static final ScheduledThreadPoolExecutor DEADLINES = new ScheduledThreadPoolExecutor(1, task -> {
        Thread thread = new Thread(task, "dsh-account-model-deadline");
        thread.setDaemon(true);
        return thread;
    });
    static { DEADLINES.setRemoveOnCancelPolicy(true); }

    enum Operation {
        CATALOG("GET", "/models", "application/json"),
        MESSAGES("POST", "/anthropic/v1/messages", "text/event-stream"),
        PROFILE("GET", "/auth-api/v0/users/current", "application/json"),
        PROVIDER_MODELS("GET", null, "application/json"),
        PROVIDER_GENERATE("POST", null, "application/json, text/event-stream");

        boolean provider() { return this==PROVIDER_MODELS || this==PROVIDER_GENERATE; }

        final String method, path, accept;
        Operation(String method, String path, String accept) {
            this.method = method;
            this.path = path;
            this.accept = accept;
        }
    }

    /** Host-owned access to the exact live account grant. The worker never
     * supplies this header value, a URL, an origin, or a credential selector. */
    @FunctionalInterface
    interface Credential {
        String currentToken() throws IOException;
        default byte[] profileEnvelope() throws IOException { throw new IOException("MODEL_PROFILE_UNAVAILABLE"); }
        default void rejected() { }
        default void signOut() throws IOException { throw new IOException("MODEL_SIGN_OUT_UNAVAILABLE"); }
    }

    @FunctionalInterface
    interface Connector {
        Socket connect(Exchange exchange) throws IOException;
    }

    private final Object owner;
    private final long generation;
    private final Credential credential;
    private final byte[] approvedToken;
    private final Connector connector;
    private final NextModelEndpoint endpoint;
    private final Set<Exchange> active = new HashSet<>();
    private long windowStart = System.nanoTime();
    private int admitted;
    private boolean revoked;

    OriginalAccountModelEgress(Object owner, long generation, Credential credential) throws IOException {
        this(owner, generation, credential, OriginalAccountModelEgress::connectPublicTls);
    }

    OriginalAccountModelEgress(Object owner, long generation, Credential credential, Connector connector)
            throws IOException {
        this(owner,generation,credential,null,connector);
    }

    OriginalAccountModelEgress(Object owner,long generation,Credential credential,NextModelEndpoint endpoint,
            Connector connector) throws IOException {
        this.endpoint=endpoint;
        if (owner == null || generation <= 0 || credential == null || connector == null)
            throw new IllegalArgumentException("MODEL_SCOPE_REQUIRED");
        this.owner = owner;
        this.generation = generation;
        this.credential = credential;
        this.connector = connector;
        approvedToken = fingerprint(checkToken(credential.currentToken()));
    }

    Exchange begin(Object exactOwner, long exactGeneration, Operation operation, byte[] json) throws IOException {
        return begin(exactOwner, exactGeneration, operation, 0, json);
    }

    synchronized Exchange begin(Object exactOwner, long exactGeneration, Operation operation, int options, byte[] json)
            throws IOException {
        if (!isFor(exactOwner, exactGeneration))
            throw new IOException("MODEL_SCOPE_REVOKED_OR_FOREIGN");
        if (operation==null || operation.provider()!=(endpoint!=null)) throw new IOException("MODEL_PROVIDER_SCOPE");
        int allowed=0;
        if (operation==Operation.MESSAGES) allowed=MESSAGE_OPTIONS;
        if (operation==Operation.PROVIDER_GENERATE && endpoint.protocol==NextModelEndpoint.Protocol.ANTHROPIC_MESSAGES)
            allowed=NextModelEndpoint.BETA_MASK;
        if (json==null || json.length>MAX_REQUEST || (options & ~allowed)!=0 ||
                (operation==Operation.MESSAGES && json.length==0) ||
                (!operation.provider() && operation!=Operation.MESSAGES && json.length!=0))
            throw new IOException("MODEL_REQUEST_BOUND");
        long now = System.nanoTime();
        if (now - windowStart >= RATE_WINDOW) {
            windowStart = now;
            admitted = 0;
        }
        if (admitted >= 24 || active.stream().anyMatch(exchange -> exchange.operation == operation))
            throw new IOException("MODEL_RATE_LIMIT");
        Exchange result = new Exchange(operation, options, endpoint==null ? json.clone() : endpoint.requestBody(operation,json));
        active.add(result);
        admitted++;
        return result;
    }

    synchronized boolean isFor(Object exactOwner, long exactGeneration) {
        return !revoked && owner == exactOwner && generation == exactGeneration;
    }

    void signOut(Object exactOwner, long exactGeneration) throws IOException {
        if (!isFor(exactOwner, exactGeneration)) return;
        credential.signOut();
    }

    @Override public void close() {
        Exchange[] outstanding;
        synchronized (this) {
            if (revoked) return;
            revoked = true;
            Arrays.fill(approvedToken, (byte) 0);
            outstanding = active.toArray(new Exchange[0]);
            active.clear();
        }
        for (Exchange exchange : outstanding) exchange.close();
    }

    final class Exchange extends InputStream {
        private final Operation operation;
        private final int options;
        private byte[] payload;
        private final long expiresAt = System.nanoTime() + MAX_LIFETIME;
        private final ScheduledFuture<?> deadline;
        private Socket underlying;
        private Socket socket;
        private BufferedInputStream input;
        private boolean started;
        private volatile boolean closed;
        private volatile boolean expired;
        private boolean chunked, endOfBody;
        private long remaining = -1, chunkRemaining, received;
        private boolean chunkNeedsDelimiter;

        Exchange(Operation operation, int options, byte[] payload) {
            this.operation = operation;
            this.options = options;
            this.payload = payload;
            deadline = DEADLINES.schedule(() -> {
                expired = true;
                close();
            }, MAX_LIFETIME, TimeUnit.NANOSECONDS);
        }

        Response start() throws IOException {
            byte[] body;
            synchronized (this) {
                if (started || closed) throw new IOException("MODEL_EXCHANGE_USED_OR_CANCELLED");
                started = true;
                body = payload;
                payload = null;
            }
            try {
                // A stale grant must be denied even before DNS or TLS.
                requireToken();
                requireAlive();
                if (operation == Operation.PROFILE) {
                    byte[] profile = credential.profileEnvelope();
                    if (profile == null || profile.length == 0 || profile.length > 65_536) throw badResponse();
                    return controlResponse(profile);
                }
                Socket channel = connector.connect(this);
                ownSocket(channel);
                String token = requireToken();
                requireAlive();
                OutputStream output = channel.getOutputStream();
                String path = endpoint==null ? operation.path :
                        (operation==Operation.PROVIDER_MODELS ? endpoint.catalog : endpoint.generate);
                boolean anthropic = endpoint!=null && endpoint.protocol==NextModelEndpoint.Protocol.ANTHROPIC_MESSAGES;
                String headers = operation.method + " " + path + " HTTP/1.1\r\nHost: " + (endpoint==null ? HOST : endpoint.authority)
                        + "\r\nAccept: " + operation.accept + "\r\nAccept-Encoding: identity\r\nConnection: close"
                        + (endpoint==null ? "\r\nx-dsh-auth-token: " : anthropic ? "\r\nx-api-key: " : "\r\nAuthorization: Bearer ");
                output.write(headers.getBytes(StandardCharsets.US_ASCII));
                byte[] auth = token.getBytes(StandardCharsets.US_ASCII);
                try { output.write(auth); } finally { Arrays.fill(auth, (byte) 0); }
                headers = operation == Operation.MESSAGES ? "\r\nContent-Type: application/json"
                        + "\r\nanthropic-version: 2023-06-01\r\nContent-Length: " + body.length : "";
                if (anthropic && options!=0) headers += "\r\nanthropic-beta: " + endpoint.betaHeader(options);
                if (anthropic) headers += "\r\nanthropic-version: 2023-06-01";
                if (operation==Operation.PROVIDER_GENERATE)
                    headers += "\r\nContent-Type: application/json\r\nContent-Length: " + body.length;
                if (operation==Operation.MESSAGES && (options & TOOL_CHANGES) != 0)
                    headers += "\r\nanthropic-beta: mid-conversation-tool-changes-2026-07-01";
                if (operation==Operation.MESSAGES && (options & COMPACTION) != 0) headers += "\r\nx-deepseek-harness-compact: 1";
                output.write((headers + "\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
                output.write(body);
                output.flush();
                input = new BufferedInputStream(channel.getInputStream(), 8192);
                Response response = readResponse();
                requireAlive();
                return response;
            } catch (IOException | RuntimeException failure) {
                boolean cancelled = closed;
                close();
                if (cancelled) throw new IOException(expired ? "MODEL_TIMEOUT" : "MODEL_CANCELLED");
                if (failure instanceof ModelFailure) throw (ModelFailure) failure;
                throw new IOException(failure instanceof java.net.SocketTimeoutException
                        ? "MODEL_TIMEOUT" : "MODEL_TRANSPORT");
            } finally { Arrays.fill(body, (byte) 0); }
        }

        private Response controlResponse(byte[] body) {
            return new Response(200, "application/json", null, null, new java.io.ByteArrayInputStream(body));
        }

        private String requireToken() throws IOException {
            String selected;
            try { selected = credential.currentToken(); }
            catch (IOException revoked) { throw new ModelFailure("MODEL_ACCOUNT_GRANT_CHANGED"); }
            String token = checkToken(selected);
            byte[] identity = fingerprint(token);
            try {
                synchronized (OriginalAccountModelEgress.this) {
                    if (revoked || !MessageDigest.isEqual(approvedToken, identity))
                        throw new ModelFailure("MODEL_ACCOUNT_GRANT_CHANGED");
                }
            } finally { Arrays.fill(identity, (byte) 0); }
            return token;
        }

        private Response readResponse() throws IOException {
            timeout();
            String status = readLine(input, 2048);
            if (!status.matches("HTTP/1\\.[01] [2-5][0-9]{2}( .*)?")) throw badResponse();
            int code = Integer.parseInt(status.substring(9, 12));
            if (code == 401) {
                if (endpoint!=null) throw new ModelFailure("MODEL_PROVIDER_UNAUTHORIZED");
                credential.rejected();
                throw new ModelFailure("MODEL_ACCOUNT_EXPIRED");
            }
            if (code >= 300 && code < 400) throw new ModelFailure("MODEL_REDIRECT_DENIED");
            Map<String, String> headers = readHeaders(input);
            String encoding = headers.get("content-encoding");
            if (encoding != null && !encoding.equalsIgnoreCase("identity")) throw badResponse();
            String length = headers.get("content-length"), transfer = headers.get("transfer-encoding");
            if (transfer != null) {
                if (length != null || !transfer.equalsIgnoreCase("chunked")) throw badResponse();
                chunked = true;
            } else if (length != null) {
                if (!length.matches("[0-9]{1,10}")) throw badResponse();
                remaining = Long.parseLong(length);
                if (remaining > MAX_RESPONSE) throw new ModelFailure("MODEL_RESPONSE_BOUND");
            }
            String contentType = headers.get("content-type");
            if (code >= 200 && code < 300 && (contentType == null
                    || !accepts(contentType.split(";", 2)[0].trim())))
                throw badResponse();
            return new Response(code, contentType, headers.get("retry-after"),
                    headers.getOrDefault("request-id", headers.getOrDefault("x-request-id", headers.get("x-deepseek-request-id"))), this);
        }

        private boolean accepts(String mime) {
            if (operation==Operation.PROVIDER_GENERATE)
                return "application/json".equalsIgnoreCase(mime) || "text/event-stream".equalsIgnoreCase(mime);
            return operation.accept.equalsIgnoreCase(mime);
        }

        private String hostname() { return endpoint==null ? HOST : endpoint.host; }
        private int port() { return endpoint==null ? 443 : endpoint.port; }
        private java.net.URI targetUri() {
            return java.net.URI.create("https://"+endpoint.authority+
                    (operation==Operation.PROVIDER_MODELS ? endpoint.catalog : endpoint.generate));
        }

        @Override public int read() throws IOException {
            byte[] one = new byte[1];
            int count = read(one, 0, 1);
            return count < 0 ? -1 : one[0] & 255;
        }

        @Override public int read(byte[] bytes, int offset, int length) throws IOException {
            if (bytes == null) throw new NullPointerException();
            if (offset < 0 || length < 0 || length > bytes.length - offset) throw new IndexOutOfBoundsException();
            if (length == 0) return 0;
            if (endOfBody) return -1;
            try {
                timeout();
                if (input == null) throw badResponse();
                if (chunked && chunkRemaining == 0) {
                    if (chunkNeedsDelimiter && !readLine(input, 0).isEmpty()) throw badResponse();
                    String size = readLine(input, 512).split(";", 2)[0];
                    if (!size.matches("[0-9A-Fa-f]{1,8}")) throw badResponse();
                    chunkRemaining = Long.parseLong(size, 16);
                    if (chunkRemaining == 0) {
                        readHeaders(input);
                        return finish();
                    }
                    if (chunkRemaining > MAX_RESPONSE - received) throw new ModelFailure("MODEL_RESPONSE_BOUND");
                    chunkNeedsDelimiter = true;
                }
                long allowed = chunked ? chunkRemaining : remaining;
                if (allowed == 0) return finish();
                int count = input.read(bytes, offset, allowed < 0 ? length : (int) Math.min(length, allowed));
                requireAlive();
                if (count < 0) {
                    if (allowed >= 0) throw badResponse();
                    return finish();
                }
                received += count;
                if (received > MAX_RESPONSE) throw new ModelFailure("MODEL_RESPONSE_BOUND");
                if (chunked) chunkRemaining -= count;
                else if (remaining >= 0) remaining -= count;
                return count;
            } catch (IOException failure) {
                boolean cancelled = closed;
                close();
                if (cancelled) throw new IOException(expired ? "MODEL_TIMEOUT" : "MODEL_CANCELLED");
                if (failure instanceof ModelFailure) throw failure;
                throw new IOException(failure instanceof java.net.SocketTimeoutException
                        ? "MODEL_TIMEOUT" : "MODEL_RESPONSE_INTERRUPTED");
            }
        }

        private int finish() {
            endOfBody = true;
            close();
            return -1;
        }

        synchronized void ownSocket(Socket candidate) throws IOException {
            if (closed) {
                candidate.close();
                throw new ModelFailure("MODEL_CANCELLED");
            }
            socket = candidate;
        }

        synchronized void ownConnection(Socket raw) throws IOException {
            ownSocket(raw);
            underlying = raw;
        }

        private void requireAlive() throws ModelFailure {
            if (closed) throw new ModelFailure("MODEL_CANCELLED");
            if (expiresAt - System.nanoTime() <= 0) throw new ModelFailure("MODEL_TIMEOUT");
        }

        private void timeout() throws IOException {
            requireAlive();
            socket.setSoTimeout((int) Math.min(90_000,
                    Math.max(1, TimeUnit.NANOSECONDS.toMillis(expiresAt - System.nanoTime()))));
        }

        @Override public void close() {
            final Socket owned, raw;
            synchronized (this) {
                if (closed) return;
                closed = true;
                owned = socket;
                raw = underlying;
                if (payload != null) {
                    Arrays.fill(payload, (byte) 0);
                    payload = null;
                }
            }
            deadline.cancel(false);
            try { if (raw != null) raw.close(); } catch (IOException ignored) { }
            try { if (owned != null && owned != raw) owned.close(); } catch (IOException ignored) { }
            synchronized (OriginalAccountModelEgress.this) { active.remove(this); }
        }
    }

    static final class Response {
        final int status;
        final String contentType, retryAfter, requestId;
        final InputStream body;
        Response(int status, String contentType, String retryAfter, String requestId, InputStream body) {
            this.status = status;
            this.contentType = contentType;
            this.retryAfter = retryAfter;
            this.requestId = requestId;
            this.body = body;
        }
    }

    private static final class ModelFailure extends IOException {
        ModelFailure(String code) { super(code); }
    }

    private static ModelFailure badResponse() { return new ModelFailure("MODEL_RESPONSE_PROTOCOL"); }

    private static String checkToken(String token) throws ModelFailure {
        if (token == null || token.startsWith("dsh_mock_") || !token.matches("[!-~]{1,8192}"))
            throw new ModelFailure("MODEL_ACCOUNT_GRANT_REQUIRED");
        return token;
    }

    private static byte[] fingerprint(String token) throws ModelFailure {
        byte[] bytes = token.getBytes(StandardCharsets.US_ASCII);
        try { return MessageDigest.getInstance("SHA-256").digest(bytes); }
        catch (NoSuchAlgorithmException absent) { throw new ModelFailure("MODEL_SHA_UNAVAILABLE"); }
        finally { Arrays.fill(bytes, (byte) 0); }
    }

    private static String readLine(InputStream input, int bound) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        for (;;) {
            int value = input.read();
            if (value == '\r') {
                if (input.read() != '\n') throw badResponse();
                return bytes.toString("US-ASCII");
            }
            if (value < 32 || value > 126 || bytes.size() >= bound) throw badResponse();
            bytes.write(value);
        }
    }

    private static Map<String, String> readHeaders(InputStream input) throws IOException {
        Map<String, String> headers = new HashMap<>();
        int total = 0;
        for (int i = 0; i < 96; i++) {
            String line = readLine(input, 4096);
            if (line.isEmpty()) return headers;
            total += line.length();
            int colon = line.indexOf(':');
            if (total > 16384 || colon <= 0) throw badResponse();
            String name = line.substring(0, colon).toLowerCase(Locale.ROOT);
            if (!name.matches("[a-z0-9!#$%&'*+.^_`|~-]+")) throw badResponse();
            switch (name) {
                case "content-length": case "transfer-encoding": case "content-encoding":
                case "content-type": case "retry-after": case "request-id":
                case "x-request-id": case "x-deepseek-request-id":
                    if (headers.putIfAbsent(name, line.substring(colon + 1).trim()) != null) throw badResponse();
                    break;
                default: break;
            }
        }
        throw badResponse();
    }

    static Socket connectPublicTls(Exchange exchange) throws IOException {
        // Connect by this checked address, with HOST as TLS SNI and HTTPS
        // verification name. There is no proxy, redirect, or second DNS lookup.
        return authenticateTls(exchange, connectPublicAddress(exchange, InetAddress.getAllByName(exchange.hostname())),
                (SSLSocketFactory) SSLSocketFactory.getDefault());
    }

    /** Resolve the model host locally and CONNECT to a checked numeric address.
     * The system HTTP proxy gets neither the provider key nor the request body. */
    static Socket connectViaSystemHttpProxy(Exchange exchange) throws IOException {
        java.net.ProxySelector selector=java.net.ProxySelector.getDefault();
        if(selector==null) throw new ModelFailure("MODEL_HTTP_PROXY_REQUIRED");
        java.net.URI uri=exchange.targetUri();
        java.util.List<java.net.Proxy> proxies=selector.select(uri);
        if(proxies==null || proxies.isEmpty()) throw new ModelFailure("MODEL_HTTP_PROXY_REQUIRED");
        java.net.Proxy proxy=proxies.get(0);
        if(proxy==null || proxy.type()!=java.net.Proxy.Type.HTTP || !(proxy.address() instanceof InetSocketAddress))
            throw new ModelFailure("MODEL_HTTP_PROXY_REQUIRED");
        InetSocketAddress peer=(InetSocketAddress)proxy.address();
        InetSocketAddress destination=new InetSocketAddress(peer.getHostString(),peer.getPort());
        for(InetAddress address:InetAddress.getAllByName(exchange.hostname())){
            if(!publicAddress(address)) continue;
            Socket raw=new Socket(java.net.Proxy.NO_PROXY);
            exchange.ownConnection(raw);
            raw.connect(destination,3000);
            raw.setSoTimeout(5000);
            tunnel(raw,address,exchange.port());
            return authenticateTls(exchange,raw,(SSLSocketFactory)SSLSocketFactory.getDefault());
        }
        throw new ModelFailure("MODEL_PUBLIC_ENDPOINT_REQUIRED");
    }

    static void tunnel(Socket socket,InetAddress target,int port)throws IOException {
        if(!publicAddress(target) || port<1 || port>65535) throw new ModelFailure("MODEL_PUBLIC_ENDPOINT_REQUIRED");
        String host=target.getHostAddress();
        String authority=(host.contains(":") ? "["+host+"]" : host)+":"+port;
        OutputStream output=socket.getOutputStream();
        output.write(("CONNECT "+authority+" HTTP/1.1\r\nHost: "+authority+"\r\n\r\n")
                .getBytes(StandardCharsets.US_ASCII));
        output.flush();
        InputStream in=socket.getInputStream();
        String line=readLine(in,2048);
        if(!line.matches("HTTP/1\\.[01] 200( .*)?")) throw new ModelFailure("MODEL_HTTP_PROXY_DENIED");
        Map<String,String> headers=readHeaders(in);
        if(headers.containsKey("transfer-encoding") ||
                (headers.containsKey("content-length") && !"0".equals(headers.get("content-length"))))
            throw new ModelFailure("MODEL_HTTP_PROXY_DENIED");
    }

    static Socket authenticateTls(Exchange exchange, Socket raw, SSLSocketFactory factory) throws IOException {
        raw.setSoTimeout(10000);
        SSLSocket tls = (SSLSocket) factory.createSocket(raw, exchange.hostname(), raw.getPort(), true);
        exchange.ownSocket(tls);
        SSLParameters parameters = tls.getSSLParameters();
        parameters.setEndpointIdentificationAlgorithm("HTTPS");
        parameters.setServerNames(Collections.singletonList(new SNIHostName(exchange.hostname())));
        parameters.setProtocols(Arrays.stream(tls.getSupportedProtocols()).filter(protocol ->
                "TLSv1.2".equals(protocol) || "TLSv1.3".equals(protocol)).toArray(String[]::new));
        tls.setSSLParameters(parameters);
        tls.startHandshake();
        return tls;
    }

    private static Socket connectPublicAddress(Exchange exchange, InetAddress[] addresses) throws IOException {
        int attempts = 0;
        for (InetAddress address : addresses) {
            if (!publicAddress(address)) continue;
            if (++attempts > 4) break;
            Socket raw = new Socket(java.net.Proxy.NO_PROXY);
            exchange.ownConnection(raw);
            try {
                raw.connect(new InetSocketAddress(address, exchange.port()), 2000);
                return raw;
            } catch (IOException failure) {
                raw.close();
                exchange.requireAlive();
            }
        }
        throw new ModelFailure(attempts == 0 ? "MODEL_PUBLIC_ENDPOINT_REQUIRED" : "MODEL_CONNECT_UNAVAILABLE");
    }

    static boolean publicAddress(InetAddress address) {
        byte[] ip = address.getAddress();
        // Only global unicast IPv6. Exclude IPv4-embedding, protocol, and
        // documentation ranges in that allocation as well.
        int a = ip[0] & 255, b = ip[1] & 255, c = ip[2] & 255;
        if (ip.length == 16) return (a & 0xe0) == 0x20 && !(a == 0x20 && b == 0x02)
                && !(a == 0x20 && b == 0x01 && (c < 2 || (c == 0x0d && (ip[3] & 255) == 0xb8)))
                && !(a == 0x3f && b == 0xff);
        return a > 0 && a < 224 && a != 10 && a != 127
                && !(a == 100 && (b & 192) == 64) && !(a == 169 && b == 254)
                && !(a == 172 && (b & 240) == 16) && !(a == 192 && (b == 168 || (b == 0 && c <= 2) || (b == 88 && c == 99)))
                && !(a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100)))
                && !(a == 203 && b == 0 && c == 113);
    }
}

package com.dsh.android.engine;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.EnumMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.function.Predicate;

/** The model subprotocol runs inside the session-authenticated engine pipe. */
final class AccountModelWire implements AutoCloseable {
    static final int BEGIN = 29, UPLOAD = 30, COMMIT = 31, CANCEL = 32, PULL = 33;
    static final int HEADERS = 34, BODY = 35, END = 36, ERROR = 37, UPLOAD_READY = 38;
    static final int REVOKE_ACCOUNT = 39;
    private static final int MAX_UPLOAD = 8 * 1024 * 1024;
    private static final long UPLOAD_TIMEOUT = TimeUnit.SECONDS.toNanos(15);
    private static final byte[] EMPTY = new byte[0];

    @FunctionalInterface interface Opener {
        OriginalAccountModelEgress.Exchange open(OriginalAccountModelEgress.Operation operation, int options, byte[] body)
                throws IOException;
    }
    @FunctionalInterface interface Writer { void send(int type, int id, byte[] payload) throws IOException; }

    private final Opener opener;
    private final Writer writer;
    private final Predicate<OriginalAccountModelEgress.Operation> authorized;
    private final Map<Integer, Request> requests = new LinkedHashMap<>();
    private final Map<OriginalAccountModelEgress.Operation, RetiredUpload> retiredUploads =
            new EnumMap<>(OriginalAccountModelEgress.Operation.class);
    private int lastId;
    private boolean closed;

    AccountModelWire(Opener opener, Writer writer, Predicate<OriginalAccountModelEgress.Operation> authorized) {
        this.opener = opener; this.writer = writer; this.authorized = authorized;
    }

    synchronized void accept(int type, int id, byte[] payload) throws IOException {
        if (closed) return;
        if (type == BEGIN) {
            if (lastId == Integer.MAX_VALUE || id != lastId + 1 || payload.length != 6)
                throw protocol();
            int operation = payload[0];
            int size = ByteBuffer.wrap(payload, 1, 4).getInt();
            int options = Byte.toUnsignedInt(payload[5]);
            OriginalAccountModelEgress.Operation route;
            switch(operation) {
                case 0: route=OriginalAccountModelEgress.Operation.CATALOG; break;
                case 1: route=OriginalAccountModelEgress.Operation.MESSAGES; break;
                case 2: route=OriginalAccountModelEgress.Operation.PROFILE; break;
                case 3: route=OriginalAccountModelEgress.Operation.PROVIDER_MODELS; break;
                case 4: route=OriginalAccountModelEgress.Operation.PROVIDER_GENERATE; break;
                default: throw protocol();
            }
            int allowed=operation==1 ? OriginalAccountModelEgress.MESSAGE_OPTIONS :
                    operation==4 ? NextModelEndpoint.BETA_MASK : 0;
            if ((options & ~allowed) != 0 ||
                    (operation == 1 || route.provider() ? (size <= 0 || size > MAX_UPLOAD) : size != 0)) throw protocol();
            lastId = id;
            retiredUploads.remove(route);
            if (!authorized.test(route)) {
                writer.send(ERROR, id, "MODEL_LAUNCH_SCOPE_REQUIRED".getBytes(StandardCharsets.US_ASCII));
                return;
            }
            if (requests.values().stream().anyMatch(request -> request.operation == route)) {
                writer.send(ERROR, id, "MODEL_ROUTE_BUSY".getBytes(StandardCharsets.US_ASCII));
                return;
            }
            requests.put(id, new Request(id, route, options, size));
            writer.send(UPLOAD_READY, id, EMPTY);
            return;
        }
        // An already-sent pull or cancel can race the host's terminal frame.
        Request request = requests.get(id);
        if (id > 0 && id <= lastId && request == null
                && payload.length == 0 && (type == PULL || type == CANCEL)) return;
        if (request == null) {
            if (acceptRetiredUpload(type, id, payload.length)) return;
            throw protocol();
        }
        switch (type) {
            case UPLOAD:
                if (request.committed || payload.length == 0 || payload.length > request.upload.length - request.offset)
                    throw protocol();
                System.arraycopy(payload, 0, request.upload, request.offset, payload.length);
                request.offset += payload.length;
                return;
            case COMMIT:
                if (request.committed || payload.length != 0 || request.offset != request.upload.length) throw protocol();
                request.committed = true;
                // Keep request admission ordered on the existing pipe reader.
                try { request.exchange = opener.open(request.operation, request.options, request.upload); }
                catch (IOException denied) { finish(request, ERROR, failure(denied)); return; }
                finally { Arrays.fill(request.upload, (byte) 0); request.upload = EMPTY; }
                Thread stream = new Thread(() -> stream(request), "dsh-account-model-stream");
                stream.setDaemon(true);
                stream.start();
                return;
            case PULL:
                if (payload.length != 0 || !request.headers || request.pull) throw protocol();
                request.pull = true;
                notifyAll();
                return;
            case CANCEL:
                if (payload.length != 0) throw protocol();
                discard(request);
                return;
            default: throw protocol();
        }
    }

    synchronized void expireUpload(long now) throws IOException {
        for (Request request : requests.values().toArray(new Request[0])) {
            if (!request.committed && now - request.uploadDeadline >= 0)
                reject(request, "MODEL_UPLOAD_TIMEOUT");
        }
    }

    synchronized void revokeGrant() throws IOException {
        for (Request request : requests.values().toArray(new Request[0]))
            reject(request, "MODEL_SCOPE_REVOKED_OR_FOREIGN");
    }

    private void reject(Request request, String code) throws IOException {
        if (!request.committed) retiredUploads.put(request.operation,
                new RetiredUpload(request.id, request.upload.length - request.offset));
        finish(request, ERROR, code.getBytes(StandardCharsets.US_ASCII));
    }

    private boolean acceptRetiredUpload(int type, int id, int length) {
        Iterator<RetiredUpload> entries = retiredUploads.values().iterator();
        while (entries.hasNext()) {
            RetiredUpload retired = entries.next();
            if (retired.id != id) continue;
            if (type == UPLOAD && length > 0 && length <= retired.remaining) {
                retired.remaining -= length;
                return true;
            }
            if (type == COMMIT && length == 0 && retired.remaining == 0) {
                entries.remove();
                return true;
            }
            return false;
        }
        return false;
    }

    private void stream(Request request) {
        byte[] block = new byte[HttpProcessTransport.CHUNK];
        try {
            OriginalAccountModelEgress.Response response = request.exchange.start();
            synchronized (this) {
                if (requests.get(request.id) != request) return;
                writer.send(HEADERS, request.id, headers(response));
                request.headers = true;
            }
            while (awaitPull(request)) {
                int count = response.body.read(block);
                synchronized (this) {
                    if (requests.get(request.id) != request) return;
                    if (count < 0) { finish(request, END, EMPTY); return; }
                    writer.send(BODY, request.id, Arrays.copyOf(block, count));
                    request.pull = false;
                }
            }
        } catch (IOException denied) {
            synchronized (this) {
                if (requests.get(request.id) == request) {
                    try { finish(request, ERROR, failure(denied)); }
                    catch (IOException disconnected) { discard(request); }
                }
            }
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
        } finally {
            Arrays.fill(block, (byte) 0);
            synchronized (this) { if (requests.get(request.id) == request) discard(request); }
        }
    }

    private synchronized boolean awaitPull(Request request) throws IOException, InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(90);
        while (requests.get(request.id) == request && !request.pull) {
            long remaining = deadline - System.nanoTime();
            if (remaining <= 0) throw new IOException("MODEL_CONSUMER_TIMEOUT");
            TimeUnit.NANOSECONDS.timedWait(this, remaining);
        }
        return requests.get(request.id) == request;
    }

    private static byte[] headers(OriginalAccountModelEgress.Response response) throws IOException {
        ByteBuffer payload = ByteBuffer.allocate(HttpProcessTransport.CHUNK);
        payload.putShort((short) response.status);
        for (String value : new String[]{response.contentType, response.retryAfter, response.requestId}) {
            byte[] bytes = value == null ? EMPTY : value.getBytes(StandardCharsets.US_ASCII);
            if (bytes.length > 4096) throw protocol();
            payload.putShort((short) bytes.length).put(bytes);
        }
        return Arrays.copyOf(payload.array(), payload.position());
    }

    private static byte[] failure(IOException denied) {
        String code = denied.getMessage();
        return (code != null && code.matches("MODEL_[A-Z_]{1,48}") ? code : "MODEL_TRANSPORT")
                .getBytes(StandardCharsets.US_ASCII);
    }

    private void finish(Request request, int type, byte[] bytes) throws IOException {
        try { writer.send(type, request.id, bytes); }
        finally { discard(request); }
    }

    private void discard(Request request) {
        requests.remove(request.id);
        Arrays.fill(request.upload, (byte) 0);
        if (request.exchange != null) request.exchange.close();
        notifyAll();
    }

    @Override public synchronized void close() {
        closed = true;
        retiredUploads.clear();
        for (Request request : requests.values().toArray(new Request[0])) discard(request);
    }

    private static IOException protocol() { return new IOException("MODEL_WIRE_PROTOCOL"); }

    private static final class RetiredUpload {
        final int id;
        int remaining;

        RetiredUpload(int id, int remaining) { this.id = id; this.remaining = remaining; }
    }

    private static final class Request {
        final int id;
        final OriginalAccountModelEgress.Operation operation;
        final int options;
        final long uploadDeadline = System.nanoTime() + UPLOAD_TIMEOUT;
        byte[] upload;
        int offset;
        boolean committed, headers, pull;
        OriginalAccountModelEgress.Exchange exchange;

        Request(int id, OriginalAccountModelEgress.Operation operation, int options, int size) {
            this.id = id;
            this.operation = operation;
            this.options = options;
            upload = new byte[size];
        }
    }
}

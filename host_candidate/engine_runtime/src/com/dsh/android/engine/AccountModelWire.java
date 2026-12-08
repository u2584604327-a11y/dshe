package com.dsh.android.engine;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.concurrent.TimeUnit;

/** The model subprotocol runs inside the session-authenticated engine pipe. */
final class AccountModelWire implements AutoCloseable {
    static final int BEGIN = 29, UPLOAD = 30, COMMIT = 31, CANCEL = 32, PULL = 33;
    static final int HEADERS = 34, BODY = 35, END = 36, ERROR = 37, UPLOAD_READY = 38;
    static final int REVOKE_ACCOUNT = 39;
    private static final int MAX_UPLOAD = 8 * 1024 * 1024;
    private static final long UPLOAD_TIMEOUT = TimeUnit.SECONDS.toNanos(15);
    private static final byte[] EMPTY = new byte[0];

    @FunctionalInterface interface Opener {
        OriginalAccountModelEgress.Exchange open(OriginalAccountModelEgress.Operation operation, byte[] body)
                throws IOException;
    }
    @FunctionalInterface interface Writer { void send(int type, int id, byte[] payload) throws IOException; }

    private final Opener opener;
    private final Writer writer;
    private final java.util.function.BooleanSupplier authorized;
    private Request current;
    private int lastId;
    private int retiredUpload, retiredRemaining;
    private boolean closed;

    AccountModelWire(Opener opener, Writer writer, java.util.function.BooleanSupplier authorized) {
        this.opener = opener; this.writer = writer; this.authorized = authorized;
    }

    synchronized void accept(int type, int id, byte[] payload) throws IOException {
        if (closed) return;
        if (type == BEGIN) {
            if (lastId == Integer.MAX_VALUE || id != lastId + 1 || current != null || payload.length != 5)
                throw protocol();
            int operation = payload[0];
            int size = ByteBuffer.wrap(payload, 1, 4).getInt();
            OriginalAccountModelEgress.Operation route;
            switch(operation) {
                case 0: route=OriginalAccountModelEgress.Operation.CATALOG; break;
                case 1: route=OriginalAccountModelEgress.Operation.MESSAGES; break;
                case 2: route=OriginalAccountModelEgress.Operation.PROFILE; break;
                default: throw protocol();
            }
            if (operation == 1 ? (size <= 0 || size > MAX_UPLOAD) : size != 0) throw protocol();
            lastId = id;
            retiredUpload = 0;
            if (!authorized.getAsBoolean()) {
                writer.send(ERROR, id, "MODEL_LAUNCH_SCOPE_REQUIRED".getBytes(StandardCharsets.US_ASCII));
                return;
            }
            current = new Request(id, route, size);
            writer.send(UPLOAD_READY, id, EMPTY);
            return;
        }
        // An already-sent pull or cancel can race the host's terminal frame.
        if (id > 0 && id <= lastId && (current == null || current.id != id)
                && payload.length == 0 && (type == PULL || type == CANCEL)) return;
        if (id != 0 && id == retiredUpload && current == null) {
            if (type == UPLOAD && payload.length > 0 && payload.length <= retiredRemaining) {
                retiredRemaining -= payload.length;
                return;
            }
            if (type == COMMIT && payload.length == 0 && retiredRemaining == 0) {
                retiredUpload = 0;
                return;
            }
        }
        if (current == null || current.id != id) throw protocol();
        Request request = current;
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
                try { request.exchange = opener.open(request.operation, request.upload); }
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
        if (current != null && !current.committed && now - current.uploadDeadline >= 0)
            rejectCurrent("MODEL_UPLOAD_TIMEOUT");
    }

    synchronized void revokeGrant() throws IOException {
        if (current != null) rejectCurrent("MODEL_SCOPE_REVOKED_OR_FOREIGN");
    }

    private void rejectCurrent(String code) throws IOException {
        if (!current.committed) {
            retiredUpload = current.id;
            retiredRemaining = current.upload.length - current.offset;
        }
        finish(current, ERROR, code.getBytes(StandardCharsets.US_ASCII));
    }

    private void stream(Request request) {
        byte[] block = new byte[HttpProcessTransport.CHUNK];
        try {
            OriginalAccountModelEgress.Response response = request.exchange.start();
            synchronized (this) {
                if (current != request) return;
                writer.send(HEADERS, request.id, headers(response));
                request.headers = true;
            }
            while (awaitPull(request)) {
                int count = response.body.read(block);
                synchronized (this) {
                    if (current != request) return;
                    if (count < 0) { finish(request, END, EMPTY); return; }
                    writer.send(BODY, request.id, Arrays.copyOf(block, count));
                    request.pull = false;
                }
            }
        } catch (IOException denied) {
            synchronized (this) {
                if (current == request) {
                    try { finish(request, ERROR, failure(denied)); }
                    catch (IOException disconnected) { discard(request); }
                }
            }
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
        } finally {
            Arrays.fill(block, (byte) 0);
            synchronized (this) { if (current == request) discard(request); }
        }
    }

    private synchronized boolean awaitPull(Request request) throws IOException, InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(90);
        while (current == request && !request.pull) {
            long remaining = deadline - System.nanoTime();
            if (remaining <= 0) throw new IOException("MODEL_CONSUMER_TIMEOUT");
            TimeUnit.NANOSECONDS.timedWait(this, remaining);
        }
        return current == request;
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
        current = null;
        Arrays.fill(request.upload, (byte) 0);
        if (request.exchange != null) request.exchange.close();
        notifyAll();
    }

    @Override public synchronized void close() {
        closed = true;
        if (current != null) discard(current);
    }

    private static IOException protocol() { return new IOException("MODEL_WIRE_PROTOCOL"); }

    private static final class Request {
        final int id;
        final OriginalAccountModelEgress.Operation operation;
        final long uploadDeadline = System.nanoTime() + UPLOAD_TIMEOUT;
        byte[] upload;
        int offset;
        boolean committed, headers, pull;
        OriginalAccountModelEgress.Exchange exchange;

        Request(int id, OriginalAccountModelEgress.Operation operation, int size) {
            this.id = id;
            this.operation = operation;
            upload = new byte[size];
        }
    }
}

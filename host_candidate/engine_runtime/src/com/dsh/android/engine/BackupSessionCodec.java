package com.dsh.android.engine;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;

/** One authenticated offline codec child for the selected document. */
final class BackupSessionCodec implements AutoCloseable {
    interface Factory { Process start() throws IOException; }
    private final Factory factory;
    private Process child;
    private DataOutputStream requests;
    private DataInputStream results;

    BackupSessionCodec(Factory factory) { this.factory = factory; }

    byte[] normalize(String relative, byte[] source, int maximum) throws IOException {
        if (child == null) {
            child = factory.start();
            requests = new DataOutputStream(child.getOutputStream());
            results = new DataInputStream(child.getInputStream());
        }
        byte[] path = relative.getBytes(StandardCharsets.UTF_8);
        requests.writeInt(path.length);
        requests.write(path);
        requests.writeInt(source.length);
        requests.write(source);
        requests.flush();
        int size;
        try { size = results.readInt(); }
        catch (EOFException rejected) { throw new IOException("NEXT_IMPORT_SESSION_REJECTED"); }
        if (size <= 0 || size > maximum) throw new IOException("NEXT_IMPORT_SESSION_BOUND");
        byte[] output = new byte[size];
        results.readFully(output);
        return output;
    }

    void finish() throws IOException {
        if (child == null) return;
        requests.writeInt(0);
        requests.flush();
        requests.close();
        try {
            if (!child.waitFor(10, TimeUnit.SECONDS) || child.exitValue() != 0 || results.read() != -1)
                throw new IOException("NEXT_IMPORT_SESSION_REJECTED");
        } catch (InterruptedException cancelled) {
            Thread.currentThread().interrupt();
            throw new InterruptedIOException("NEXT_IMPORT_CANCELLED");
        }
    }

    @Override public void close() {
        if (child != null) {
            if (child.isAlive()) child.destroyForcibly();
            try { child.getInputStream().close(); } catch (IOException ignored) { }
            try { child.getOutputStream().close(); } catch (IOException ignored) { }
        }
    }
}

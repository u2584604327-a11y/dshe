package com.dsh.android.engine;

import android.content.Context;
import android.os.Looper;

import com.dsh.android.p50.P50OriginalEngineConfig;
import com.dsh.p37.P37RemoteProcess;

import java.io.BufferedOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;

/** A Next-only, explicitly requested config check in a fresh isolated profile. */
public final class NextConfigDiagnostic {
    public static Process claimOrDeny(ProcessBuilder builder) throws IOException {
        return P50OriginalEngineConfig.claimNext(builder);
    }

    static Object inspect(Context context) throws Exception {
        if (Looper.myLooper() == Looper.getMainLooper()) throw new IOException("NEXT_CONFIG_BACKGROUND_REQUIRED");
        Context host = NextLocalEngine.requireHost(context);
        NextLocalEngine.reserveConfiguration();
        try (OriginalMainSession session = new OriginalMainSession(host, NextLocalEngine.engine(host), null);
             P50OriginalEngineConfig plan = P50OriginalEngineConfig.prepareNext(host, session.session, session.epoch)) {
            session.bind();
            P37RemoteProcess child = session.awaitConfiguration(plan);
            FutureTask<Void> transfer = new FutureTask<>(() -> {
                try (OriginalRuntimeSource source = OriginalRuntimeSource.open(host);
                     OutputStream out = new BufferedOutputStream(child.getOutputStream(), 65536)) {
                    source.streamFreshConfig(out);
                }
                return null;
            });
            Thread sender = new Thread(transfer, "dsh-next-config-modules");
            sender.setDaemon(true);
            sender.start();
            try {
                Object result = session.readConfiguration(plan, child);
                transfer.get(3, TimeUnit.SECONDS);
                if (child.terminalReason() != P37RemoteProcess.TerminalReason.REMOTE_EXIT ||
                        ((Integer) P50OriginalEngineConfig.value(result, "getExitCode")) != child.exitValue())
                    throw new IOException("NEXT_CONFIG_CHILD_RESULT");
                return result;
            } finally {
                if (!transfer.isDone()) transfer.cancel(true);
            }
        } finally { NextLocalEngine.releaseConfiguration(); }
    }
}

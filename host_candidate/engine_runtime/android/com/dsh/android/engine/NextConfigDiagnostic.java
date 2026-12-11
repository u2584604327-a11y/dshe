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

/** A Next-only, explicitly requested diagnostic with its own isolated process and P184 receipt. */
public final class NextConfigDiagnostic {
    public static Process claimOrDeny(ProcessBuilder builder) throws IOException {
        return P50OriginalEngineConfig.claimNext(builder);
    }

    static Object inspect(Context context) throws Exception {
        if (Looper.myLooper() == Looper.getMainLooper()) throw new IOException("NEXT_CONFIG_BACKGROUND_REQUIRED");
        Context host = NextLocalEngine.requireHost(context);
        NextLocalEngine.reserveConfiguration();
        try (OriginalMainSession session = new OriginalMainSession(host, NextLocalEngine.engine(host), null)) {
            return run(host, session, null);
        } finally { NextLocalEngine.releaseConfiguration(); }
    }

    static String inspectActive(Context context) throws Exception {
        if (Looper.myLooper()==Looper.getMainLooper()) throw new IOException("NEXT_CONFIG_BACKGROUND_REQUIRED");
        Context host=NextLocalEngine.requireHost(context);
        try (NextWorkspaceDiagnostic scope=NextLocalEngine.diagnostic(host);
             ActiveWebProfile profile=scope.owner.plan.activeProfile()) {
            scope.current();
            Object result=run(host,scope.child,profile);
            scope.current();
            if ((Integer)P50OriginalEngineConfig.value(result,"getExitCode")!=0)
                throw new IOException("NEXT_ACTIVE_CONFIG_EXIT");
            String output=((String)P50OriginalEngineConfig.value(result,"getStdout")).trim();
            if (!output.matches("NEXT_ACTIVE_CONFIG [1-9][0-9]{0,6} [1-9][0-9]{0,6}"))
                throw new IOException("NEXT_ACTIVE_CONFIG_RESULT");
            String[] counts=output.split(" ");
            return "当前 web 配置共 " + counts[1] + " 字节，" + counts[2] + " 行";
        }
    }

    private static Object run(Context host,OriginalMainSession session,ActiveWebProfile profile)throws Exception {
        try (P50OriginalEngineConfig plan = P50OriginalEngineConfig.prepareNext(host, session.session, session.epoch)) {
            session.bind();
            P37RemoteProcess child = session.awaitConfiguration(plan);
            FutureTask<Void> transfer = new FutureTask<>(() -> {
                try (OriginalRuntimeSource source = OriginalRuntimeSource.open(host);
                     OutputStream out = new BufferedOutputStream(child.getOutputStream(), 65536)) {
                    if (profile!=null) profile.writeConfigInputs(out);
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
        }
    }
}

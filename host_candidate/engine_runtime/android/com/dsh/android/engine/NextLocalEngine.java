package com.dsh.android.engine;

import android.content.Context;
import android.os.Process;
import android.os.UserManager;

import com.dsh.p37.P37RemoteProcess;

import java.io.IOException;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/** The explicitly selected local workspace of the unlocked Next Android user. */
final class NextLocalEngine {
    static final String PACKAGE = "com.dsh.android.next";
    private static Generation active;
    private static boolean restartBlocked;
    private static String status = "本地工作区已停止";

    static final class Workspace implements AutoCloseable {
        final Context application;
        final DurableSessionSnapshot snapshot;

        private Workspace(Context application, DurableSessionSnapshot snapshot) {
            this.application = application;
            this.snapshot = snapshot;
        }

        @Override public void close() throws IOException { snapshot.close(); }
    }

    static Context requireHost(Context context) throws IOException {
        Context app = OriginalMainSession.verifyHost(context);
        if (!PACKAGE.equals(app.getPackageName())) throw new IOException("NEXT_LOCAL_HOST_REQUIRED");
        return app;
    }

    static Workspace openWorkspace(Context host) throws IOException {
        Context app = requireHost(host);
        UserManager users = app.getSystemService(UserManager.class);
        long serial = users == null ? -1 : users.getSerialNumberForUser(Process.myUserHandle());
        if (serial < 0) throw new IOException("NEXT_LOCAL_ANDROID_USER");
        Path parent = app.getNoBackupFilesDir().toPath().toRealPath();
        Path root = parent.resolve("next-local-workspace-v1");
        try {
            Files.createDirectory(root, PosixFilePermissions.asFileAttribute(
                    PosixFilePermissions.fromString("rwx------")));
        } catch (FileAlreadyExistsException existing) {
            // The snapshot store checks the existing directory's canonical identity and permissions.
        }
        byte[] scope = (PACKAGE + "/local-workspace/v1/" + serial).getBytes(StandardCharsets.UTF_8);
        return new Workspace(app, new DurableSessionSnapshot(root, OriginalClientPlugin.sha(scope, scope.length)));
    }

    static Object engine(Context app) throws ReflectiveOperationException {
        Class<?> type = Class.forName("com.dsh.android.EngineManager", true, app.getClassLoader());
        Object companion = type.getField("Companion").get(null);
        return companion.getClass().getMethod("get", Context.class).invoke(companion, app);
    }

    static synchronized boolean start(Context app) throws IOException {
        Context verified = requireHost(app);
        if (restartBlocked) throw new IOException("NEXT_LOCAL_COROUTINE_STILL_RETIRING");
        if (active != null) return false;
        active = new Generation(verified);
        status = "正在启动本地工作区";
        new Thread(active::run, "dsh-next-local-engine").start();
        return true;
    }

    static synchronized String status() { return status; }

    static synchronized void stop() {
        if (active == null || active.stopping) return;
        active.stopping = true;
        status = "正在停止本地工作区";
        // Closing a pre-Ready session also unblocks a pending pipe transfer.
        OriginalMainSession starting = active.ready ? null : active.session;
        if (starting != null) new Thread(starting::close, "dsh-next-cancel-start").start();
    }

    private static final class Generation {
        final Context app;
        volatile boolean stopping;
        volatile OriginalMainSession session;
        boolean ready;
        boolean retirementPending;

        Generation(Context app) { this.app = app; }

        void run() {
            String terminal = "本地工作区已停止";
            try (Workspace workspace = openWorkspace(app)) {
                if (stopping) return;
                Object receiver = engine(app);
                if (process(receiver) != null) throw new IOException("NEXT_LOCAL_RECEIVER_BUSY");
                try (OriginalAndroidWebLaunch launch = OriginalAndroidWebLaunch.prepareNext(workspace, receiver);
                     OriginalMainSession bound = new OriginalMainSession(app, receiver, null)) {
                    session = bound;
                    if (stopping) return;
                    try {
                        bound.bind();
                        P37RemoteProcess child = bound.awaitChild(launch);
                        if (stopping) return;
                        try (OriginalMainOwnerHandoff handoff = OriginalMainOwnerHandoff.offer(launch, bound, child)) {
                            if (!startOriginal(receiver, handoff, bound)) return;
                            OriginalMainOwnerHandoff.VerifiedLaunch admitted = handoff.verifiedLaunch();
                            verifyReady(receiver, admitted.process);
                            synchronized (NextLocalEngine.class) {
                                if (stopping) return;
                                handoff.acceptOriginalReady(admitted);
                                ready = true;
                                status = "本地工作区已就绪";
                            }
                        }
                        while (!stopping && !child.waitFor(250, TimeUnit.MILLISECONDS)) {
                            // Wait for either this generation's explicit stop or its real child exit.
                        }
                        if (!stopping) terminal = "本地引擎已退出，可以重新启动";
                    } finally {
                        HttpProcessTransport owned = bound.ownedTransport();
                        try {
                            if (owned != null && process(receiver) == owned) {
                                receiver.getClass().getMethod("stop").invoke(receiver);
                                Object value = state(receiver);
                                if (process(receiver) != null || value == null ||
                                        !"com.dsh.android.EngineManager$State$Idle".equals(value.getClass().getName())) {
                                    throw new IOException("NEXT_LOCAL_ORIGINAL_STOP_NOT_IDLE");
                                }
                            }
                        } catch (Exception | LinkageError failed) {
                            retirementPending = true;
                            throw failed;
                        } finally {
                            bound.close();
                            if (owned != null && !owned.awaitClosed(5, TimeUnit.SECONDS)) {
                                retirementPending = true;
                                throw new IOException("NEXT_LOCAL_CLEANUP_TIMEOUT");
                            }
                        }
                    }
                }
            } catch (Exception | LinkageError denied) {
                terminal = "本地工作区操作失败";
            } finally {
                synchronized (NextLocalEngine.class) {
                    active = null;
                    restartBlocked = retirementPending;
                    status = restartBlocked ? "本地引擎仍在退出，请关闭应用进程后重试" : terminal;
                }
            }
        }

        private boolean startOriginal(Object receiver, OriginalMainOwnerHandoff handoff, OriginalMainSession bound)
                throws Exception {
            ClassLoader loader = app.getClassLoader();
            Class<?> continuation = Class.forName("kotlin.coroutines.Continuation", true, loader);
            Class<?> contextType = Class.forName("kotlin.coroutines.CoroutineContext", true, loader);
            Class<?> jobType = Class.forName("kotlinx.coroutines.Job", true, loader);
            Object job = Class.forName("kotlinx.coroutines.JobKt", true, loader)
                    .getMethod("Job", jobType).invoke(null, new Object[]{null});
            Object scopedContext = handoff.nextCoroutineContext(loader);
            Object context = contextType.getMethod("plus", contextType).invoke(job, scopedContext);
            Object suspended = Class.forName("kotlin.coroutines.intrinsics.CoroutineSingletons", true, loader)
                    .getField("COROUTINE_SUSPENDED").get(null);
            CompletableFuture<Object> result = new CompletableFuture<>();
            Object next = Proxy.newProxyInstance(loader, new Class<?>[]{continuation}, (proxy, method, args) -> {
                switch (method.getName()) {
                    case "getContext": return context;
                    case "resumeWith": result.complete(args[0]); return null;
                    case "equals": return proxy == args[0];
                    case "hashCode": return System.identityHashCode(proxy);
                    case "toString": return "DSH Next workspace continuation";
                    default: throw new UnsupportedOperationException(method.getName());
                }
            });
            try {
                Object value = receiver.getClass().getMethod("start", continuation).invoke(receiver, next);
                if (value == suspended) {
                    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(95);
                    while (!stopping && System.nanoTime() < deadline && !result.isDone()) {
                        try { result.get(250, TimeUnit.MILLISECONDS); }
                        catch (TimeoutException pending) { /* Recheck cancellation and startup budget. */ }
                    }
                    if (stopping || !result.isDone()) {
                        // Revoke I/O as well as coroutine cancellation before a new generation can start.
                        bound.close();
                        jobType.getMethod("cancel", CancellationException.class)
                                .invoke(job, new CancellationException("NEXT_LOCAL_START_CANCELLED"));
                        try { result.get(5, TimeUnit.SECONDS); }
                        catch (TimeoutException pending) { retirementPending = true; }
                        if (stopping && !retirementPending) return false;
                        throw new IOException("NEXT_LOCAL_START_CANCELLED_OR_TIMED_OUT");
                    }
                    value = result.get();
                }
                Class.forName("kotlin.ResultKt", true, loader).getMethod("throwOnFailure", Object.class).invoke(null, value);
                return true;
            } finally {
                Class.forName("kotlinx.coroutines.CompletableJob", true, loader).getMethod("complete").invoke(job);
            }
        }

        private void verifyReady(Object receiver, HttpProcessTransport admitted) throws Exception {
            Object value = state(receiver);
            if (process(receiver) != admitted || value == null ||
                    !"com.dsh.android.EngineManager$State$Ready".equals(value.getClass().getName())) {
                throw new IOException("NEXT_LOCAL_ORIGINAL_READY_REQUIRED");
            }
            OriginalMainStartup.requireVerifiedReady(admitted, (String) value.getClass().getMethod("getUrl").invoke(value));
        }

        private Object state(Object receiver) throws ReflectiveOperationException {
            Object flow = receiver.getClass().getMethod("getState").invoke(receiver);
            return Class.forName("kotlinx.coroutines.flow.StateFlow", true, app.getClassLoader())
                    .getMethod("getValue").invoke(flow);
        }

        private Object process(Object receiver) throws ReflectiveOperationException {
            Class<?> type = receiver.getClass();
            return type.getDeclaredMethod("access$getProcess$p", type).invoke(null, receiver);
        }
    }
}

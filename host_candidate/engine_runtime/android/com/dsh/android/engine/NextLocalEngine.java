package com.dsh.android.engine;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.Process;
import android.os.UserManager;

import com.dsh.p37.P37RemoteProcess;

import java.io.IOException;
import java.lang.reflect.Proxy;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/** The explicitly selected local workspace of the unlocked Next Android user. */
final class NextLocalEngine {
    static final String PACKAGE = WorkspaceBuild.PACKAGE;
    private static final ScheduledThreadPoolExecutor ACCOUNT_CHECKS = new ScheduledThreadPoolExecutor(1, task -> {
        Thread thread = new Thread(task, "dsh-next-platform-profile-check");
        thread.setDaemon(true);
        return thread;
    });
    static { ACCOUNT_CHECKS.setRemoveOnCancelPolicy(true); }
    private static Generation active;
    private static boolean configurationRunning;
    private static boolean restartBlocked;
    private static String status = "本地工作区已停止";

    static final class Workspace implements AutoCloseable {
        final Context application;
        final DurableSessionSnapshot snapshot;
        final NextPlatformAccount.Grant account;
        final Integer port;

        private Workspace(Context application, DurableSessionSnapshot snapshot, NextPlatformAccount.Grant account,
                Integer port) {
            this.application = application;
            this.snapshot = snapshot;
            this.account = account;
            this.port = port;
        }

        @Override public void close() throws IOException { snapshot.close(); }
    }

    static Context requireHost(Context context) throws IOException {
        Context app = OriginalMainSession.verifyHost(context);
        if (!PACKAGE.equals(app.getPackageName())) throw new IOException("NEXT_LOCAL_HOST_REQUIRED");
        return app;
    }

    static Workspace openWorkspace(Context host) throws IOException {
        return openWorkspace(requireHost(host), false, null);
    }

    private static Workspace openWorkspace(Context app, boolean guest, NextPlatformAccount.Grant account)
            throws IOException {
        UserManager users = app.getSystemService(UserManager.class);
        long serial = users == null ? -1 : users.getSerialNumberForUser(Process.myUserHandle());
        if (serial < 0) throw new IOException("NEXT_LOCAL_ANDROID_USER");
        if (guest) return new Workspace(app, DurableSessionSnapshot.temporaryGuest(), null, originPort(app, null));
        if (account != null) {
            if (account.application != app) throw new IOException("NEXT_ACCOUNT_WORKSPACE_OWNER");
            account.currentToken();
        }
        Path parent = app.getNoBackupFilesDir().toPath().toRealPath();
        String name = WorkspaceBuild.PRIVATE_PREFIX + (account == null ? "-local-workspace-v1" : "-account-v1-" + account.accountScope);
        Path root = parent.resolve(name);
        try {
            Files.createDirectory(root, PosixFilePermissions.asFileAttribute(
                    PosixFilePermissions.fromString("rwx------")));
        } catch (FileAlreadyExistsException existing) {
            // The snapshot store checks the existing directory's canonical identity and permissions.
        }
        String scopeName = account == null ? "local-workspace/v1" : "account-workspace/v1/" + account.accountScope;
        byte[] scope = (PACKAGE + "/" + scopeName + "/" + serial).getBytes(StandardCharsets.UTF_8);
        Integer port = account == null ? null : originPort(app, account.accountScope);
        return new Workspace(app, new DurableSessionSnapshot(root, OriginalClientPlugin.sha(scope, scope.length)), account, port);
    }

    /** Local web storage uses an origin including the port. Never give one to a different space. */
    private static synchronized int originPort(Context app, String account) throws IOException {
        SharedPreferences origins = app.getSharedPreferences("dsh_" + WorkspaceBuild.PRIVATE_PREFIX + "_workspace_origins", Context.MODE_PRIVATE);
        String entry = account == null ? null : "account_" + account;
        int assigned = entry == null ? 0 : origins.getInt(entry, 0);
        if (assigned != 0) {
            if (assigned < 1024 || assigned > 65535 || !origins.getBoolean("port_" + assigned, false))
                throw new IOException("NEXT_WORKSPACE_ORIGIN_RECORD");
            return assigned;
        }
        for (int attempt = 0; attempt < 80; attempt++) {
            try (ServerSocket available = new ServerSocket()) {
                available.bind(new InetSocketAddress(InetAddress.getByAddress(new byte[]{127, 0, 0, 1}), 0));
                int port = available.getLocalPort();
                if (port == HttpProcessTransport.ORIGINAL_WEB_DEFAULT_PORT || origins.contains("port_" + port)) continue;
                SharedPreferences.Editor registration = origins.edit().putBoolean("port_" + port, true);
                if (entry != null) registration.putInt(entry, port);
                if (!registration.commit()) throw new IOException("NEXT_WORKSPACE_ORIGIN_STORAGE");
                return port;
            }
        }
        throw new IOException("NEXT_WORKSPACE_ORIGIN_UNAVAILABLE");
    }

    static Object engine(Context app) throws ReflectiveOperationException {
        Class<?> type = Class.forName("com.dsh.android.EngineManager", true, app.getClassLoader());
        Object companion = type.getField("Companion").get(null);
        return companion.getClass().getMethod("get", Context.class).invoke(companion, app);
    }

    static boolean start(Context app) throws IOException { return start(requireHost(app), false, null); }

    static boolean startGuest(Context app) throws IOException { return start(requireHost(app), true, null); }

    static boolean startAccount(Context app) throws IOException {
        Context verified = requireHost(app);
        NextPlatformAccount.Grant grant = NextPlatformAccount.selected(verified);
        if (grant == null) throw new IOException("NEXT_PLATFORM_ACCOUNT_REQUIRED");
        return start(verified, false, grant);
    }

    private static synchronized boolean start(Context verified, boolean guest, NextPlatformAccount.Grant account)
            throws IOException {
        if (restartBlocked) throw new IOException("NEXT_LOCAL_COROUTINE_STILL_RETIRING");
        if (active != null || configurationRunning) return false;
        if (account != null) account.currentToken();
        active = new Generation(verified, guest, account);
        status = "正在启动" + active.label;
        new Thread(active::run, "dsh-next-local-engine").start();
        return true;
    }

    static synchronized String status() { return status; }

    static synchronized void reserveConfiguration() throws IOException {
        if (active != null || configurationRunning || restartBlocked)
            throw new IOException("NEXT_CONFIG_ENGINE_BUSY");
        configurationRunning = true;
    }

    static synchronized void releaseConfiguration() { configurationRunning = false; }

    static synchronized void stop() {
        if (active == null || active.stopping) return;
        active.stopping = true;
        if (active.session != null) active.session.revokeEnvironment();
        status = "正在停止" + active.label;
        // Closing a pre-Ready session also unblocks a pending pipe transfer.
        OriginalMainSession starting = active.ready ? null : active.session;
        if (starting != null) new Thread(starting::close, "dsh-next-cancel-start").start();
    }

    static synchronized void revokeAccount(NextPlatformAccount.Grant exact) {
        if (active == null || active.account != exact) return;
        stop();
        OriginalMainSession session = active.session;
        // Revoke a live transport immediately even if the engine's original stop takes longer.
        if (active.ready && session != null)
            new Thread(session::revokeAccountModel, "dsh-next-account-revoke").start();
    }

    static synchronized NextWorkspaceDiagnostic diagnostic(Context app) throws Exception {
        if (active==null || active.app!=app || !active.ready || active.stopping || active.launch==null)
            throw new IOException("NEXT_DIAGNOSTIC_REQUIRES_READY");
        active.verifyReady(active.launch.engine,active.session.ownedTransport());
        return new NextWorkspaceDiagnostic(app,active.launch,active.session);
    }

    static final class ProviderApproval {
        private final Generation generation;
        private ProviderApproval(Generation generation) { this.generation=generation; }
        String workspace() { return generation.label; }

        void grant(NextModelEndpoint endpoint, String key, boolean systemProxy) throws Exception {
            synchronized(NextLocalEngine.class) {
                if (liveProviderOwner(generation.app)!=generation || key==null ||
                        !key.matches("[!-~]{1,8192}") || key.startsWith("dsh-host-") ||
                        key.equals("dsh-next-provider") ||
                        (generation.account!=null && key.equals(generation.account.currentToken())))
                    throw new IOException("MODEL_PROVIDER_SCOPE");
                generation.session.ownedTransport().authorizeProvider(generation.launch.plan,endpoint,()->{
                    // Stop closes the transport immediately. Checking the exact account also
                    // covers the interval between platform invalidation and child disposal.
                    if (generation.stopping || (generation.account!=null &&
                            NextPlatformAccount.selected(generation.app)!=generation.account))
                        throw new IOException("MODEL_PROVIDER_SCOPE");
                    return key;
                },systemProxy);
            }
        }
    }

    static synchronized ProviderApproval providerApproval(Context context) throws Exception {
        return new ProviderApproval(liveProviderOwner(requireHost(context)));
    }

    private static Generation liveProviderOwner(Context app) throws Exception {
        if (active==null || active.app!=app || !active.ready || active.stopping || active.launch==null)
            throw new IOException("MODEL_PROVIDER_SCOPE");
        if (active.account!=null) active.account.currentToken();
        active.verifyReady(active.launch.engine,active.session.ownedTransport());
        return active;
    }

    private static final class Generation {
        OriginalAndroidWebLaunch launch;
        final Context app;
        final boolean guest;
        final NextPlatformAccount.Grant account;
        final String label;
        volatile boolean stopping;
        volatile OriginalMainSession session;
        boolean ready;
        boolean retirementPending;

        Generation(Context app, boolean guest, NextPlatformAccount.Grant account) {
            this.app = app;
            this.guest = guest;
            this.account = account;
            label = guest ? "临时访客工作区" : account != null ? "账户工作区" : "本地工作区";
        }

        void run() {
            String terminal = label + "已停止";
            try (Workspace workspace = openWorkspace(app, guest, account)) {
                if (stopping) return;
                if (account != null) NextPlatformAccount.verifyForLaunch(account);
                if (stopping) return;
                Object receiver = engine(app);
                if (process(receiver) != null) throw new IOException("NEXT_LOCAL_RECEIVER_BUSY");
                try (OriginalAndroidWebLaunch launch = OriginalAndroidWebLaunch.prepareNext(workspace, receiver);
                     OriginalMainSession bound = new OriginalMainSession(app, receiver, null)) {
                    session = bound;
                    if (stopping) return;
                    ScheduledFuture<?> profileCheck = null;
                    try {
                        if (account != null) bound.authorizeAccountModel(launch, account);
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
                                this.launch = launch;
                                ready = true;
                                status = label + "已就绪";
                            }
                        }
                        if (account != null) {
                            profileCheck = ACCOUNT_CHECKS.scheduleWithFixedDelay(() -> {
                                if (stopping) return;
                                try { NextPlatformAccount.verifyForLaunch(account); }
                                catch (IOException unavailable) { /* Expiry already revokes the exact grant. */ }
                            }, 2, 2, TimeUnit.MINUTES);
                        }
                        while (!stopping && !child.waitFor(250, TimeUnit.MILLISECONDS)) {
                            // Wait for either this generation's explicit stop or its real child exit.
                        }
                        if (!stopping) terminal = label + "的引擎已退出";
                    } finally {
                        if (profileCheck != null) profileCheck.cancel(false);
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
                terminal = label + "操作失败";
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

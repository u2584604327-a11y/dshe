package com.dsh.android.engine;

import android.content.Context;
import android.content.ContextWrapper;
import com.dsh.android.p50.P50OriginalNodeFixedChild;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.Arrays;
import java.util.List;

/** Stages the reviewed original arguments and plugins for one owned workspace. */
final class OriginalAndroidWebLaunch implements AutoCloseable {
    final Object engine;
    final ProcessBuilder original;
    final OriginalWebLaunch plan;
    final boolean nextWorkspace;
    final NextPlatformAccount.Grant nextAccount;
    private final Context application;
    private final Path root;
    private boolean claimed;
    private boolean closed;

    private OriginalAndroidWebLaunch(Object engine, ProcessBuilder original, OriginalWebLaunch plan,
            Context application, Path root, boolean nextWorkspace, NextPlatformAccount.Grant nextAccount) {
        this.engine = engine;
        this.original = original;
        this.plan = plan;
        this.application = application;
        this.root = root;
        this.nextWorkspace = nextWorkspace;
        this.nextAccount = nextAccount;
    }

    static OriginalAndroidWebLaunch prepare(Context host, Integer port, DurableSessionSnapshot approvedStore)
            throws Exception {
        if (!"com.dsh.p51.networkprobe".equals(host.getPackageName()) || android.os.Process.isIsolated()) {
            throw new SecurityException("MAIN_LAUNCH_TEST_OWNER_REQUIRED");
        }
        Context application = host.getApplicationContext();
        if (application == null) throw new SecurityException("MAIN_LAUNCH_TEST_OWNER_REQUIRED");
        return prepareOwned(host, application, port, approvedStore, null, null);
    }

    static OriginalAndroidWebLaunch prepareNext(NextLocalEngine.Workspace workspace, Object receiver)
            throws Exception {
        Context app = workspace.application;
        if (receiver != NextLocalEngine.engine(app)) throw new IOException("NEXT_LOCAL_RECEIVER");
        return prepareOwned(app, app, workspace.port, workspace.snapshot, receiver, workspace.account);
    }

    private static OriginalAndroidWebLaunch prepareOwned(Context host, Context application, Integer port,
            DurableSessionSnapshot approvedStore, Object receiver, NextPlatformAccount.Grant account) throws Exception {
        Path root = Files.createTempDirectory(host.getCacheDir().toPath(), "original-launch-");
        Path home = root.resolve("home"), dshHome = home.resolve(".dsh");
        Path patch = dshHome.resolve(OriginalWebLaunch.WORKSPACE_PATCH);
        OriginalClientPlugin.Kind mobileKind = OriginalClientPlugin.Kind.MOBILE;
        OriginalClientPlugin.Kind browserKind = OriginalClientPlugin.Kind.BROWSER;
        Path mobilePatch = dshHome.resolve(mobileKind.patch), mobileEntry = dshHome.resolve(mobileKind.entry);
        Path browserPatch = dshHome.resolve(browserKind.patch), browserEntry = dshHome.resolve(browserKind.entry);
        Path workspace = root.resolve("workspace");
        try {
            Files.createDirectories(dshHome);
            Files.createDirectory(workspace);
            OriginalClientPlugin mobile, browser;
            try (OriginalRuntimeSource source = OriginalRuntimeSource.open(host)) {
                mobile = source.clientPlugin(mobileKind);
                browser = source.clientPlugin(browserKind);
            }
            stagePlugin(mobile, mobileEntry);
            stagePlugin(browser, browserEntry);
            Context owner = new ContextWrapper(host) {
                @Override public File getFilesDir() { return root.toFile(); }
                @Override public Context getApplicationContext() { return this; }
            };
            Class<?> type = Class.forName("com.dsh.android.EngineManager", true, host.getClassLoader());
            Constructor<?> constructor = type.getDeclaredConstructor(Context.class);
            constructor.setAccessible(true);
            Object generator = constructor.newInstance(owner);
            byte[] mobilePatchBytes = generatePatch(type, generator, "writeMobileUiPatch", mobilePatch);
            byte[] browserPatchBytes = generatePatch(type, generator, "writeBrowserPanePatch", browserPatch);
            byte[] workspacePatchBytes = generatePatch(type, generator, "writeWorkspacePatch", patch);
            File node = root.resolve("termux/usr/bin/node").toFile();
            File entry = root.resolve("engine").resolve(OriginalWebLaunch.ENTRY).toFile();
            if (receiver != null) {
                node = P50OriginalNodeFixedChild.verifiedInstallerNode(new File(application.getApplicationInfo().nativeLibraryDir));
                try (InputStream input = application.getAssets().open("next-original-entry.js")) {
                    byte[] bytes = OriginalClientPlugin.readBounded(input, 11772);
                    if (bytes.length != 11772 || !"80112efe368efb1a39720c7ada0af00442e5131fb2744edaaff8a3e8bb499e6f"
                            .equals(OriginalClientPlugin.sha(bytes, bytes.length))) throw new IOException("NEXT_ENGINE_ENTRY");
                    Files.createDirectories(entry.toPath().getParent());
                    Files.write(entry.toPath(), bytes, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
                }
            }
            Method buildEngineArgs = type.getDeclaredMethod("buildEngineArgs", File.class, File.class,
                    String.class, List.class, Integer.class);
            buildEngineArgs.setAccessible(true);
            @SuppressWarnings("unchecked")
            List<String> argv = (List<String>) buildEngineArgs.invoke(generator, node, entry, "web",
                    Arrays.asList(mobilePatch.toFile(), browserPatch.toFile(), patch.toFile()), port);
            ProcessBuilder original = new ProcessBuilder(argv).directory(workspace.toFile()).redirectErrorStream(true);
            OriginalWebLaunch plan = OriginalWebLaunch.capture(original, node, entry, workspace.toFile(),
                    patch.toFile(), workspacePatchBytes, mobilePatch.toFile(), mobilePatchBytes, mobile,
                    browserPatch.toFile(), browserPatchBytes, browser);
            plan.bindStore(approvedStore);
            return new OriginalAndroidWebLaunch(receiver == null ? generator : receiver, original, plan,
                    application, root, receiver != null, account);
        } catch (Exception | LinkageError failure) {
            try { removeLayout(root); } catch (IOException cleanup) { failure.addSuppressed(cleanup); }
            throw failure;
        }
    }

    synchronized void claimFor(Context application) throws IOException {
        if (claimed || closed || this.application != application) {
            throw new IOException("MAIN_CHILD_CLAIM_DENIED");
        }
        plan.requireSame(original);
        plan.requireStore();
        claimed = true;
    }

    synchronized void requireClaim(Context application) throws IOException {
        if (!claimed || closed || this.application != application) {
            throw new IOException("MAIN_CHILD_CLAIM_DENIED");
        }
        plan.requireSame(original);
        plan.requireStore();
    }

    synchronized boolean unclaimedBy(Context application) {
        return this.application == application && !claimed && !closed;
    }

    @Override public void close() throws IOException {
        synchronized (this) {
            closed = true;
        }
        try {
            plan.closeStore();
        } finally {
            removeLayout(root);
        }
    }

    private static void removeLayout(Path root) throws IOException {
        Path home = root.resolve("home"), dshHome = home.resolve(".dsh");
        for (OriginalClientPlugin.Kind kind : OriginalClientPlugin.Kind.values()) {
            clearPlugin(dshHome.resolve(kind.entry));
            Files.deleteIfExists(dshHome.resolve(kind.patch));
        }
        Path entry = root.resolve("engine").resolve(OriginalWebLaunch.ENTRY);
        for (Path path = entry; !path.equals(root); path = path.getParent()) Files.deleteIfExists(path);
        for (Path path : new Path[]{dshHome.resolve(OriginalWebLaunch.WORKSPACE_PATCH),
                root.resolve("workspace"), dshHome, home, root}) {
            Files.deleteIfExists(path);
        }
    }

    private static void stagePlugin(OriginalClientPlugin plugin, Path entry) throws IOException {
        // The signed patch generator requires a regular entry in this private layout.
        Files.createDirectories(entry.getParent());
        Files.write(entry, plugin.entryBytes(), StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
    }

    private static void clearPlugin(Path entry) throws IOException {
        Path lib = entry.getParent();
        for (Path path : new Path[]{entry, lib, lib.getParent(), lib.getParent().getParent()}) {
            Files.deleteIfExists(path);
        }
    }

    private static byte[] generatePatch(Class<?> type, Object engine, String method, Path patch) throws Exception {
        Method write = type.getDeclaredMethod(method);
        write.setAccessible(true);
        if (!patch.toFile().equals(write.invoke(engine)) || !Files.isRegularFile(patch, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("MAIN_LAUNCH_TEST_PATCH_REQUIRED");
        }
        try (InputStream input = Files.newInputStream(patch, LinkOption.NOFOLLOW_LINKS)) {
            return OriginalClientPlugin.readBounded(input, OriginalWebLaunch.MAX_PATCH_BYTES);
        }
    }
}

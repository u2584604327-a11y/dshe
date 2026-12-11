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
    private ActiveEnvironment active;
    private boolean borrowedLayout;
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
            if (receiver != null) {
                original.environment().clear();
                original.environment().putAll(P50OriginalNodeFixedChild.expectedNextEnvironment(application));
            }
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

    synchronized OriginalAndroidWebLaunch probe(ActiveWebProfile profile) throws Exception {
        requireActive();
        File node=P50OriginalNodeFixedChild.verifiedInstallerNode(new File(application.getApplicationInfo().nativeLibraryDir));
        File entry=root.resolve("engine").resolve(OriginalWebLaunch.ENTRY).toFile();
        byte[] bytes=readPrivate(entry,11772);
        if(bytes.length!=11772 || !"80112efe368efb1a39720c7ada0af00442e5131fb2744edaaff8a3e8bb499e6f"
                .equals(OriginalClientPlugin.sha(bytes,bytes.length)))throw new IOException("NEXT_PROBE_ENTRY");
        List<File> overlays=active.overlays;
        Method args=engine.getClass().getDeclaredMethod("buildEngineArgs", File.class,File.class,String.class,List.class,Integer.class);
        args.setAccessible(true);
        @SuppressWarnings("unchecked")
        List<String> argv=(List<String>)args.invoke(engine,node,entry,"web",overlays,0);
        ProcessBuilder builder=new ProcessBuilder(argv).directory(original.directory()).redirectErrorStream(true);
        builder.environment().clear();builder.environment().putAll(active.env);
        OriginalWebLaunch copy=OriginalWebLaunch.capture(builder,node,entry,original.directory(),
                overlays.get(2),readPrivate(overlays.get(2), OriginalWebLaunch.MAX_PATCH_BYTES),
                overlays.get(0),readPrivate(overlays.get(0), OriginalWebLaunch.MAX_PATCH_BYTES),plan.mobile,
                overlays.get(1),readPrivate(overlays.get(1), OriginalWebLaunch.MAX_PATCH_BYTES),plan.browser);
        DurableSessionSnapshot disposable=profile.temporaryStore();
        try { copy.bindProbeStore(disposable); }
        catch(IOException | RuntimeException failure){ disposable.close();throw failure; }
        OriginalAndroidWebLaunch launch=new OriginalAndroidWebLaunch(engine,builder,copy,application,root,true,null);
        launch.borrowedLayout=true;
        return launch;
    }
    private static byte[] readPrivate(File file,int limit)throws IOException{
        if(!Files.isRegularFile(file.toPath(),LinkOption.NOFOLLOW_LINKS))throw new IOException("NEXT_PROBE_LAYOUT");
        try(InputStream input=Files.newInputStream(file.toPath(), LinkOption.NOFOLLOW_LINKS)){
            return OriginalClientPlugin.readBounded(input,limit);
        }
    }
    synchronized void requireActive()throws IOException{
        if(closed||!claimed||!nextWorkspace||active==null||!active.current())throw new IOException("NEXT_DIAGNOSTIC_OWNER");
        plan.requireSame(original);
    }
    boolean probeOnly(){return borrowedLayout;}
    File engineDirectory(){return root.resolve("engine").toFile();}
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

    // The original receiver uses these volatile fields for diagnostics. Bind only
    // after both authenticated HTTP and the exact worker launch environment match.
    synchronized void bindEnvironment(byte[] digest) throws IOException {
        if (borrowedLayout || !nextWorkspace || !claimed || closed || active != null || digest == null)
            throw new IOException("NEXT_ACTIVE_OWNER");
        plan.requireSame(original);
        Path home = root.resolve("home/.dsh");
        java.util.List<File> patches = java.util.Collections.unmodifiableList(Arrays.asList(
                home.resolve(OriginalClientPlugin.Kind.MOBILE.patch).toFile(),
                home.resolve(OriginalClientPlugin.Kind.BROWSER.patch).toFile(),
                home.resolve(OriginalWebLaunch.WORKSPACE_PATCH).toFile()));
        try {
            active = new ActiveEnvironment(engine, original.environment(), patches, digest);
        } catch (ReflectiveOperationException e) { throw new IOException("NEXT_ACTIVE_RECEIVER_STATE", e); }
    }

    synchronized void revokeEnvironment() {
        if (active != null) { active.close(); active = null; }
    }

    static final class ActiveEnvironment {
        final Object engine;
        final java.lang.reflect.Field envField, overlaysField;
        final java.util.Map<String,String> env;
        final List<File> overlays;

        ActiveEnvironment(Object engine, java.util.Map<String,String> original, List<File> overlays, byte[] digest)
                throws ReflectiveOperationException, IOException {
            this.engine = engine;
            env = java.util.Collections.unmodifiableMap(new java.util.HashMap<>(original));
            if (digest == null || !java.security.MessageDigest.isEqual(digest, P50OriginalNodeFixedChild.environmentDigest(env)))
                throw new IOException("NEXT_ACTIVE_ENV_MISMATCH");
            this.overlays = java.util.Collections.unmodifiableList(new java.util.ArrayList<>(overlays));
            envField = engine.getClass().getDeclaredField("activeEnv");
            overlaysField = engine.getClass().getDeclaredField("activeOverlays");
            envField.setAccessible(true);
            overlaysField.setAccessible(true);
            synchronized (ActiveEnvironment.class) {
                if (!((java.util.Map<?,?>) envField.get(engine)).isEmpty() ||
                        !((List<?>) overlaysField.get(engine)).isEmpty()) throw new IOException("NEXT_ACTIVE_RECEIVER_BUSY");
                overlaysField.set(engine, this.overlays);
                try { envField.set(engine, env); }
                catch (IllegalAccessException | RuntimeException failure) {
                    overlaysField.set(engine, java.util.Collections.emptyList());
                    throw failure;
                }
            }
        }

        boolean current() throws IOException {
            synchronized (ActiveEnvironment.class) {
                try { return envField.get(engine)==env && overlaysField.get(engine)==overlays; }
                catch(IllegalAccessException failure){ throw new IOException("NEXT_ACTIVE_STATE",failure); }
            }
        }

        void close() {
            synchronized (ActiveEnvironment.class) {
                try {
                    if (envField.get(engine) == env) envField.set(engine, java.util.Collections.emptyMap());
                    if (overlaysField.get(engine) == overlays) overlaysField.set(engine, java.util.Collections.emptyList());
                } catch (IllegalAccessException e) { throw new IllegalStateException("NEXT_ACTIVE_STATE_REVOKE", e); }
            }
        }
    }

    @Override public void close() throws IOException {
        synchronized (this) {
            closed = true;
            revokeEnvironment();
        }
        try {
            plan.closeStore();
        } finally {
            if (!borrowedLayout) removeLayout(root);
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

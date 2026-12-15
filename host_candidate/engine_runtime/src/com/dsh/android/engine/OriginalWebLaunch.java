package com.dsh.android.engine;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Captures the web-launch subset backed by an approved owner and workspace overlay. */
final class OriginalWebLaunch {
    static final String WORKSPACE_PATCH = "workspace.patch.yml";
    static final String ENTRY = "node_modules/@deepseek-ai/dsh/lib/bin.js";
    static final int MAX_PATCH_BYTES = 4096;
    // The fixed output of signed v138 writeWorkspacePatch() before its path line.
    private static final String WORKSPACE_PREFIX_SHA =
            "1c32ae4dd581f4ffcfa4fd4370c55ed3cd0f28984f732f34aebafc67e22c5e27";

    private final List<String> argv;
    private final Map<String, String> environment;
    private final File directory;
    private final Integer port;
    final OriginalClientPlugin mobile, browser;
    private DurableSessionSnapshot store;
    private boolean storeTaken;
    private boolean probeOnly;

    private OriginalWebLaunch(ProcessBuilder original, List<String> argv, Integer port,
            OriginalClientPlugin mobile, OriginalClientPlugin browser) {
        this.argv = argv;
        environment = new HashMap<>(original.environment());
        directory = original.directory();
        this.port = port;
        this.mobile = mobile;
        this.browser = browser;
    }

    /** The caller supplies these paths and the bounded file from the trusted owner's layout. */
    static OriginalWebLaunch capture(ProcessBuilder original, File node, File entry,
            File workspace, File workspacePatch, byte[] patchBytes,
            File mobilePatch, byte[] mobilePatchBytes, OriginalClientPlugin mobile,
            File browserPatch, byte[] browserPatchBytes, OriginalClientPlugin browser) throws IOException {
        require(original != null && node != null && entry != null && workspace != null && workspacePatch != null
                        && mobilePatch != null && mobile != null && mobile.kind == OriginalClientPlugin.Kind.MOBILE
                        && browserPatch != null && browser != null && browser.kind == OriginalClientPlugin.Kind.BROWSER,
                "MAIN_LAUNCH_OWNER_LAYOUT");
        require(workspace.isAbsolute() && workspace.toPath().normalize().equals(workspace.toPath())
                && workspace.getPath().matches("/[A-Za-z0-9._/-]{1,1024}"), "MAIN_LAUNCH_WORKSPACE");
        require(node.isAbsolute() && entry.isAbsolute() && workspacePatch.isAbsolute()
                && WORKSPACE_PATCH.equals(workspacePatch.getName())
                && new File(workspacePatch.getParentFile(), mobile.kind.patch).equals(mobilePatch)
                && new File(workspacePatch.getParentFile(), browser.kind.patch).equals(browserPatch),
                "MAIN_LAUNCH_OWNER_LAYOUT");
        require(workspace.equals(original.directory()) && validPipes(original), "MAIN_LAUNCH_STREAMS");
        List<String> argv = new ArrayList<>(original.command());
        List<String> fixed = Arrays.asList(node.getPath(), entry.getPath(), "--profile", "web",
                "--patch", mobilePatch.getPath(), "--patch", browserPatch.getPath(), "--patch", workspacePatch.getPath());
        int options = fixed.size();
        require((argv.size() == options + 1 || argv.size() == options + 3) && argv.subList(0, options).equals(fixed)
                && "--no-open".equals(argv.get(argv.size() - 1)), "MAIN_LAUNCH_ARGUMENTS");
        Integer port = null;
        if (argv.size() == options + 3) {
            String value = argv.get(options + 1);
            require("--port".equals(argv.get(options)) && value != null
                    && value.matches("0|[1-9][0-9]{0,4}"), "MAIN_LAUNCH_PORT");
            port = Integer.valueOf(value);
            require(port <= 65535, "MAIN_LAUNCH_PORT");
        }
        verifyWorkspacePatch(workspace, patchBytes);
        verifyPluginPatch(mobilePatch.getParentFile(), mobile.kind, mobilePatchBytes);
        verifyPluginPatch(browserPatch.getParentFile(), browser.kind, browserPatchBytes);
        return new OriginalWebLaunch(original, argv, port, mobile, browser);
    }

    private static void verifyPluginPatch(File home, OriginalClientPlugin.Kind kind, byte[] bytes) throws IOException {
        File entry = new File(home, kind.entry);
        require(entry.getPath().matches("/[A-Za-z0-9._/-]{1,1024}")
                && entry.toPath().normalize().equals(entry.toPath()), kind.failure("PATCH_OWNER"));
        verifyPatch(bytes, entry.getPath() + "'\n", kind.patchPrefixSha, "MAIN_" + kind.name());
    }

    private static void verifyWorkspacePatch(File workspace, byte[] bytes) throws IOException {
        verifyPatch(bytes, "    documentsDirectory: '" + workspace.getPath() + "'\n",
                WORKSPACE_PREFIX_SHA, "MAIN_WORKSPACE");
    }

    private static void verifyPatch(byte[] bytes, String tail, String expected, String error) throws IOException {
        byte[] suffix = tail.getBytes(StandardCharsets.UTF_8);
        require(bytes != null && bytes.length <= MAX_PATCH_BYTES && bytes.length > suffix.length,
                error + "_PATCH_SIZE");
        int prefixLength = bytes.length - suffix.length;
        require(Arrays.equals(suffix, Arrays.copyOfRange(bytes, prefixLength, bytes.length)),
                error + "_PATCH_OWNER");
        require(expected.equals(OriginalClientPlugin.sha(bytes, prefixLength)), error + "_PATCH_SOURCE");
    }

    private static boolean validPipes(ProcessBuilder builder) {
        return builder.redirectErrorStream()
                && builder.redirectInput() == ProcessBuilder.Redirect.PIPE
                && builder.redirectOutput() == ProcessBuilder.Redirect.PIPE
                && builder.redirectError() == ProcessBuilder.Redirect.PIPE;
    }

    void requireSame(ProcessBuilder original) throws IOException {
        require(original != null && validPipes(original) && directory.equals(original.directory())
                && argv.equals(original.command()) && environment.equals(original.environment()),
                "MAIN_LAUNCH_CHANGED");
    }

    synchronized void bindStore(DurableSessionSnapshot approved) throws IOException {
        require(!storeTaken && store == null && approved != null, "MAIN_LAUNCH_STORE_REQUIRED");
        approved.bindLaunch(this);
        store = approved;
    }

    synchronized void bindProbeStore(DurableSessionSnapshot projection) throws IOException {
        require(Integer.valueOf(0).equals(port), "NEXT_PROBE_EPHEMERAL_PORT");
        bindStore(projection);
        probeOnly = true;
    }

    synchronized boolean probeOnly() { return probeOnly; }

    synchronized void requireStore() throws IOException {
        require(store != null && !storeTaken, "MAIN_LAUNCH_STORE_UNAVAILABLE");
        store.requireLaunch(this);
    }

    synchronized DurableSessionSnapshot takeStore() throws IOException {
        requireStore();
        storeTaken = true;
        return store;
    }

    synchronized ActiveWebProfile activeProfile() throws IOException {
        require(storeTaken && store != null, "NEXT_PROFILE_STORE_REQUIRED");
        store.requireLaunch(this);
        return ActiveWebProfile.read(store.read());
    }

    synchronized void closeStore() throws IOException {
        storeTaken = true;
        if (store != null) store.close();
    }

    Integer port() { return port; }

    private static void require(boolean value, String code) throws IOException {
        if (!value) throw new IOException(code);
    }
}

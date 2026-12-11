package com.dsh.android.engine;

import android.app.Activity;
import android.os.Bundle;
import android.os.Process;
import android.util.Log;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;

/** Disposable app-UID Android Keystore control. It has no production identity or network. */
public final class NextVaultDeviceControl extends Activity {
    private static final String TOKEN = "disposable-keystore-control-grant";
    private static final String SCOPE = String.format("%064x", 139);

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        String mode = getIntent().getStringExtra("mode");
        new Thread(() -> {
            try {
                inspect(mode);
                Log.i("NextVaultControl", "VAULT_MODE=" + mode + " PASS pid=" + Process.myPid());
            } catch (Exception | AssertionError | LinkageError failure) {
                // Only the exception type is needed by CI.
                Log.e("NextVaultControl", "VAULT_MODE=" + mode + " FAIL type=" + failure.getClass().getSimpleName());
            } finally { runOnUiThread(this::finish); }
        }, "next-vault-device-control").start();
    }

    private void verifyCandidateProbe() throws Exception {
        java.io.File dex = new java.io.File(getCodeCacheDir(), "candidate-dex.jar");
        try (java.io.InputStream source = getAssets().open("candidate-dex.jar");
             java.io.FileOutputStream target = new java.io.FileOutputStream(dex)) {
            if (!dex.setReadOnly()) throw new java.io.IOException("candidate_mode");
            byte[] buffer = new byte[65536];
            int n;
            while ((n = source.read(buffer)) != -1) target.write(buffer, 0, n);
        }
        try {
            ClassLoader loader = new dalvik.system.PathClassLoader(dex.getPath(), getClassLoader().getParent());
            Class<?> manager = loader.loadClass("com.dsh.android.EngineManager");
            java.lang.reflect.Constructor<?> constructor = manager.getDeclaredConstructor(android.content.Context.class);
            constructor.setAccessible(true);
            Object receiver = constructor.newInstance(getApplicationContext());
            Object result = manager.getMethod("probeBootForBridge$app_systemRelease", String.class, java.util.List.class)
                    .invoke(receiver, "web", null);
            if (result != null) throw new AssertionError("unleased_empty_workspace");
            Class<?> bridge = loader.loadClass("com.dsh.android.p40.P40ProcessBridge");
            try {
                bridge.getMethod("probeOrDeny", ProcessBuilder.class).invoke(null, new ProcessBuilder());
                throw new AssertionError("unleased_process");
            } catch (java.lang.reflect.InvocationTargetException denied) {
                Throwable cause = denied.getCause();
                if (!(cause instanceof java.io.IOException) ||
                        !"P47_ISOLATED_SUPERVISOR_UNAVAILABLE_NO_HOST_FALLBACK".equals(cause.getMessage())) throw denied;
            }
        } finally { Files.delete(dex.toPath()); }
    }

    private void inspect(String mode) throws Exception {
        Path root = getNoBackupFilesDir().toPath();
        Path encrypted = root.resolve("next-platform-grant-v1");
        Path copy = root.resolve("expired-test-copy");
        switch (mode) {
            case "candidate_probe":
                verifyCandidateProbe();
                break;
            case "save":
                NextAccountVault.save(this, new NextGrantEnvelope.Record(SCOPE, TOKEN));
                if (new String(Files.readAllBytes(encrypted), StandardCharsets.US_ASCII).contains(TOKEN))
                    throw new AssertionError("plaintext");
                Files.copy(encrypted, copy, StandardCopyOption.REPLACE_EXISTING);
                break;
            case "cold":
            case "rebooted":
                NextGrantEnvelope.Record record = NextAccountVault.read(this);
                if (record == null || !SCOPE.equals(record.scope) || !TOKEN.equals(record.token))
                    throw new AssertionError("restore");
                break;
            case "erase":
                if (!NextAccountVault.erase(this) || NextAccountVault.read(this) != null)
                    throw new AssertionError("erase");
                // Verify that even a retained encrypted copy cannot resurrect a logged-out grant.
                Files.copy(copy, encrypted, StandardCopyOption.REPLACE_EXISTING);
                try {
                    NextAccountVault.read(this);
                    throw new AssertionError("old_key");
                } catch (NextAccountVault.Invalid expected) {
                    Files.deleteIfExists(copy);
                    Files.deleteIfExists(encrypted);
                }
                break;
            case "empty":
                if (NextAccountVault.read(this) != null) throw new AssertionError("signed_out");
                break;
            default:
                throw new AssertionError("mode");
        }
    }
}

package com.dsh.android.engine;

import android.app.Activity;
import android.content.Context;
import android.os.Build;
import android.os.Bundle;
import android.util.Log;

import java.io.IOException;
import java.lang.reflect.Constructor;
import java.nio.file.Path;

/** Disposable Android 35 binding check without runtime assets or private user data. */
public final class OriginalMainBindingProbe extends Activity {
    private static final String TAG = "DshMainBinding";

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        new Thread(this::verify, "dsh-emulator-main-binding").start();
    }

    private void verify() {
        try {
            if (Build.VERSION.SDK_INT != 35 || !Build.SUPPORTED_ABIS[0].equals("x86_64")
                    || !OriginalRuntimeSource.TEST_PACKAGE.equals(getPackageName())) {
                throw new IOException("EMULATOR_SCOPE");
            }
            Class<?> type = Class.forName("com.dsh.android.EngineManager", false, getClassLoader());
            Constructor<?> constructor = type.getDeclaredConstructor(Context.class);
            constructor.setAccessible(true);
            Object engine = constructor.newInstance(getApplicationContext());
            try (OriginalMainSession unexpected = new OriginalMainSession(this, new Object(), null)) {
                throw new IOException("FOREIGN_RECEIVER_ACCEPTED");
            } catch (IOException denied) {
                if (!"MAIN_OWNER_ENGINE_RECEIVER".equals(denied.getMessage())) throw denied;
            }
            Log.i(TAG, "ORIGINAL_HOST_FOREIGN_ENGINE_RECEIVER=DENY");
            try (OriginalMainSession session = new OriginalMainSession(this, engine, null)) {
                Constructor<OriginalAndroidWebLaunch> launchConstructor = OriginalAndroidWebLaunch.class
                        .getDeclaredConstructor(Object.class, ProcessBuilder.class, OriginalWebLaunch.class,
                                Context.class, Path.class);
                launchConstructor.setAccessible(true);
                // Match this real TEST host and receiver without launching or opening a store.
                OriginalAndroidWebLaunch launch = launchConstructor.newInstance(engine, null, null, getApplicationContext(), null);
                try {
                    session.authorizeAccountModel(launch, () -> { throw new IOException("UNAUTHORIZED_CREDENTIAL_ACCESS"); });
                    throw new IOException("TEST_PACKAGE_MODEL_SCOPE_ACCEPTED");
                } catch (IOException denied) {
                    if (!"MODEL_ORIGINAL_LAUNCH_REQUIRED".equals(denied.getMessage())) throw denied;
                }
                Log.i(TAG, "ORIGINAL_HOST_TEST_PACKAGE_MODEL_SCOPE=DENY");
                session.bind();
                session.awaitUnclaimedBinding();
                try {
                    session.awaitChild(null);
                    throw new IOException("UNOWNED_CHILD_ACCEPTED");
                } catch (IOException denied) {
                    if (!"MAIN_CHILD_CLAIM_DENIED".equals(denied.getMessage())) throw denied;
                }
                session.awaitUnclaimedBinding();
            }
            Log.i(TAG, "ORIGINAL_HOST_PRIVATE_BIND_NO_UNOWNED_CHILD=PASS_EMULATOR");
        } catch (Exception | LinkageError failed) {
            String code = failed.getMessage();
            if (!(failed instanceof IOException) || code == null || !code.matches("[A-Z0-9_]{1,64}")) {
                code = "UNCLASSIFIED";
            }
            Log.i(TAG, "ORIGINAL_HOST_BINDING_PROBE=FAIL_" + code);
        } finally {
            runOnUiThread(this::finish);
        }
    }
}

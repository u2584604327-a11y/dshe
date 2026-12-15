package com.dsh.android.engine;

import android.content.Context;
import android.os.Process;
import android.os.UserManager;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;

import javax.crypto.AEADBadTagException;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import java.io.DataInputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.util.Arrays;

/** Host-only durable grant. Android's per-app Keystore key never leaves the device. */
final class NextAccountVault {
    private static final String ALIAS = "dsh-" + WorkspaceBuild.PRIVATE_PREFIX + "-platform-grant-v1";
    private static final String STORE = "AndroidKeyStore";

    static final class Invalid extends IOException {
        Invalid() { super("NEXT_ACCOUNT_VAULT_INVALID"); }
    }

    static NextGrantEnvelope.Record read(Context app) throws IOException {
        Path location = location(app);
        byte[] encoded;
        try (DataInputStream input = new DataInputStream(Files.newInputStream(location, LinkOption.NOFOLLOW_LINKS))) {
            encoded = new byte[NextGrantEnvelope.MAX_BYTES + 1];
            int filled = 0;
            for (int count; filled < encoded.length &&
                    (count = input.read(encoded, filled, encoded.length - filled)) != -1; ) filled += count;
            if (filled == 0 || filled > NextGrantEnvelope.MAX_BYTES) throw new Invalid();
            encoded = Arrays.copyOf(encoded, filled);
        } catch (NoSuchFileException absent) {
            return null;
        }
        try {
            SecretKey key = (SecretKey) keys().getKey(ALIAS, null);
            if (key == null) throw new Invalid();
            try { return NextGrantEnvelope.open(key, serial(app), encoded); }
            catch (AEADBadTagException | IOException rejected) { throw new Invalid(); }
        } catch (GeneralSecurityException unavailable) {
            throw new IOException("NEXT_ACCOUNT_VAULT_UNAVAILABLE");
        }
    }

    static void save(Context app, NextGrantEnvelope.Record grant) throws IOException {
        byte[] encoded;
        try {
            SecretKey key = (SecretKey) keys().getKey(ALIAS, null);
            if (key == null) {
                KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, STORE);
                generator.init(new KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT |
                        KeyProperties.PURPOSE_DECRYPT).setKeySize(256).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build());
                key = generator.generateKey();
            }
            encoded = NextGrantEnvelope.seal(key, serial(app), grant);
        } catch (GeneralSecurityException unavailable) {
            throw new IOException("NEXT_ACCOUNT_VAULT_UNAVAILABLE");
        }
        Path target = location(app);
        Path pending = Files.createTempFile(target.getParent(), ".next-grant-", ".tmp",
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        try {
            try (FileChannel channel = FileChannel.open(pending, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS)) {
                ByteBuffer bytes = ByteBuffer.wrap(encoded);
                while (bytes.hasRemaining()) channel.write(bytes);
                channel.force(true);
            }
            Files.move(pending, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            try { syncDirectory(target.getParent()); }
            catch (IOException uncertain) {
                // An unacknowledged grant must not become a restorable login after restart.
                erase(app);
                throw uncertain;
            }
        } finally { Files.deleteIfExists(pending); }
    }

    static boolean erase(Context app) {
        // Either barrier is sufficient. A destroyed key cannot decrypt an old
        // file, and a synced unlink leaves no record for a retained key.
        boolean destroyed = false, removed = false;
        try {
            KeyStore store = keys();
            store.deleteEntry(ALIAS);
            destroyed = !store.containsAlias(ALIAS);
        } catch (GeneralSecurityException | IOException | RuntimeException unavailable) { /* Try the file barrier. */ }
        try {
            Path target = location(app);
            Files.deleteIfExists(target);
            syncDirectory(target.getParent());
            removed = true;
        } catch (IOException | RuntimeException unavailable) { /* Key removal is independent. */ }
        return destroyed || removed;
    }

    private static KeyStore keys() throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance(STORE);
        store.load(null);
        return store;
    }

    private static Path location(Context app) throws IOException {
        return app.getNoBackupFilesDir().toPath().toRealPath().resolve(WorkspaceBuild.PRIVATE_PREFIX + "-platform-grant-v1");
    }

    private static long serial(Context app) throws IOException {
        UserManager users = app.getSystemService(UserManager.class);
        long serial = users == null || !users.isUserUnlocked() ? -1 :
                users.getSerialNumberForUser(Process.myUserHandle());
        if (serial < 0) throw new IOException("NEXT_ACCOUNT_VAULT_USER");
        return serial;
    }

    private static void syncDirectory(Path directory) throws IOException {
        try (FileChannel channel = FileChannel.open(directory, StandardOpenOption.READ)) { channel.force(true); }
    }
}

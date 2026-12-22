package com.it_nomads.fluttersecurestorage;

import android.content.Context;
import android.content.SharedPreferences;
import android.util.Base64;
import android.util.Log;

import androidx.annotation.Nullable;

import com.it_nomads.fluttersecurestorage.ciphers.KeyCipherAlgorithm;
import com.it_nomads.fluttersecurestorage.ciphers.StorageCipher;
import com.it_nomads.fluttersecurestorage.ciphers.StorageCipherFactory;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Re-encrypts a data file from the saved to the configured algorithm.
 *
 * <p>All values change in one commit, together with a journal entry that names the new
 * algorithms. The algorithm markers live in another file, so a crash can come between the two:
 * a journal entry found later means the data is already converted and only the markers are not.
 *
 * <p>The markers apply to the whole file, so entries of other key prefixes are converted too.
 */
final class StoreMigration {

    private static final String TAG = "FlutterSecureStorage";
    private static final String JOURNAL_KEY = "FlutterSecureStorageMigratedTo";

    /** A data file's values, decrypted. */
    static final class Contents {
        final Map<String, String> values = new HashMap<>();
        /** This store's entries that the saved key can't decrypt. */
        final List<String> damagedKeys = new ArrayList<>();
        Exception firstError;
    }

    private final Context context;
    private final FlutterSecureStorageConfig config;
    private final SharedPreferences data;
    private final NamespacedConfigSource configSource;
    private final StorageCipherFactory factory;

    StoreMigration(Context context, FlutterSecureStorageConfig config, SharedPreferences data,
                   NamespacedConfigSource configSource, StorageCipherFactory factory) {
        this.context = context;
        this.config = config;
        this.data = data;
        this.configSource = configSource;
        this.factory = factory;
    }

    // ---- Which algorithms the data uses ----

    /** The saved algorithm markers {key, storage}; either is null if it was never written. */
    static String[] savedAlgorithms(SharedPreferences data, NamespacedConfigSource configSource) {
        String journal = data.getString(JOURNAL_KEY, null);
        if (journal != null) {
            return journal.split("\\|", 2);
        }
        return new String[] {
                StorageCipherFactory.readSavedKeyAlgorithm(configSource),
                StorageCipherFactory.readSavedStorageAlgorithm(configSource)};
    }

    /** The key algorithm the data uses, or null if there is no (known) marker. */
    @Nullable
    static KeyCipherAlgorithm savedKeyAlgorithm(SharedPreferences data, NamespacedConfigSource configSource) {
        return parse(savedAlgorithms(data, configSource)[0]);
    }

    @Nullable
    static KeyCipherAlgorithm parse(@Nullable String name) {
        try {
            return name == null ? null : KeyCipherAlgorithm.fromString(name);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    /** Completes a migration that was interrupted after the data was converted. */
    static void finishInterrupted(SharedPreferences data, NamespacedConfigSource configSource) throws Exception {
        if (!data.contains(JOURNAL_KEY)) {
            return;
        }
        String[] algorithms = savedAlgorithms(data, configSource);
        SharedPreferences.Editor markers = configSource.edit();
        StorageCipherFactory.storeAlgorithms(markers, algorithms[0], algorithms[1]);
        commit(markers);
        commit(data.edit().remove(JOURNAL_KEY));
    }

    // ---- Migrating ----

    /** Whether the file holds anything that needs converting, for any key prefix. */
    static boolean hasEntries(SharedPreferences data) {
        for (Map.Entry<String, ?> entry : data.getAll().entrySet()) {
            if (isEntry(entry)) {
                return true;
            }
        }
        return false;
    }

    private static boolean isEntry(Map.Entry<String, ?> entry) {
        String key = entry.getKey();
        return entry.getValue() instanceof String
                && !key.equals(JOURNAL_KEY)
                && !key.equals(LegacyEncryptedPrefsMigration.KEY_KEYSET_ALIAS)
                && !key.equals(LegacyEncryptedPrefsMigration.VALUE_KEYSET_ALIAS);
    }

    /** Decrypts the file in memory. Changes nothing. */
    Contents decrypt(StorageCipher savedCipher) {
        Contents contents = new Contents();
        Map<String, ?> all = data.getAll();
        boolean hasBackup = MigrationBackup.hasBackup(configSource, config);

        Set<String> keys = new LinkedHashSet<>();
        for (Map.Entry<String, ?> entry : all.entrySet()) {
            if (isEntry(entry)) {
                keys.add(hasBackup ? withoutBackupSuffix(entry.getKey()) : entry.getKey());
            }
        }
        for (String key : keys) {
            // The backup of an interrupted older migration can be out of date, so it only
            // counts when the entry itself is missing or already under another key.
            Object[] candidates = {all.get(key), hasBackup ? all.get(key + MigrationBackup.BACKUP_SUFFIX) : null};
            Exception error = null;
            for (Object candidate : candidates) {
                if (!(candidate instanceof String) || contents.values.containsKey(key)) {
                    continue;
                }
                try {
                    contents.values.put(key, decode(savedCipher, (String) candidate));
                } catch (Exception e) {
                    error = error == null ? e : error;
                }
            }
            if (!contents.values.containsKey(key) && key.startsWith(config.getSharedPreferencesKeyPrefix() + "_")) {
                contents.damagedKeys.add(key);
                contents.firstError = contents.firstError == null ? error : contents.firstError;
            }
        }
        return contents;
    }

    /** Replaces the values with ones encrypted by {@code cipher}, all or nothing. */
    void write(Contents contents, StorageCipher cipher) throws Exception {
        SharedPreferences.Editor editor = data.edit();
        SharedPreferences.Editor undo = data.edit().remove(JOURNAL_KEY);
        for (Map.Entry<String, String> entry : contents.values.entrySet()) {
            String encoded = encode(cipher, entry.getValue());
            if (!entry.getValue().equals(decode(cipher, encoded))) {
                throw new Exception("Migration stopped, nothing was changed: a re-encrypted value did not verify");
            }
            editor.putString(entry.getKey(), encoded);
            undo.putString(entry.getKey(), data.getString(entry.getKey(), null));
        }
        for (String key : contents.damagedKeys) {
            editor.remove(key);
            undo.putString(key, data.getString(key, null));
        }
        editor.putString(JOURNAL_KEY,
                factory.getCurrentKeyAlgorithm().name() + "|" + factory.getCurrentStorageAlgorithm().name());
        try {
            commit(editor);
        } catch (Exception e) {
            // A failed commit still changes the values in memory.
            undo.apply();
            throw e;
        }
    }

    /** Switches the markers over and removes what only the old algorithm needed. */
    void finish() throws Exception {
        finishInterrupted(data, configSource);
        deleteBackup();
        // Without a storageNamespace other stores can still be using the old key.
        if (config.hasStorageNamespace()) {
            StorageCipherFactory.deleteKeyMaterial(context, config, factory.getSavedKeyAlgorithm());
        }
    }

    // ---- Backups left by an interrupted migration of an older version ----

    /** Puts back the wrapped keys that the older migration had moved to their backup names. */
    void restoreBackedUpKeys() throws Exception {
        if (!MigrationBackup.hasBackup(configSource, config)) {
            return;
        }
        SharedPreferences keys = keyPrefs();
        SharedPreferences.Editor editor = keys.edit();
        for (Map.Entry<String, ?> entry : keys.getAll().entrySet()) {
            String original = withoutBackupSuffix(entry.getKey());
            if (!original.equals(entry.getKey()) && !keys.contains(original) && entry.getValue() instanceof String) {
                editor.putString(original, (String) entry.getValue());
            }
        }
        commit(editor);
    }

    /** Cleans up a backup when there is nothing left to migrate. */
    void settleBackup() throws Exception {
        if (MigrationBackup.hasBackup(configSource, config)) {
            SharedPreferences.Editor restored = data.edit();
            boolean hasOriginals = false;
            for (Map.Entry<String, ?> entry : data.getAll().entrySet()) {
                if (isEntry(entry)) {
                    String original = withoutBackupSuffix(entry.getKey());
                    hasOriginals |= original.equals(entry.getKey());
                    restored.putString(original, (String) entry.getValue());
                }
            }
            if (!hasOriginals) {
                commit(restored);
            }
        }
        deleteBackup();
    }

    private void deleteBackup() {
        if (MigrationBackup.getBackupStatus(configSource, config) != null) {
            MigrationBackup.deleteBackup(data, keyPrefs(), configSource, config, "");
        }
    }

    private SharedPreferences keyPrefs() {
        return context.getSharedPreferences(config.getEffectiveKeyStoragePrefsName(), Context.MODE_PRIVATE);
    }

    private static String withoutBackupSuffix(String key) {
        return key.endsWith(MigrationBackup.BACKUP_SUFFIX)
                ? key.substring(0, key.length() - MigrationBackup.BACKUP_SUFFIX.length())
                : key;
    }

    // ---- Values ----

    static String encode(StorageCipher cipher, String value) throws Exception {
        return Base64.encodeToString(cipher.encrypt(value.getBytes(StandardCharsets.UTF_8)), 0);
    }

    static String decode(StorageCipher cipher, String value) throws Exception {
        return new String(cipher.decrypt(Base64.decode(value, 0)), StandardCharsets.UTF_8);
    }

    static void commit(SharedPreferences.Editor editor) throws Exception {
        if (!editor.commit()) {
            Log.e(TAG, "SharedPreferences commit failed");
            throw new Exception("Failed to save to disk - storage may be full or unavailable");
        }
    }
}

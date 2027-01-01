package io.github.hamzashewa.enhancedsecurestorage;

import android.content.Context;
import android.content.SharedPreferences;
import android.util.Base64;
import android.util.Log;

import androidx.annotation.Nullable;

import io.github.hamzashewa.enhancedsecurestorage.ciphers.ExistingDataKeys;
import io.github.hamzashewa.enhancedsecurestorage.ciphers.KeyCipherAlgorithm;
import io.github.hamzashewa.enhancedsecurestorage.ciphers.KeyCipherImplementationAES23;
import io.github.hamzashewa.enhancedsecurestorage.ciphers.SafeCommit;
import io.github.hamzashewa.enhancedsecurestorage.ciphers.StorageCipher;
import io.github.hamzashewa.enhancedsecurestorage.ciphers.StorageCipherFactory;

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
        /** Entries whose own value isn't decrypted yet. A backup can still have given them one. */
        final List<String> unreadKeys = new ArrayList<>();
        /** This store's entries that no key can decrypt. Known after {@link #complete}. */
        final List<String> damagedKeys = new ArrayList<>();
        /** Names of the copies that an older migration made, and the entries they belong to. */
        final Map<String, String> backups = new HashMap<>();
        Exception firstError;
    }

    private final Context context;
    private final FlutterSecureStorageConfig config;
    private final SharedPreferences data;
    private final NamespacedConfigSource configSource;
    private final StorageCipherFactory factory;
    // Loaded when first needed.
    private ExistingDataKeys existingKeys;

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
        configSource.commit(markers, "Failed to save the algorithm markers to disk");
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

    /**
     * Whether this is a value of a store like this one. Their names always contain an underscore,
     * after the key prefix. Those of EncryptedSharedPreferences, which are Base64, and the
     * algorithm markers that version 9 kept in this file never do.
     */
    private static boolean isEntry(Map.Entry<String, ?> entry) {
        String key = entry.getKey();
        return entry.getValue() instanceof String
                && key.indexOf('_') >= 0
                && !key.equals(LegacyEncryptedPrefsMigration.KEY_KEYSET_ALIAS)
                && !key.equals(LegacyEncryptedPrefsMigration.VALUE_KEYSET_ALIAS);
    }

    /**
     * Whether a file without saved options looks like a store of version 9 or 10.0, with any key
     * prefix. Files of other plugins hardly ever hold Base64 with exactly these line breaks.
     */
    static boolean looksLikeOldStore(SharedPreferences data) {
        for (Map.Entry<String, ?> entry : data.getAll().entrySet()) {
            if (isEntry(entry) && isEncodedLikeAValue((String) entry.getValue())) {
                return true;
            }
        }
        return false;
    }

    private static boolean isEncodedLikeAValue(String value) {
        try {
            return value.endsWith("\n")
                    && Base64.encodeToString(Base64.decode(value, Base64.DEFAULT), Base64.DEFAULT).equals(value);
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private boolean isOwn(String key) {
        return key.startsWith(config.getSharedPreferencesKeyPrefix() + "_");
    }

    /** Whether the file holds entries of a store with another key prefix. */
    boolean hasForeignEntries() {
        for (Map.Entry<String, ?> entry : data.getAll().entrySet()) {
            if (isEntry(entry) && !isOwn(entry.getKey())) {
                return true;
            }
        }
        return false;
    }

    /** The keys that need no prompt, whatever the markers say. */
    ExistingDataKeys existingKeys() {
        if (existingKeys == null) {
            existingKeys = ExistingDataKeys.load(context, config);
        }
        return existingKeys;
    }

    /** Whether the data has to be converted for the configured algorithm. */
    boolean needsNewKey() throws Exception {
        return factory.requiresReEncryption() && !(factory.savedByVersion9() && usesCurrentKey());
    }

    /**
     * Whether the data already uses the configured key, although the markers name version 9's
     * ciphers or are missing: 11.0 to 11.2 saved none with migrateWithBackup.
     */
    private boolean usesCurrentKey() throws Exception {
        if (factory.getCurrentKeyAlgorithm() == KeyCipherAlgorithm.AES_GCM_NoPadding) {
            return false; // Can't be checked without a prompt.
        }
        ExistingDataKeys current = ExistingDataKeys.loadCurrent(context, config);
        throwIfLossIsUnproven(current);
        boolean isUsed = false;
        for (Map.Entry<String, ?> entry : data.getAll().entrySet()) {
            if (!isEntry(entry)) {
                continue;
            }
            if (decrypts(current, entry.getValue())) {
                isUsed = true;
            } else if (entry.getKey().endsWith(MigrationBackup.BACKUP_SUFFIX)
                    && decrypts(current, data.getAll().get(withoutBackupSuffix(entry.getKey())))) {
                isUsed = true; // An old copy of an entry that was already converted.
            } else if (decrypts(existingKeys(), entry.getValue())) {
                return false;
            }
        }
        return isUsed;
    }

    /**
     * Whether the markers name the wrong kind of key. 11.2 and older changed them before or after
     * converting the data, and could stop in between.
     */
    boolean hasWrongMarkers() {
        boolean isBiometric = factory.getSavedKeyAlgorithm() == KeyCipherAlgorithm.AES_GCM_NoPadding;
        if (!isBiometric && !new KeyCipherImplementationAES23(context, config).hasAppKey()) {
            return false;
        }
        int entries = 0;
        int readable = 0;
        for (Map.Entry<String, ?> entry : data.getAll().entrySet()) {
            if (isEntry(entry) && isOwn(entry.getKey())) {
                entries++;
                readable += decrypts(existingKeys(), entry.getValue()) ? 1 : 0;
            }
        }
        return entries > 0 && (isBiometric
                ? readable == entries
                : readable == 0 && existingKeys().failure() == null);
    }

    static boolean decrypts(StorageCipher cipher, Object value) {
        try {
            decode(cipher, (String) value);
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    /** Encrypts what {@code other} decrypts with {@code cipher} again. Returns the other keys. */
    List<String> recover(List<String> keys, StorageCipher other, StorageCipher cipher,
                         Map<String, String> recovered) throws Exception {
        List<String> rest = new ArrayList<>();
        SharedPreferences.Editor editor = data.edit();
        for (String key : keys) {
            String value;
            try {
                value = decode(other, data.getString(key, null));
            } catch (Exception e) {
                rest.add(key);
                continue;
            }
            editor.putString(key, encode(cipher, value));
            recovered.put(key, value);
        }
        if (rest.size() < keys.size()) {
            commit(editor);
        }
        return rest;
    }

    /** Decrypts the file in memory. Changes nothing. */
    Contents decrypt(StorageCipher savedCipher) {
        Contents contents = new Contents();
        Map<String, ?> all = data.getAll();
        contents.backups.putAll(backups());

        Set<String> keys = new LinkedHashSet<>(contents.backups.values());
        for (Map.Entry<String, ?> entry : all.entrySet()) {
            if (isEntry(entry) && !contents.backups.containsKey(entry.getKey())) {
                keys.add(entry.getKey());
            }
        }
        for (String key : keys) {
            // The backup of an interrupted older migration can be out of date, so it only
            // counts when the entry itself is missing or already under another key.
            if (all.get(key) instanceof String && !decrypt(contents, key, key, savedCipher)) {
                contents.unreadKeys.add(key);
            }
            String backup = key + MigrationBackup.BACKUP_SUFFIX;
            if (!contents.values.containsKey(key) && contents.backups.containsKey(backup)) {
                decrypt(contents, key, backup, savedCipher);
            }
            if (!contents.values.containsKey(key) && !contents.unreadKeys.contains(key)) {
                contents.unreadKeys.add(key);
            }
        }
        return contents;
    }

    private boolean decrypt(Contents contents, String key, String storedKey, StorageCipher savedCipher) {
        String stored = data.getString(storedKey, null);
        try {
            contents.values.put(key, decode(savedCipher, stored));
            return true;
        } catch (Exception e) {
            contents.firstError = contents.firstError == null ? e : contents.firstError;
        }
        try {
            contents.values.put(key, decode(existingKeys(), stored));
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * Reads what is left with the key that the data moves to: an older version could stop after
     * converting the data and before changing the markers. What stays unreadable is damaged.
     */
    void complete(Contents contents, StorageCipher cipher) throws Exception {
        for (String key : contents.unreadKeys) {
            try {
                contents.values.put(key, decode(cipher, data.getString(key, null)));
            } catch (Exception e) {
                if (contents.values.containsKey(key)) {
                    continue;
                }
                throwIfLossIsUnproven(existingKeys());
                if (isOwn(key)) {
                    contents.damagedKeys.add(key);
                }
            }
        }
    }

    /** Data may not be given up while a key that could read it only fails for now. */
    static void throwIfLossIsUnproven(ExistingDataKeys keys) throws Exception {
        if (keys.failure() != null
                && FailureClassifier.classify(keys.failure()) != FailureClassifier.Verdict.KEY_LOST) {
            throw new Exception("An older key of this store can't be used right now, nothing was changed",
                    keys.failure());
        }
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
        for (Map.Entry<String, String> backup : contents.backups.entrySet()) {
            if (contents.values.containsKey(backup.getValue()) || contents.damagedKeys.contains(backup.getValue())) {
                editor.remove(backup.getKey());
                undo.putString(backup.getKey(), data.getString(backup.getKey(), null));
            }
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
        forgetBackup();
        // Without a storageNamespace other stores can still be using the old key.
        if (config.hasStorageNamespace() && factory.requiresReEncryption()) {
            if (factory.savedByVersion9()) {
                StorageCipherFactory.deleteKeyMaterial(context, config, KeyCipherAlgorithm.RSA_ECB_PKCS1Padding);
            }
            if (factory.getCurrentKeyAlgorithm() == KeyCipherAlgorithm.AES_GCM_NoPadding) {
                StorageCipherFactory.deleteKeyMaterial(context, config,
                        KeyCipherAlgorithm.RSA_ECB_OAEPwithSHA_256andMGF1Padding);
            } else if (factory.getSavedKeyAlgorithm() == KeyCipherAlgorithm.AES_GCM_NoPadding) {
                StorageCipherFactory.deleteKeyMaterial(context, config, KeyCipherAlgorithm.AES_GCM_NoPadding);
            }
        }
    }

    // ---- Backups left by an interrupted migration of an older version ----

    static boolean hasBackup(NamespacedConfigSource configSource, FlutterSecureStorageConfig config) {
        String status = MigrationBackup.getBackupStatus(configSource, config);
        return status != null && !status.equals(MigrationBackup.STATUS_DELETED);
    }

    /**
     * The backup copies in the data file, by name, and the entries they belong to. An app can have
     * keys that end like a backup, so a name without its original only counts as a backup in the
     * state that version 10 left behind after deleting all or some of the originals.
     */
    Map<String, String> backups() {
        Map<String, String> backups = new HashMap<>();
        if (!hasBackup(configSource, config)) {
            return backups;
        }
        Map<String, ?> all = data.getAll();
        boolean[] hasOriginals = new boolean[2]; // Of other stores, and of this one.
        for (Map.Entry<String, ?> entry : all.entrySet()) {
            if (isEntry(entry) && withoutBackupSuffix(entry.getKey()).equals(entry.getKey())) {
                hasOriginals[isOwn(entry.getKey()) ? 1 : 0] = true;
            }
        }
        boolean isPartlyMigrated = MigrationBackup.hasMigratedMarkers(
                configSource, config.getSharedPreferencesKeyPrefix() + "_");
        for (Map.Entry<String, ?> entry : all.entrySet()) {
            String original = withoutBackupSuffix(entry.getKey());
            if (isEntry(entry) && !original.equals(entry.getKey())
                    && (all.containsKey(original) || isPartlyMigrated || !hasOriginals[isOwn(original) ? 1 : 0])) {
                backups.put(entry.getKey(), original);
            }
        }
        return backups;
    }

    /** Puts back the wrapped keys that the older migration had moved to their backup names. */
    void restoreBackedUpKeys() throws Exception {
        if (!hasBackup(configSource, config)) {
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
        SafeCommit.commit(keys, editor, "Failed to save key material to disk");
    }

    /** Removes what is left of a backup once the data file holds no copies any more. */
    void forgetBackup() throws Exception {
        if (!hasBackup(configSource, config)) {
            return;
        }
        restoreBackedUpKeys();
        SharedPreferences keys = keyPrefs();
        SharedPreferences.Editor editor = keys.edit();
        for (Map.Entry<String, ?> entry : keys.getAll().entrySet()) {
            String original = withoutBackupSuffix(entry.getKey());
            // Another store in this file can still need a key that was replaced.
            if (!original.equals(entry.getKey())
                    && (config.hasStorageNamespace() || entry.getValue().equals(keys.getAll().get(original)))) {
                editor.remove(entry.getKey());
            }
        }
        SafeCommit.commit(keys, editor, "Failed to delete key material from disk");
        MigrationBackup.deleteMigratedMarkers(configSource, config.getSharedPreferencesKeyPrefix() + "_");
        MigrationBackup.clearBackupStatus(configSource);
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

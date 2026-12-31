package com.it_nomads.fluttersecurestorage;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.SystemClock;
import android.util.Base64;
import android.util.Log;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.google.crypto.tink.Aead;
import com.google.crypto.tink.DeterministicAead;
import com.google.crypto.tink.KeysetHandle;
import com.google.crypto.tink.RegistryConfiguration;
import com.google.crypto.tink.aead.AeadConfig;
import com.google.crypto.tink.daead.DeterministicAeadConfig;
import com.google.crypto.tink.integration.android.AndroidKeysetManager;
import com.it_nomads.fluttersecurestorage.ciphers.KeyLostException;
import com.it_nomads.fluttersecurestorage.ciphers.KeystoreKeys;
import com.it_nomads.fluttersecurestorage.ciphers.StorageCipher;
import com.it_nomads.fluttersecurestorage.ciphers.StorageCipherFactory;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.WeakHashMap;

/**
 * Moves data written by v9 with {@code encryptedSharedPreferences: true} into the current
 * cipher storage.
 * <p>
 * v11 removed the EncryptedSharedPreferences (ESP) backend and expects v10 to have migrated
 * it, but v10.3.2+ can skip that migration (#1293) and an app may go straight from v9 to v11.
 * In both cases the ESP data is still in the data prefs file, under encrypted key names that
 * the key-prefix filter never matches, so reads return null.
 * <p>
 * Like the darwin cross-accessibility fallback (#1269), this only fills gaps: a key that
 * already exists in current storage was written after the upgrade and wins over the legacy
 * value. By default ({@code emptyStoreOnly}) it only runs while current storage is empty,
 * since gap-filling a store the app already uses can bring back keys it has deleted. Finding
 * the store in use is remembered, so emptying it later doesn't bring them back either;
 * {@code fillMissing} opts into that. The legacy entries are removed once copied, so a later
 * deleteAll() can't bring them back.
 * <p>
 * The ESP format is read with Tink directly, one entry at a time, instead of through
 * EncryptedSharedPreferences: its getAll() throws on the first key name it can't decrypt,
 * and after a v11 upgrade the same file also holds current-format entries.
 */
final class LegacyEncryptedPrefsMigration {

    private static final String TAG = "FlutterSecureStorage";

    // Written by v10 after its own ESP migration, but also when it gave up on one. v10 removed the
    // entries it copied, so entries that are still there were not, whatever this flag says.
    static final String MIGRATED_FLAG = "ENCRYPTED_PREFERENCES_MIGRATED";

    // With the key prefix behind it. The app ran on current storage while ESP data was present, or
    // deleted ESP data that could not be read.
    private static final String SUPERSEDED_FLAG = "LegacyEncryptedPrefsSuperseded:";
    private static final String DELETED_FLAG = "LegacyEncryptedPrefsDeleted:";

    static final String KEY_KEYSET_ALIAS = "__androidx_security_crypto_encrypted_prefs_key_keyset__";
    static final String VALUE_KEYSET_ALIAS = "__androidx_security_crypto_encrypted_prefs_value_keyset__";
    static final String MASTER_KEY_ALIAS = "_androidx_security_master_key_";
    private static final String MASTER_KEY_URI = "android-keystore://" + MASTER_KEY_ALIAS;

    // androidx.security.crypto.EncryptedSharedPreferences value encoding.
    private static final int TYPE_STRING = 0;
    private static final String NULL_VALUE = "__NULL__";

    // Files whose ESP data is proven lost, because finding that out takes a while. Per process.
    private static final Map<Context, Set<String>> LOST_FILES = new WeakHashMap<>();

    private LegacyEncryptedPrefsMigration() {}

    /** One ESP entry: its stored (encrypted) pref key and its decrypted string value. */
    static final class LegacyEntry {
        final String storedKey;
        final String value;

        LegacyEntry(String storedKey, String value) {
            this.storedKey = storedKey;
            this.value = value;
        }
    }

    /** What a migration run did, for logging and tests. */
    static final class Result {
        final int migrated;
        final int keptCurrent;

        Result(int migrated, int keptCurrent) {
            this.migrated = migrated;
            this.keptCurrent = keptCurrent;
        }
    }

    /**
     * Runs the migration if it's needed. ESP data that can never be read again is left in place
     * and logged. Any other failure throws: an app that finds its store empty would write to it,
     * and the ESP data would not be copied any more after that.
     */
    static void migrateIfNeeded(@NonNull Context context,
                                @NonNull FlutterSecureStorageConfig config,
                                @NonNull SharedPreferences dataPrefs,
                                @NonNull NamespacedConfigSource configSource,
                                @Nullable StorageCipher cipher) throws Exception {
        if (FlutterSecureStorageConfig.LEGACY_ESP_RECOVERY_OFF.equals(config.getLegacyEncryptedPrefsRecovery())) {
            return;
        }
        if (!hasKeysets(dataPrefs)) {
            if (!configSource.getBoolean(MIGRATED_FLAG, false)) {
                markMigrated(configSource);
            }
            return;
        }
        if (!hasLegacyEntries(dataPrefs)) {
            return;
        }
        if (!isWanted(config, dataPrefs, configSource)) {
            // The app already ran on current storage after the upgrade. Filling gaps could
            // bring back keys it deleted since (logout, disabled biometrics), so the legacy
            // data is left untouched unless the app opts into fillMissing.
            Log.i(TAG, "Legacy EncryptedSharedPreferences data left in place: the app already used current storage");
            return;
        }
        Map<String, LegacyEntry> legacy;
        try {
            legacy = readOwn(context, config, dataPrefs);
        } catch (KeyLostException e) {
            // Everything stays in place, so checkUpgradeStatus() keeps reporting it.
            Log.e(TAG, "Legacy EncryptedSharedPreferences data found, but it can't be decrypted any more", e);
            return;
        }
        if (cipher == null) {
            // Per-operation biometric store: it is only opened without a prompt if isPending()
            // found nothing to copy.
            if (!legacy.isEmpty()) {
                throw new Exception("The data of version 9 could not be read before, try again");
            }
            return;
        }
        Result result = migrate(dataPrefs, configSource, legacy, cipher);
        Log.i(TAG, "Migrated " + result.migrated + " items from legacy EncryptedSharedPreferences ("
                + result.keptCurrent + " already had newer values)");
    }

    /**
     * This store's ESP entries. Throws a {@link KeyLostException} if they can never be read again,
     * and any other exception if that isn't proven.
     */
    private static Map<String, LegacyEntry> readOwn(Context context, FlutterSecureStorageConfig config,
                                                    SharedPreferences dataPrefs) throws Exception {
        String fileName = config.getEffectiveDataPrefsName();
        Set<String> lostFiles;
        synchronized (LOST_FILES) {
            lostFiles = LOST_FILES.computeIfAbsent(context,
                    unused -> Collections.synchronizedSet(new HashSet<>()));
        }
        if (lostFiles.contains(fileName)) {
            throw new KeyLostException("The EncryptedSharedPreferences data can't be decrypted any more");
        }
        try {
            return readPatiently(context, config, dataPrefs, fileName);
        } catch (KeyLostException e) {
            lostFiles.add(fileName);
            throw e;
        }
    }

    private static Map<String, LegacyEntry> readPatiently(Context context, FlutterSecureStorageConfig config,
                                                          SharedPreferences dataPrefs, String fileName) throws Exception {
        Exception failure = null;
        for (int attempt = 0; attempt < 3; attempt++) {
            SystemClock.sleep(KeystoreKeys.RETRY_DELAY_MS * attempt);
            try {
                if (KeystoreKeys.find(MASTER_KEY_ALIAS) == null) {
                    throw new KeyLostException("The master key of EncryptedSharedPreferences is missing");
                }
                return readLegacyEntries(dataPrefs, fileName, config.getSharedPreferencesKeyPrefix(),
                        openKeyDaead(context, fileName), openValueAead(context, fileName));
            } catch (KeyLostException e) {
                throw e;
            } catch (Exception e) {
                failure = e;
            }
        }
        if (KeystoreKeys.aesKeyWorks(MASTER_KEY_ALIAS)) {
            throw new KeyLostException("The keysets of EncryptedSharedPreferences are damaged", failure);
        }
        Exception explained = StorageCipherFactory.explain(failure, false);
        if (FailureClassifier.classify(explained) == FailureClassifier.Verdict.KEY_LOST) {
            throw new KeyLostException("The master key of EncryptedSharedPreferences is damaged", explained);
        }
        throw new Exception("The data of version 9 can't be read right now: " + failure, explained);
    }

    /** Whether opening the store would copy ESP data into it, or fail because it can't do so now. */
    static boolean isPending(@NonNull Context context,
                             @NonNull FlutterSecureStorageConfig config,
                             @NonNull SharedPreferences dataPrefs,
                             @NonNull NamespacedConfigSource configSource) {
        if (!hasKeysets(dataPrefs) || !hasLegacyEntries(dataPrefs) || !isWanted(config, dataPrefs, configSource)) {
            return false;
        }
        try {
            return !readOwn(context, config, dataPrefs).isEmpty();
        } catch (KeyLostException e) {
            return false;
        } catch (Exception e) {
            return true;
        }
    }

    /** How many ESP entries opening the store would copy into it. Read-only. */
    static int countRecoverable(@NonNull Context context,
                                @NonNull FlutterSecureStorageConfig config,
                                @NonNull SharedPreferences dataPrefs,
                                @NonNull NamespacedConfigSource configSource) {
        return isWanted(config, dataPrefs, configSource) ? Math.max(0, countOwn(context, config, dataPrefs)) : 0;
    }

    /** How many ESP entries this store has, or -1 if the ESP data can't be read. Read-only. */
    static int countOwn(@NonNull Context context,
                        @NonNull FlutterSecureStorageConfig config,
                        @NonNull SharedPreferences dataPrefs) {
        if (!hasKeysets(dataPrefs) || !hasLegacyEntries(dataPrefs)) {
            return 0;
        }
        try {
            return readOwn(context, config, dataPrefs).size();
        } catch (Exception e) {
            Log.w(TAG, "Could not read the legacy EncryptedSharedPreferences data", e);
            return -1;
        }
    }

    /**
     * Remembers that the app uses current storage while ESP data is present. That data is old by
     * now, so it must not come back when the store becomes empty: by deleting entries, or by
     * losing its key.
     */
    static void rememberUse(@NonNull FlutterSecureStorageConfig config,
                            @NonNull SharedPreferences dataPrefs,
                            @NonNull NamespacedConfigSource configSource) {
        String flag = SUPERSEDED_FLAG + config.getSharedPreferencesKeyPrefix();
        if (hasKeysets(dataPrefs) && !configSource.getBoolean(flag, false)
                && hasCurrentEntries(dataPrefs, config.getSharedPreferencesKeyPrefix())) {
            configSource.edit().putBoolean(flag, true).commit();
        }
    }

    /** Whether the options and the history of the store allow copying its ESP data. */
    static boolean isWanted(@NonNull FlutterSecureStorageConfig config,
                            @NonNull SharedPreferences dataPrefs,
                            @NonNull NamespacedConfigSource configSource) {
        String keyPrefix = config.getSharedPreferencesKeyPrefix();
        String mode = config.getLegacyEncryptedPrefsRecovery();
        if (FlutterSecureStorageConfig.LEGACY_ESP_RECOVERY_OFF.equals(mode)
                || configSource.getBoolean(DELETED_FLAG + keyPrefix, false)) {
            return false;
        }
        return !FlutterSecureStorageConfig.LEGACY_ESP_RECOVERY_EMPTY_STORE_ONLY.equals(mode)
                || !(configSource.getBoolean(SUPERSEDED_FLAG + keyPrefix, false)
                        || hasCurrentEntries(dataPrefs, keyPrefix));
    }

    /** Whether the file holds anything that looks like an ESP entry, of any key prefix. */
    static boolean hasLegacyEntries(@NonNull SharedPreferences dataPrefs) {
        for (Map.Entry<String, ?> entry : dataPrefs.getAll().entrySet()) {
            if (entry.getValue() instanceof String && looksEncrypted(entry.getKey())) {
                return true;
            }
        }
        return false;
    }

    // Tink starts what it encrypts with the byte 1 and a four byte key id.
    private static boolean looksEncrypted(String key) {
        try {
            byte[] bytes = Base64.decode(key, Base64.DEFAULT);
            return bytes.length > 5 && bytes[0] == 1;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    /**
     * Deletes this store's ESP entry for {@code key}, or all of its ESP entries if that is null.
     * Otherwise a later migration would bring back values the app has deleted. An entry that such
     * a migration can still reach, but that can't be found now, is an error.
     */
    static void deleteEntries(@NonNull Context context,
                              @NonNull FlutterSecureStorageConfig config,
                              @NonNull SharedPreferences dataPrefs,
                              @Nullable String key) throws Exception {
        if (!hasKeysets(dataPrefs) || !hasLegacyEntries(dataPrefs)) {
            return;
        }
        Map<String, LegacyEntry> legacy;
        try {
            legacy = readOwn(context, config, dataPrefs);
        } catch (Exception e) {
            Log.w(TAG, "Could not read the legacy EncryptedSharedPreferences data to delete it", e);
            NamespacedConfigSource configSource =
                    new NamespacedConfigSource(context, config.getEffectiveDataPrefsName());
            if (key == null) { // Never bring it back.
                StoreMigration.commit(configSource.edit()
                        .putBoolean(DELETED_FLAG + config.getSharedPreferencesKeyPrefix(), true));
            } else if (!(e instanceof KeyLostException) && isWanted(config, dataPrefs, configSource)) {
                throw e;
            }
            return;
        }
        deleteEntries(dataPrefs, legacy, key);
    }

    static void deleteEntries(@NonNull SharedPreferences dataPrefs,
                              @NonNull Map<String, LegacyEntry> legacy,
                              @Nullable String key) throws Exception {
        SharedPreferences.Editor editor = dataPrefs.edit();
        for (Map.Entry<String, LegacyEntry> entry : legacy.entrySet()) {
            if (key == null || key.equals(entry.getKey())) {
                editor.remove(entry.getValue().storedKey);
            }
        }
        if (!editor.commit()) {
            throw new Exception("Failed to delete legacy entries from disk");
        }
    }

    /** Whether the data prefs still hold the ESP keysets. */
    static boolean hasKeysets(@NonNull SharedPreferences dataPrefs) {
        return dataPrefs.contains(KEY_KEYSET_ALIAS) || dataPrefs.contains(VALUE_KEYSET_ALIAS);
    }

    /** Whether current storage already holds data under {@code keyPrefix}. */
    static boolean hasCurrentEntries(@NonNull SharedPreferences dataPrefs, @NonNull String keyPrefix) {
        for (String key : dataPrefs.getAll().keySet()) {
            if (key.startsWith(keyPrefix + "_")) {
                return true;
            }
        }
        return false;
    }

    /**
     * Decrypts every ESP string entry whose plain key starts with {@code keyPrefix}, keyed by
     * that plain key. Entries that aren't ESP-encoded (current-format data, markers) are
     * skipped rather than failing the whole read.
     */
    @NonNull
    static Map<String, LegacyEntry> readLegacyEntries(@NonNull SharedPreferences dataPrefs,
                                                      @NonNull String fileName,
                                                      @NonNull String keyPrefix,
                                                      @NonNull DeterministicAead keyDaead,
                                                      @NonNull Aead valueAead) {
        Map<String, LegacyEntry> entries = new HashMap<>();
        byte[] keyAssociatedData = fileName.getBytes(StandardCharsets.UTF_8);

        for (Map.Entry<String, ?> entry : dataPrefs.getAll().entrySet()) {
            String storedKey = entry.getKey();
            if (!(entry.getValue() instanceof String)
                    || KEY_KEYSET_ALIAS.equals(storedKey)
                    || VALUE_KEYSET_ALIAS.equals(storedKey)
                    || storedKey.startsWith(keyPrefix + "_")) {
                continue;
            }

            String plainKey;
            byte[] plainValue;
            try {
                plainKey = new String(keyDaead.decryptDeterministically(
                        Base64.decode(storedKey, Base64.DEFAULT), keyAssociatedData), StandardCharsets.UTF_8);
                plainValue = valueAead.decrypt(
                        Base64.decode((String) entry.getValue(), Base64.DEFAULT),
                        storedKey.getBytes(StandardCharsets.UTF_8));
            } catch (GeneralSecurityException | IllegalArgumentException e) {
                continue; // not an ESP entry
            }

            if (!plainKey.startsWith(keyPrefix + "_")) {
                continue;
            }
            String value = decodeString(plainValue);
            if (value != null) {
                entries.put(plainKey, new LegacyEntry(storedKey, value));
            }
        }
        return entries;
    }

    /**
     * Copies {@code legacy} into current storage, skipping keys that already exist there, and
     * removes the ESP entries in the same commit. The keysets go, and {@link #MIGRATED_FLAG} is
     * set, once no other store needs them: ESP entries of other key prefixes share the file.
     */
    @NonNull
    static Result migrate(@NonNull SharedPreferences dataPrefs,
                          @NonNull NamespacedConfigSource configSource,
                          @NonNull Map<String, LegacyEntry> legacy,
                          @NonNull StorageCipher cipher) throws Exception {
        int migrated = 0;
        int keptCurrent = 0;

        SharedPreferences.Editor copy = dataPrefs.edit();
        for (Map.Entry<String, LegacyEntry> entry : legacy.entrySet()) {
            copy.remove(entry.getValue().storedKey);
            if (dataPrefs.contains(entry.getKey())) {
                keptCurrent++;
                continue;
            }
            byte[] encrypted = cipher.encrypt(entry.getValue().value.getBytes(StandardCharsets.UTF_8));
            copy.putString(entry.getKey(), Base64.encodeToString(encrypted, 0));
            migrated++;
        }
        if (!copy.commit()) {
            throw new Exception("Failed to write migrated legacy entries");
        }

        if (!hasLegacyEntries(dataPrefs)) {
            if (!dataPrefs.edit().remove(KEY_KEYSET_ALIAS).remove(VALUE_KEYSET_ALIAS).commit()) {
                throw new Exception("Failed to remove the legacy keysets after migration");
            }
            markMigrated(configSource);
        }
        return new Result(migrated, keptCurrent);
    }

    private static void markMigrated(NamespacedConfigSource configSource) {
        configSource.edit().putBoolean(MIGRATED_FLAG, true).commit();
    }

    /** Decodes an ESP STRING value, or returns null for other types and the null marker. */
    @Nullable
    static String decodeString(@NonNull byte[] plainValue) {
        ByteBuffer buffer = ByteBuffer.wrap(plainValue);
        if (buffer.remaining() < 8 || buffer.getInt() != TYPE_STRING) {
            return null;
        }
        int length = buffer.getInt();
        if (length < 0 || length > buffer.remaining()) {
            return null;
        }
        String value = new String(plainValue, buffer.position(), length, StandardCharsets.UTF_8);
        return NULL_VALUE.equals(value) ? null : value;
    }

    // No key template on purpose: with a template, a missing keyset would be generated and
    // written over the data. hasKeysets() is checked first, so build() only reads.
    private static DeterministicAead openKeyDaead(Context context, String fileName) throws Exception {
        DeterministicAeadConfig.register();
        KeysetHandle handle = new AndroidKeysetManager.Builder()
                .withSharedPref(context, KEY_KEYSET_ALIAS, fileName)
                .withMasterKeyUri(MASTER_KEY_URI)
                .build()
                .getKeysetHandle();
        return handle.getPrimitive(RegistryConfiguration.get(), DeterministicAead.class);
    }

    private static Aead openValueAead(Context context, String fileName) throws Exception {
        AeadConfig.register();
        KeysetHandle handle = new AndroidKeysetManager.Builder()
                .withSharedPref(context, VALUE_KEYSET_ALIAS, fileName)
                .withMasterKeyUri(MASTER_KEY_URI)
                .build()
                .getKeysetHandle();
        return handle.getPrimitive(RegistryConfiguration.get(), Aead.class);
    }
}

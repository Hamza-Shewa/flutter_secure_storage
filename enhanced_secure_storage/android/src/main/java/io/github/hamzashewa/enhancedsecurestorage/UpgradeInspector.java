package io.github.hamzashewa.enhancedsecurestorage;

import android.content.Context;
import android.content.SharedPreferences;

import java.security.KeyStore;

import io.github.hamzashewa.enhancedsecurestorage.ciphers.ExistingDataKeys;
import io.github.hamzashewa.enhancedsecurestorage.ciphers.KeyCipherAlgorithm;
import io.github.hamzashewa.enhancedsecurestorage.ciphers.KeyCipherImplementationAES23;
import io.github.hamzashewa.enhancedsecurestorage.ciphers.StorageCipher;
import io.github.hamzashewa.enhancedsecurestorage.ciphers.StorageCipherAlgorithm;
import io.github.hamzashewa.enhancedsecurestorage.ciphers.StorageCipherFactory;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Reports whether data written by an older plugin version is still readable, so
 * an app can warn its users before the next access discards it. Read-only: it
 * uses {@link ExistingDataKeys}, since the other ciphers create keys when they
 * find none.
 */
public final class UpgradeInspector {

    // Mirrors SecureStorageUpgradeState on the Dart side.
    static final String STATE_OK = "ok";
    static final String STATE_LEGACY_DATA_UNREADABLE = "legacyDataUnreadable";
    static final String STATE_LEGACY_DATA_DISCARDED = "legacyDataDiscarded";
    static final String STATE_UNKNOWN = "unknown";

    // Mirrors SecureStorageUpgradeReason on the Dart side.
    static final String REASON_NONE = "none";
    static final String REASON_REMOVED_CIPHER = "removedCipher";
    static final String REASON_MISSING_ALGORITHM_MARKERS = "missingAlgorithmMarkers";
    static final String REASON_LEGACY_BACKEND_PRESENT = "legacyBackendPresent";
    static final String REASON_MISSING_KEY_MATERIAL = "missingKeyMaterial";
    static final String REASON_DECRYPT_FAILED = "decryptFailed";
    static final String REASON_AUTHENTICATION_REQUIRED = "authenticationRequired";
    static final String REASON_PENDING_NAMESPACE_RECOVERY = "pendingNamespaceRecovery";

    // Keys the Jetpack Security EncryptedSharedPreferences (Tink) backend
    // writes into the data prefs file. v11 removed that backend.
    private static final String TINK_KEY_KEYSET =
            "__androidx_security_crypto_encrypted_prefs_key_keyset__";
    private static final String TINK_VALUE_KEYSET =
            "__androidx_security_crypto_encrypted_prefs_value_keyset__";
    private static final String ALGORITHM_MARKER_PREFIX = "FlutterSecureSAlgorithm";

    // Records a past wipe. Kept in the config prefs, which the delete paths
    // don't clear, so it outlives the data it describes.
    static final String DISCARDED_MARKER_KEY = "FlutterSecureStorageLegacyDataDiscarded";

    private UpgradeInspector() {}

    /** Records that unreadable data was deleted, for the next {@link #inspect}. */
    static void markDiscarded(NamespacedConfigSource configSource) {
        configSource.edit().putString(DISCARDED_MARKER_KEY, REASON_DECRYPT_FAILED).commit();
    }

    /**
     * Inspects stored data and returns a status map for the method channel. A
     * pending "data was discarded" report wins and is cleared as it's read, so
     * an app sees it once.
     */
    public static Map<String, Object> inspect(Context context, FlutterSecureStorageConfig config) {
        NamespacedConfigSource configSource =
                new NamespacedConfigSource(context, config.getEffectiveDataPrefsName());

        String discardedReason = configSource.getString(DISCARDED_MARKER_KEY, null);
        if (discardedReason != null) {
            configSource.edit().remove(DISCARDED_MARKER_KEY).apply();
            return status(STATE_LEGACY_DATA_DISCARDED, discardedReason, 0, false,
                    "Unreadable data was deleted by an earlier storage access.");
        }

        SharedPreferences dataPrefs = context.getSharedPreferences(
                config.getEffectiveDataPrefsName(),
                Context.MODE_PRIVATE
        );

        String keyPrefix = config.getSharedPreferencesKeyPrefix();
        Map<String, String> backups =
                new StoreMigration(context, config, dataPrefs, configSource, null).backups();
        List<String> values = new ArrayList<>();
        for (Map.Entry<String, ?> entry : dataPrefs.getAll().entrySet()) {
            String key = entry.getKey();
            boolean isSecondCopy = backups.containsKey(key) && dataPrefs.contains(backups.get(key));
            if (entry.getValue() instanceof String && key.startsWith(keyPrefix + "_") && !isSecondCopy) {
                values.add((String) entry.getValue());
            }
        }

        if (values.isEmpty()) {
            return inspectEncryptedSharedPreferences(context, config, dataPrefs, configSource);
        }
        int entryCount = values.size();

        String[] savedAlgorithms = StoreMigration.savedAlgorithms(dataPrefs, configSource);
        if (savedAlgorithms[0] == null || savedAlgorithms[1] == null) {
            savedAlgorithms = StorageCipherFactory.readLegacyMarkers(dataPrefs);
        }
        String savedKeyAlgorithm = savedAlgorithms[0];
        String savedStorageAlgorithm = savedAlgorithms[1];
        boolean hasMarkers = savedKeyAlgorithm != null && savedStorageAlgorithm != null;

        boolean willDelete = willDeleteOnAlgorithmChange(context, config, dataPrefs, configSource, savedAlgorithms);

        // Whatever the markers say: older versions could leave them missing or wrong.
        ExistingDataKeys keys = ExistingDataKeys.load(context, config);
        int readable = countReadable(keys, values);
        if (readable == entryCount) {
            if (countReadable(ExistingDataKeys.loadOwn(context, config), values) < entryCount) {
                return status(STATE_OK, REASON_PENDING_NAMESPACE_RECOVERY, entryCount, willDelete,
                        "Key material is at the pre-namespace-switch location; the next "
                                + "initialize() call will relocate it automatically.");
            }
            return status(STATE_OK, REASON_NONE, entryCount, willDelete, willDelete
                    ? "Stored data is readable, but migrateOnAlgorithmChange=false deletes it because the algorithm changed."
                    : "Stored data is readable.");
        }

        boolean isBiometric = StoreMigration.parse(savedKeyAlgorithm) == KeyCipherAlgorithm.AES_GCM_NoPadding;
        if (isBiometric || (readable == 0 && new KeyCipherImplementationAES23(context, config).hasAppKey())) {
            // Decrypting would trigger a biometric prompt, which a preflight must not.
            return status(STATE_UNKNOWN, REASON_AUTHENTICATION_REQUIRED, entryCount, willDelete,
                    "Stored data is behind user authentication, so it was not read.");
        }

        boolean isLost = keys.failure() == null
                || FailureClassifier.classify(keys.failure()) == FailureClassifier.Verdict.KEY_LOST;
        if (!isLost) {
            return status(STATE_LEGACY_DATA_UNREADABLE, REASON_DECRYPT_FAILED, entryCount, willDelete,
                    "The key of the stored data can't be used right now: " + keys.failure().getMessage());
        }
        if (!keys.isEmpty()) {
            return unreadable(config, REASON_DECRYPT_FAILED, entryCount,
                    (entryCount - readable) + " stored entries could not be decrypted.");
        }
        if (!hasMarkers) {
            return unreadable(config, REASON_MISSING_ALGORITHM_MARKERS, entryCount,
                    "Data carries no algorithm markers, so it was written by v9 or earlier, and its key is gone.");
        }
        if (isRemovedOrUnknown(savedKeyAlgorithm, savedStorageAlgorithm)) {
            return unreadable(config, REASON_REMOVED_CIPHER, entryCount,
                    "Data was encrypted with " + savedKeyAlgorithm + "/" + savedStorageAlgorithm
                            + ", which is no longer used, and its key is gone.");
        }
        if (hasWrappedKey(context, config)) {
            return unreadable(config, REASON_DECRYPT_FAILED, entryCount,
                    "Stored data could not be decrypted: its key belongs to another Keystore key.");
        }
        return unreadable(config, REASON_MISSING_KEY_MATERIAL, entryCount,
                "Stored data is orphaned: the key needed to decrypt it is gone.");
    }

    private static boolean willDeleteOnAlgorithmChange(Context context, FlutterSecureStorageConfig config,
                                                       SharedPreferences dataPrefs, NamespacedConfigSource configSource,
                                                       String[] savedAlgorithms) {
        if (config.shouldMigrateOnAlgorithmChange() || !config.shouldDeleteOnFailure()) {
            return false;
        }
        try {
            StoreMigration migration = new StoreMigration(context, config, dataPrefs, configSource,
                    new StorageCipherFactory(savedAlgorithms, config.getPrefOptionKeyCipherAlgorithm(),
                            config.getPrefOptionStorageCipherAlgorithm(), config));
            return !migration.hasForeignEntries() && migration.needsNewKey();
        } catch (Exception e) {
            return false; // Unknown markers or a failing key: opening the store fails and deletes nothing.
        }
    }

    private static int countReadable(StorageCipher keys, List<String> values) {
        int count = 0;
        for (String value : values) {
            count += StoreMigration.decrypts(keys, value) ? 1 : 0;
        }
        return count;
    }

    private static boolean isRemovedOrUnknown(String keyAlgorithm, String storageAlgorithm) {
        try {
            return KeyCipherAlgorithm.fromString(keyAlgorithm) == KeyCipherAlgorithm.RSA_ECB_PKCS1Padding
                    || StorageCipherAlgorithm.fromString(storageAlgorithm) == StorageCipherAlgorithm.AES_CBC_PKCS7Padding;
        } catch (IllegalArgumentException e) {
            return true;
        }
    }

    private static boolean hasWrappedKey(Context context, FlutterSecureStorageConfig config) {
        return hasRsaKeyStoreEntry(context, config) && StorageCipherFactory.readWrappedKey(context, config,
                KeyCipherAlgorithm.RSA_ECB_OAEPwithSHA_256andMGF1Padding) != null;
    }

    private static Map<String, Object> inspectEncryptedSharedPreferences(
            Context context, FlutterSecureStorageConfig config, SharedPreferences dataPrefs,
            NamespacedConfigSource configSource) {
        int stored = countEncryptedSharedPreferencesEntries(dataPrefs);
        if (stored == 0) {
            return status(STATE_OK, REASON_NONE, 0, false, "No stored data.");
        }
        int recoverable = LegacyEncryptedPrefsMigration.countRecoverable(context, config, dataPrefs, configSource);
        if (recoverable > 0) {
            return status(STATE_OK, REASON_LEGACY_BACKEND_PRESENT, recoverable, false,
                    "Data is in the EncryptedSharedPreferences store of v9; the next access copies it.");
        }
        boolean isOff = FlutterSecureStorageConfig.LEGACY_ESP_RECOVERY_OFF.equals(
                config.getLegacyEncryptedPrefsRecovery());
        boolean isSuperseded = !isOff && !LegacyEncryptedPrefsMigration.isWanted(config, dataPrefs, configSource);
        if (isSuperseded || LegacyEncryptedPrefsMigration.countOwn(context, config, dataPrefs) == 0
                && LegacyEncryptedPrefsMigration.hasLegacyEntries(dataPrefs)) {
            return status(STATE_OK, REASON_NONE, 0, false,
                    "No stored data. What is left of the EncryptedSharedPreferences store is old or not of this store.");
        }
        // It isn't deleted either, so a downgrade to v10 can still migrate the data if its key exists.
        return status(STATE_LEGACY_DATA_UNREADABLE, REASON_LEGACY_BACKEND_PRESENT, stored, false,
                isOff ? "Data is in the EncryptedSharedPreferences store of v9, and its recovery is turned off."
                        : "Data is in the EncryptedSharedPreferences store of v9, which can't be decrypted.");
    }

    // Counts real entries in a Tink data file (not the keysets or our markers).
    // Returns 0 if the file isn't a Tink store.
    private static int countEncryptedSharedPreferencesEntries(SharedPreferences dataPrefs) {
        Map<String, ?> all = dataPrefs.getAll();
        if (!all.containsKey(TINK_KEY_KEYSET) && !all.containsKey(TINK_VALUE_KEYSET)) {
            return 0;
        }
        int count = 0;
        for (Map.Entry<String, ?> entry : all.entrySet()) {
            String key = entry.getKey();
            if (!(entry.getValue() instanceof String)
                    || key.equals(TINK_KEY_KEYSET)
                    || key.equals(TINK_VALUE_KEYSET)
                    || key.startsWith(ALGORITHM_MARKER_PREFIX)
                    || key.equals(DISCARDED_MARKER_KEY)) {
                continue;
            }
            count++;
        }
        return count;
    }

    // Whether the RSA-OAEP key that decrypts non-biometric data is still in
    // the KeyStore. Read-only; never generates one.
    private static boolean hasRsaKeyStoreEntry(Context context, FlutterSecureStorageConfig config) {
        String alias = context.getPackageName()
                + ".FlutterSecureStoragePluginKeyOAEP" + config.getKeyAliasSuffix();
        try {
            KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            return ks.containsAlias(alias);
        } catch (Exception e) {
            return false;
        }
    }

    private static Map<String, Object> unreadable(FlutterSecureStorageConfig config,
                                                  String reason, int entryCount, String details) {
        return status(STATE_LEGACY_DATA_UNREADABLE, reason, entryCount,
                config.shouldDeleteOnFailure(), details);
    }

    private static Map<String, Object> status(String state, String reason, int entryCount,
                                              boolean willDiscardOnNextAccess, String details) {
        Map<String, Object> result = new HashMap<>();
        result.put("state", state);
        result.put("reason", reason);
        result.put("entryCount", entryCount);
        result.put("willDiscardOnNextAccess", willDiscardOnNextAccess);
        result.put("details", details);
        return result;
    }
}

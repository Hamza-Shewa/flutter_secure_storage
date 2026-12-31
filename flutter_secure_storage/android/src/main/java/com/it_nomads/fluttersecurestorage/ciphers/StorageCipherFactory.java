package com.it_nomads.fluttersecurestorage.ciphers;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.Build;
import android.os.SystemClock;
import android.util.Log;

import com.it_nomads.fluttersecurestorage.FlutterSecureStorageConfig;
import com.it_nomads.fluttersecurestorage.NamespacedConfigSource;

import java.util.concurrent.Callable;

import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.IllegalBlockSizeException;

public class StorageCipherFactory {
    private static final String TAG = "StorageCipherFactory";
    private static final String ELEMENT_PREFERENCES_ALGORITHM_PREFIX = "FlutterSecureSAlgorithm";
    private static final String ELEMENT_PREFERENCES_ALGORITHM_KEY = ELEMENT_PREFERENCES_ALGORITHM_PREFIX + "Key";
    private static final String ELEMENT_PREFERENCES_ALGORITHM_STORAGE = ELEMENT_PREFERENCES_ALGORITHM_PREFIX + "Storage";
    private static final KeyCipherAlgorithm DEFAULT_KEY_ALGORITHM = KeyCipherAlgorithm.RSA_ECB_OAEPwithSHA_256andMGF1Padding;
    private static final StorageCipherAlgorithm DEFAULT_STORAGE_ALGORITHM = StorageCipherAlgorithm.AES_GCM_NoPadding;

    private final KeyCipherAlgorithm savedKeyAlgorithm;
    private final StorageCipherAlgorithm savedStorageAlgorithm;
    private final KeyCipherAlgorithm currentKeyAlgorithm;
    private final StorageCipherAlgorithm currentStorageAlgorithm;
    private final FlutterSecureStorageConfig config;

    public StorageCipherFactory(NamespacedConfigSource configSource, String keyCipherAlgorithm, String storageCipherAlgorithm, FlutterSecureStorageConfig config) {
        this(new String[] {readSavedKeyAlgorithm(configSource), readSavedStorageAlgorithm(configSource)},
                keyCipherAlgorithm, storageCipherAlgorithm, config);
    }

    /** @param savedMarkers the algorithm markers {key, storage} of the data; either can be null */
    public StorageCipherFactory(String[] savedMarkers, String keyCipherAlgorithm, String storageCipherAlgorithm, FlutterSecureStorageConfig config) {
        this.config = config;
        final String savedKeyCipherAlgorithm = savedMarkers[0];
        final String savedStorageCipherAlgorithm = savedMarkers[1];

        if (savedKeyCipherAlgorithm == null || savedStorageCipherAlgorithm == null) {
            // Without markers the data was most likely written by version 9 with its defaults. It
            // can also be from 11.0 to 11.2 with migrateWithBackup, so both are tried.
            savedKeyAlgorithm = KeyCipherAlgorithm.RSA_ECB_PKCS1Padding;
            savedStorageAlgorithm = StorageCipherAlgorithm.AES_CBC_PKCS7Padding;
        } else {
            savedKeyAlgorithm = KeyCipherAlgorithm.fromString(savedKeyCipherAlgorithm);
            savedStorageAlgorithm = StorageCipherAlgorithm.fromString(savedStorageCipherAlgorithm);
        }

        final StorageCipherAlgorithm currentStorageAlgorithmTmp = StorageCipherAlgorithm.fromString(storageCipherAlgorithm);
        currentStorageAlgorithm = (currentStorageAlgorithmTmp.minVersionCode <= Build.VERSION.SDK_INT
                && currentStorageAlgorithmTmp != StorageCipherAlgorithm.AES_CBC_PKCS7Padding) ? currentStorageAlgorithmTmp : DEFAULT_STORAGE_ALGORITHM;

        // Set current key algorithm with version check
        final KeyCipherAlgorithm currentKeyAlgorithmTmp = KeyCipherAlgorithm.fromString(keyCipherAlgorithm);
        currentKeyAlgorithm = (currentKeyAlgorithmTmp.minVersionCode <= Build.VERSION.SDK_INT
                && currentKeyAlgorithmTmp != KeyCipherAlgorithm.RSA_ECB_PKCS1Padding) ? currentKeyAlgorithmTmp : DEFAULT_KEY_ALGORITHM;
    }

    public boolean requiresReEncryption() {
        return savedKeyAlgorithm != currentKeyAlgorithm || savedStorageAlgorithm != currentStorageAlgorithm;
    }

    /** Whether the data uses a cipher of version 9, or may do so because there are no markers. */
    public boolean savedByVersion9() {
        return savedKeyAlgorithm == KeyCipherAlgorithm.RSA_ECB_PKCS1Padding
                || savedStorageAlgorithm == StorageCipherAlgorithm.AES_CBC_PKCS7Padding;
    }

    public boolean changedKeyAlgorithm() {
        return savedKeyAlgorithm != currentKeyAlgorithm;
    }

    public StorageCipher getSavedStorageCipher(Context context, Cipher cipher) throws Exception {
        if (savedByVersion9()) {
            return ExistingDataKeys.load(context, config);
        }
        final KeyCipher keyCipher = savedKeyAlgorithm.keyCipher.apply(context, config);
        return createStorageCipher(context, keyCipher, cipher, savedStorageAlgorithm);
    }

    public StorageCipher getCurrentStorageCipher(Context context, Cipher cipher) throws Exception {
        final KeyCipher keyCipher = currentKeyAlgorithm.keyCipher.apply(context, config);
        return createStorageCipher(context, keyCipher, cipher, currentStorageAlgorithm);
    }

    /**
     * Dynamically selects the appropriate StorageCipher implementation based on
     * the KeyCipher type and StorageCipherAlgorithm.
     */
    /* package */ StorageCipher createStorageCipher(Context context, KeyCipher keyCipher,
                                               Cipher cipher, StorageCipherAlgorithm algorithm) throws Exception {
        // For AES_GCM_NoPadding, choose implementation based on KeyCipher type
        if (algorithm == StorageCipherAlgorithm.AES_GCM_NoPadding) {
            if (isKeyStoreKeyCipher(keyCipher)) {
                // Use KeyStore-based implementation (biometric/PIN auth capable)
                return new StorageCipherImplementationAES23(context, keyCipher, cipher, config);
            } else {
                // Use RSA-wrapped implementation (standard secure storage)
                return new StorageCipherImplementationGCM(context, keyCipher, cipher, config);
            }
        }

        // For other algorithms, use the function from enum
        if (algorithm.storageCipher == null) {
            throw new Exception("No implementation available for algorithm: " + algorithm.name());
        }
        return algorithm.storageCipher.apply(context, keyCipher, cipher, config);
    }

    /**
     * Checks if the KeyCipher uses KeyStore (AES) vs RSA wrapping.
     */
    private boolean isKeyStoreKeyCipher(KeyCipher keyCipher) {
        return keyCipher instanceof KeyCipherImplementationAES23;
    }

    public KeyCipher getCurrentKeyCipher(Context context) throws Exception {
        return currentKeyAlgorithm.keyCipher.apply(context, config);
    }

    public KeyCipher getSavedKeyCipher(Context context) throws Exception {
        return savedKeyAlgorithm.keyCipher.apply(context, config);
    }

    /** The key algorithm the data uses: the saved marker, or version 9's default if there is none. */
    public KeyCipherAlgorithm getSavedKeyAlgorithm() {
        return savedKeyAlgorithm;
    }

    public KeyCipherAlgorithm getCurrentKeyAlgorithm() {
        return currentKeyAlgorithm;
    }

    public StorageCipherAlgorithm getCurrentStorageAlgorithm() {
        return currentStorageAlgorithm;
    }

    /** Reads the saved key-cipher marker, or null if none was ever written. */
    public static String readSavedKeyAlgorithm(NamespacedConfigSource configSource) {
        return configSource.getString(ELEMENT_PREFERENCES_ALGORITHM_KEY, null);
    }

    /** Reads the saved storage-cipher marker, or null if none was ever written. */
    public static String readSavedStorageAlgorithm(NamespacedConfigSource configSource) {
        return configSource.getString(ELEMENT_PREFERENCES_ALGORITHM_STORAGE, null);
    }

    /** The algorithm markers {key, storage} that v9 kept in the data prefs; either can be null. */
    public static String[] readLegacyMarkers(SharedPreferences dataPrefs) {
        return new String[] {
                dataPrefs.getString(ELEMENT_PREFERENCES_ALGORITHM_KEY, null),
                dataPrefs.getString(ELEMENT_PREFERENCES_ALGORITHM_STORAGE, null)};
    }

    /**
     * Copies algorithm markers from the data prefs, where v9 stored them, into the config source,
     * where v10+ looks, unless that already has them.
     */
    public static void adoptLegacyMarkers(NamespacedConfigSource configSource, SharedPreferences dataPrefs) throws Exception {
        String[] markers = readLegacyMarkers(dataPrefs);
        if (markers[0] == null || markers[1] == null
                || (readSavedKeyAlgorithm(configSource) != null && readSavedStorageAlgorithm(configSource) != null)) {
            return;
        }
        SharedPreferences.Editor editor = configSource.edit();
        storeAlgorithms(editor, markers[0], markers[1]);
        if (!editor.commit()) {
            throw new Exception("Failed to save the algorithm markers to disk");
        }
    }

    public void storeCurrentAlgorithms(SharedPreferences.Editor editor) {
        storeAlgorithms(editor, currentKeyAlgorithm.name(), currentStorageAlgorithm.name());
    }

    public static void storeAlgorithms(SharedPreferences.Editor editor, String keyAlgorithm, String storageAlgorithm) {
        editor.putString(ELEMENT_PREFERENCES_ALGORITHM_KEY, keyAlgorithm);
        editor.putString(ELEMENT_PREFERENCES_ALGORITHM_STORAGE, storageAlgorithm);
    }

    private static SharedPreferences keyPrefs(Context context, FlutterSecureStorageConfig config) {
        return context.getSharedPreferences(config.getEffectiveKeyStoragePrefsName(), Context.MODE_PRIVATE);
    }

    private static String wrappedKeyPref(KeyCipherAlgorithm algorithm) {
        if (algorithm == KeyCipherAlgorithm.RSA_ECB_PKCS1Padding) {
            return StorageCipherImplementationAES18.WRAPPED_KEY_PREF;
        }
        return algorithm == KeyCipherAlgorithm.AES_GCM_NoPadding
                ? StorageCipherImplementationAES23.APP_KEY_PREF
                : StorageCipherImplementationGCM.WRAPPED_KEY_PREF;
    }

    /**
     * Runs {@code unwrap}, which uses the RSA key of {@code config}. Some Keystores fail once and
     * then work, and giving up would discard the store. So it is tried again after a pause, and
     * once more when the RSA key has been seen working: only a failure after that says anything
     * about the stored data key.
     */
    public static <T> T unwrapPatiently(Context context, FlutterSecureStorageConfig config, Callable<T> unwrap)
            throws Exception {
        for (int attempt = 1; attempt <= 2; attempt++) {
            try {
                return unwrap.call();
            } catch (Exception e) {
                Log.w(TAG, "Could not unwrap the storage key, trying again", e);
            }
            SystemClock.sleep(KeystoreKeys.RETRY_DELAY_MS * attempt);
        }
        boolean keyWorks = KeyCipherImplementationRSAOAEP.works(context, config);
        try {
            return unwrap.call();
        } catch (Exception e) {
            throw explain(e, keyWorks);
        }
    }

    /**
     * Turns a failure to unwrap the RSA protected data key into a {@link KeyLostException} if the
     * RSA key itself works. Then the data key was wrapped by another key and is lost, which is
     * what restoring a backup on a new phone looks like. Otherwise the Keystore may just be busy.
     */
    public static Exception explainRsaFailure(Context context, FlutterSecureStorageConfig config, Exception failure) {
        return explain(failure, KeyCipherImplementationRSAOAEP.works(context, config));
    }

    /**
     * What {@code failure} to use a stored key proves: either an exception that
     * {@code FailureClassifier} takes for a lost key, or one that proves nothing.
     *
     * @param keyWorks whether the Keystore key itself was seen working
     */
    public static Exception explain(Exception failure, boolean keyWorks) {
        boolean badPadding = isCausedBy(failure, BadPaddingException.class);
        if (keyWorks && isWrongKey(failure)) {
            return new KeyLostException("The stored data key belongs to another Keystore key", failure);
        }
        if (badPadding) {
            // Not as the cause: bad padding from a Keystore that doesn't work proves nothing.
            Exception unproven = new Exception("The Keystore can't unwrap the stored data key now: " + failure);
            unproven.addSuppressed(failure);
            return unproven;
        }
        return failure;
    }

    /**
     * Whether {@code failure} is what unwrapping with the wrong key gives. Which of the two
     * depends on the device. Other failures, such as refusing to start the operation, aren't
     * about the stored data key.
     */
    static boolean isWrongKey(Exception failure) {
        return isCausedBy(failure, BadPaddingException.class) || isCausedBy(failure, IllegalBlockSizeException.class);
    }

    private static boolean isCausedBy(Throwable failure, Class<? extends Throwable> type) {
        Throwable cause = failure;
        for (int depth = 0; cause != null && depth < 20; depth++, cause = cause.getCause()) {
            if (type.isInstance(cause)) {
                return true;
            }
        }
        return false;
    }

    /** The stored data key as it is on disk, still wrapped, or null. */
    public static String readWrappedKey(Context context, FlutterSecureStorageConfig config, KeyCipherAlgorithm algorithm) {
        return keyPrefs(context, config).getString(wrappedKeyPref(algorithm), null);
    }

    /**
     * Deletes the data key and Keystore key of one algorithm. Keys of the other algorithm, which
     * stores without a storageNamespace keep in the same file, are left alone.
     */
    public static void deleteKeyMaterial(Context context, FlutterSecureStorageConfig config,
                                         KeyCipherAlgorithm algorithm) throws Exception {
        if (algorithm == KeyCipherAlgorithm.RSA_ECB_PKCS1Padding) {
            ExistingDataKeys.deleteVersion9Keys(context, config);
            return;
        }
        SharedPreferences.Editor editor = keyPrefs(context, config).edit().remove(wrappedKeyPref(algorithm));
        if (algorithm == KeyCipherAlgorithm.RSA_ECB_OAEPwithSHA_256andMGF1Padding) {
            ExistingDataKeys.keepReplacedKey(context, config, editor);
        }
        if (!editor.commit()) {
            throw new Exception("Failed to delete key material from disk");
        }
        try {
            if (algorithm == KeyCipherAlgorithm.AES_GCM_NoPadding) {
                new KeyCipherImplementationAES23(context, config).deleteKey();
            } else if (!ExistingDataKeys.oaepKeyIsShared(context, config)) {
                KeyCipherImplementationRSAOAEP.deleteKey(context, config);
            }
        } catch (Exception e) {
            // Without the data key it protects nothing, and it is replaced if it can't be used.
            Log.w(TAG, "Could not delete the Keystore key", e);
        }
    }
}

package com.it_nomads.fluttersecurestorage.ciphers;

import android.content.Context;
import android.content.SharedPreferences;
import android.util.Base64;

import com.it_nomads.fluttersecurestorage.FlutterSecureStorageConfig;

import java.util.Map;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Moves the wrapped app key when an app switches between sharedPreferencesName
 * and storageNamespace with the same name. Mirrors LegacyNamespaceKeyRecovery,
 * but the wrapping key lives in the Keystore and needs live authentication, so
 * this class only does guard-checking and the raw unwrap/rewrap; the caller
 * drives the two BiometricPrompt round trips and passes in each cipher.
 */
public final class BiometricNamespaceKeyRecovery {

    private BiometricNamespaceKeyRecovery() {}

    /** True if the app key needs to be moved before the current namespace can read its data. */
    public static boolean isRecoveryNeeded(Context context, FlutterSecureStorageConfig config) {
        String name = config.getEffectiveDataPrefsName();
        SharedPreferences target = context.getSharedPreferences(config.getEffectiveKeyStoragePrefsName(), Context.MODE_PRIVATE);
        SharedPreferences source = context.getSharedPreferences(sourceConfig(config).getEffectiveKeyStoragePrefsName(), Context.MODE_PRIVATE);
        return !hasAppKey(target) && hasAppKey(source) && hasEncryptedData(context, name, config);
    }

    /** The config describing where the app key currently lives (before the namespace switch). */
    public static FlutterSecureStorageConfig sourceConfig(FlutterSecureStorageConfig config) {
        String name = config.getEffectiveDataPrefsName();
        return config.hasStorageNamespace() ? config.withoutStorageNamespace() : config.withStorageNamespace(name);
    }

    /** The KeyCipher for the OLD location's Keystore key; its getCipher() needs authentication. */
    public static KeyCipherImplementationAES23 sourceKeyCipher(Context context, FlutterSecureStorageConfig config) {
        return new KeyCipherImplementationAES23(context, sourceConfig(config));
    }

    /** The KeyCipher for the NEW location's Keystore key; its getCipher() needs authentication. */
    public static KeyCipherImplementationAES23 targetKeyCipher(Context context, FlutterSecureStorageConfig config) {
        return new KeyCipherImplementationAES23(context, config);
    }

    /** Decrypts the app key stored at the old location using an authenticated DECRYPT-mode cipher. */
    public static byte[] decryptSourceAppKey(Context context, FlutterSecureStorageConfig config,
                                             Cipher authenticatedCipher) throws Exception {
        SharedPreferences prefs = context.getSharedPreferences(
                sourceConfig(config).getEffectiveKeyStoragePrefsName(), Context.MODE_PRIVATE);
        String encoded = prefs.getString(StorageCipherImplementationAES23.APP_KEY_PREF, null);
        if (encoded == null) {
            throw new Exception("No biometric app key found to recover");
        }
        return authenticatedCipher.doFinal(Base64.decode(encoded, Base64.DEFAULT));
    }

    /** Encrypts the app key with an authenticated ENCRYPT-mode cipher and stores it at the new location. */
    public static void storeTargetAppKey(Context context, FlutterSecureStorageConfig config,
                                         Cipher authenticatedCipher, byte[] appKey) throws Exception {
        SharedPreferences prefs = context.getSharedPreferences(
                config.getEffectiveKeyStoragePrefsName(), Context.MODE_PRIVATE);
        SharedPreferences.Editor editor = prefs.edit();
        StorageCipherImplementationAES23.putWrappedAppKey(editor, authenticatedCipher, appKey);
        if (!editor.commit()) {
            throw new Exception("Failed to save key material to disk");
        }
    }

    /**
     * True if {@code appKey} decrypts an entry of this store. Stores without a storageNamespace
     * share one key location, so a key found there can belong to another store.
     */
    public static boolean decryptsOwnData(Context context, FlutterSecureStorageConfig config, byte[] appKey) {
        SharedPreferences dataPrefs = context.getSharedPreferences(config.getEffectiveDataPrefsName(), Context.MODE_PRIVATE);
        String keyPrefix = config.getSharedPreferencesKeyPrefix();
        for (Map.Entry<String, ?> entry : dataPrefs.getAll().entrySet()) {
            if (entry.getValue() instanceof String && entry.getKey().startsWith(keyPrefix + "_")
                    && decrypts(appKey, (String) entry.getValue())) {
                return true;
            }
        }
        return false;
    }

    private static boolean decrypts(byte[] appKey, String value) {
        try {
            byte[] data = Base64.decode(value, 0);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(appKey, "AES"),
                    new GCMParameterSpec(128, data, 0, StorageCipherImplementationAES23.IV_SIZE));
            cipher.doFinal(data, StorageCipherImplementationAES23.IV_SIZE,
                    data.length - StorageCipherImplementationAES23.IV_SIZE);
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    private static boolean hasAppKey(SharedPreferences prefs) {
        return StorageCipherImplementationAES23.hasApplicationKey(prefs);
    }

    // Guards against pulling an unrelated instance's key into an empty store.
    private static boolean hasEncryptedData(Context context, String dataPrefsName,
                                            FlutterSecureStorageConfig config) {
        SharedPreferences dataPrefs = context.getSharedPreferences(dataPrefsName, Context.MODE_PRIVATE);
        String keyPrefix = config.getSharedPreferencesKeyPrefix();
        for (Map.Entry<String, ?> entry : dataPrefs.getAll().entrySet()) {
            if (entry.getValue() instanceof String && entry.getKey().startsWith(keyPrefix + "_")) {
                return true;
            }
        }
        return false;
    }
}

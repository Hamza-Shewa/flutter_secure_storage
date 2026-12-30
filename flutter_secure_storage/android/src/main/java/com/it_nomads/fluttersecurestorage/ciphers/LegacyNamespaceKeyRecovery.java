package com.it_nomads.fluttersecurestorage.ciphers;

import android.content.Context;
import android.content.SharedPreferences;
import android.util.Base64;
import android.util.Log;

import com.it_nomads.fluttersecurestorage.FailureClassifier;
import com.it_nomads.fluttersecurestorage.FlutterSecureStorageConfig;

import java.security.Key;
import java.security.spec.AlgorithmParameterSpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Moves the wrapped AES key when an app switches between sharedPreferencesName
 * and storageNamespace with the same name. Only the key lives in a different
 * place; the data prefs file and algorithm markers already line up, so copying
 * the key across is enough. The source copy is left in place so switching back
 * keeps working. Non-biometric RSA-OAEP + AES-GCM only.
 * <p>
 * Every non-namespaced instance shares the same plain key-storage file, so a
 * sibling's wrapped key could sit under the same preference name. A candidate
 * is only trusted once it's confirmed to decrypt this instance's own data.
 */
public final class LegacyNamespaceKeyRecovery {

    private static final String TAG = "LegacyNamespaceKeyRecovery";
    private static final String KEY_STORAGE_PREFIX = "FlutterSecureKeyStorage";
    private static final String GCM_TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int GCM_IV_SIZE = 12;
    private static final int GCM_TAG_BITS = 128;

    /** Test seam. */
    interface KeyCipherProvider {
        KeyCipher forConfig(FlutterSecureStorageConfig config) throws Exception;
    }

    private LegacyNamespaceKeyRecovery() {}

    /**
     * Throws if the key can't be moved now but may be later. Then nothing has changed.
     *
     * @return whether the key was moved
     */
    public static boolean recoverIfNeeded(Context context, FlutterSecureStorageConfig config) throws Exception {
        return recoverIfNeeded(context, config,
                c -> KeyCipherAlgorithm.RSA_ECB_OAEPwithSHA_256andMGF1Padding.keyCipher.apply(context, c));
    }

    static boolean recoverIfNeeded(Context context, FlutterSecureStorageConfig config,
                                   KeyCipherProvider keyCiphers) throws Exception {
        String name = config.getEffectiveDataPrefsName();
        SharedPreferences plainKeyPrefs = context.getSharedPreferences(
                KEY_STORAGE_PREFIX, Context.MODE_PRIVATE);
        SharedPreferences namespacedKeyPrefs = context.getSharedPreferences(
                KEY_STORAGE_PREFIX + ":" + name, Context.MODE_PRIVATE);

        final SharedPreferences source;
        final SharedPreferences target;
        final FlutterSecureStorageConfig sourceConfig;
        final FlutterSecureStorageConfig targetConfig;
        if (config.hasStorageNamespace()) {
            // adopt: plain -> namespaced
            source = plainKeyPrefs;
            target = namespacedKeyPrefs;
            sourceConfig = config.withoutStorageNamespace();
            targetConfig = config;
        } else {
            // recover: namespaced -> plain
            source = namespacedKeyPrefs;
            target = plainKeyPrefs;
            sourceConfig = config.withStorageNamespace(name);
            targetConfig = config;
        }

        if (hasWrappedKey(target) || !hasWrappedKey(source) || !hasEncryptedData(context, name, config)) {
            return false;
        }

        String wrapped = source.getString(StorageCipherImplementationGCM.WRAPPED_KEY_PREF, null);
        Key aesKey;
        try {
            aesKey = StorageCipherFactory.unwrapPatiently(context, sourceConfig,
                    () -> StorageCipherImplementationGCM.unwrapKey(keyCiphers.forConfig(sourceConfig), wrapped));
        } catch (Exception e) {
            if (FailureClassifier.classify(e) != FailureClassifier.Verdict.KEY_LOST) {
                // Going on would create a new key at the target, and this one would never be moved.
                throw e;
            }
            Log.w(TAG, "The key for namespace '" + name + "' is lost", e);
            return false;
        }
        if (!keyDecryptsOwnData(context, name, config.getSharedPreferencesKeyPrefix(), aesKey.getEncoded())) {
            Log.w(TAG, "The key at the old location decrypts nothing in '" + name
                    + "', so it belongs to another store. Leaving it there.");
            return false;
        }

        byte[] rewrapped = keyCiphers.forConfig(targetConfig).wrap(aesKey);
        if (!target.edit()
                .putString(StorageCipherImplementationGCM.WRAPPED_KEY_PREF,
                        Base64.encodeToString(rewrapped, Base64.DEFAULT))
                .commit()) {
            throw new Exception("Failed to save key material to disk");
        }
        Log.i(TAG, "Moved wrapped key for namespace '" + name + "'");
        return true;
    }

    private static boolean hasWrappedKey(SharedPreferences prefs) {
        return prefs.getString(StorageCipherImplementationGCM.WRAPPED_KEY_PREF, null) != null;
    }

    // Guards against pulling an unrelated instance's key into an empty store.
    private static boolean hasEncryptedData(Context context, String dataPrefsName,
                                            FlutterSecureStorageConfig config) {
        return !encryptedValues(context, dataPrefsName, config.getSharedPreferencesKeyPrefix()).isEmpty();
    }

    /**
     * True if the given raw AES key decrypts any stored entry of this instance's own data. One
     * damaged entry must not reject the right key.
     */
    private static boolean keyDecryptsOwnData(Context context, String dataPrefsName, String keyPrefix,
                                              byte[] rawAesKey) {
        for (String value : encryptedValues(context, dataPrefsName, keyPrefix)) {
            if (decrypts(rawAesKey, value)) {
                return true;
            }
        }
        return false;
    }

    private static boolean decrypts(byte[] rawAesKey, String value) {
        byte[] ciphertext;
        try {
            ciphertext = Base64.decode(value, 0);
        } catch (IllegalArgumentException e) {
            return false;
        }
        if (ciphertext.length <= GCM_IV_SIZE) {
            return false;
        }
        try {
            byte[] iv = Arrays.copyOfRange(ciphertext, 0, GCM_IV_SIZE);
            byte[] payload = Arrays.copyOfRange(ciphertext, GCM_IV_SIZE, ciphertext.length);
            Cipher cipher = Cipher.getInstance(GCM_TRANSFORMATION);
            AlgorithmParameterSpec spec = new GCMParameterSpec(GCM_TAG_BITS, iv);
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(rawAesKey, "AES"), spec);
            cipher.doFinal(payload);
            return true;
        } catch (Throwable e) {
            if (e instanceof VirtualMachineError) {
                throw (VirtualMachineError) e;
            }
            return false;
        }
    }

    private static List<String> encryptedValues(Context context, String dataPrefsName, String keyPrefix) {
        List<String> values = new ArrayList<>();
        SharedPreferences dataPrefs = context.getSharedPreferences(dataPrefsName, Context.MODE_PRIVATE);
        for (Map.Entry<String, ?> entry : dataPrefs.getAll().entrySet()) {
            if (entry.getValue() instanceof String && entry.getKey().startsWith(keyPrefix + "_")) {
                values.add((String) entry.getValue());
            }
        }
        return values;
    }
}

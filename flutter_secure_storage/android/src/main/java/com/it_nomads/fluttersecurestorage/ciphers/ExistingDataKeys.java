package com.it_nomads.fluttersecurestorage.ciphers;

import android.content.Context;
import android.content.SharedPreferences;
import android.util.Base64;
import android.util.Log;

import androidx.annotation.Nullable;

import com.it_nomads.fluttersecurestorage.FailureClassifier;
import com.it_nomads.fluttersecurestorage.FlutterSecureStorageConfig;

import java.security.Key;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.MGF1ParameterSpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;

/**
 * Every data key on disk that can be used without a prompt, for data whose algorithm markers are
 * missing or wrong: version 9 wrote none, and older versions could stop between converting the
 * data and changing the markers.
 *
 * <p>Read-only. It creates no keys and tells a lost key from a Keystore that fails right now.
 */
public final class ExistingDataKeys implements StorageCipher {

    private static final String TAG = "ExistingDataKeys";
    // MigrationBackup.BACKUP_SUFFIX: where older versions put the wrapped keys during a migration.
    private static final String BACKUP_SUFFIX = "_BACKUP";
    private static final String CBC_KEY = StorageCipherImplementationAES18.WRAPPED_KEY_PREF;
    private static final String GCM_KEY = StorageCipherImplementationGCM.WRAPPED_KEY_PREF;
    // The mistyped name that version 9 stored the AES-GCM data key under.
    static final String LEGACY_V9_KEY = "VGhpcyBpcyB0aGUga2V5IGZvcihBIHNlY3XyZZBzdG9yYWdlIEFFUyBLZXkK";
    private static final int DATA_KEY_SIZE = 16;

    private final List<StorageCipher> gcm = new ArrayList<>();
    private final List<StorageCipher> cbc = new ArrayList<>();
    private Exception failure;

    private ExistingDataKeys() {}

    /** The keys of this store, also those from before a switch to or from storageNamespace. */
    public static ExistingDataKeys load(Context context, FlutterSecureStorageConfig config) {
        ExistingDataKeys keys = loadOwn(context, config);
        keys.addFrom(context, BiometricNamespaceKeyRecovery.sourceConfig(config));
        return keys;
    }

    /** Like {@link #load}, without the keys at the other location. */
    public static ExistingDataKeys loadOwn(Context context, FlutterSecureStorageConfig config) {
        ExistingDataKeys keys = new ExistingDataKeys();
        keys.addFrom(context, config);
        return keys;
    }

    /** Only the key that this version uses without biometrics. */
    public static ExistingDataKeys loadCurrent(Context context, FlutterSecureStorageConfig config) {
        ExistingDataKeys keys = new ExistingDataKeys();
        String wrapped = prefs(context, config).getString(GCM_KEY, null);
        Key key = wrapped == null ? null : keys.unwrapWithAny(wrapped, new ExistingOaepKey(context, config));
        if (key != null) {
            keys.gcm.add(new StorageCipherImplementationAES18.Gcm(key));
        }
        return keys;
    }

    /** Why a key could not be loaded, although it isn't known to be lost. Null if all is known. */
    @Nullable
    public Exception failure() {
        return failure;
    }

    public boolean isEmpty() {
        return gcm.isEmpty() && cbc.isEmpty();
    }

    @Override
    public byte[] decrypt(byte[] input) throws Exception {
        // GCM first, because it can't mistake a wrong key for the right one.
        for (List<StorageCipher> ciphers : Arrays.asList(gcm, cbc)) {
            for (StorageCipher cipher : ciphers) {
                try {
                    return cipher.decrypt(input);
                } catch (Exception ignored) {
                    // Written with another key.
                }
            }
        }
        throw new Exception("No stored key decrypts this value");
    }

    @Override
    public byte[] encrypt(byte[] input) {
        throw new UnsupportedOperationException("These keys are only used to read old data");
    }

    @Override
    public void deleteKey(Context context) {
        throw new UnsupportedOperationException("See StorageCipherFactory.deleteKeyMaterial");
    }

    private void addFrom(Context context, FlutterSecureStorageConfig config) {
        KeyCipherImplementationRSA18 pkcs1 = new KeyCipherImplementationRSA18(context, config);
        KeyCipherImplementationRSA18 oaep = new ExistingOaepKey(context, config);
        for (String name : names(prefs(context, config))) {
            boolean isCbc = name.startsWith(CBC_KEY);
            Key key = unwrapWithAny(prefs(context, config).getString(name, null),
                    isCbc ? pkcs1 : oaep, isCbc ? oaep : pkcs1);
            if (key != null && isCbc) {
                cbc.add(new StorageCipherImplementationAES18(key));
            } else if (key != null) {
                gcm.add(new StorageCipherImplementationAES18.Gcm(key));
            }
        }
    }

    @Nullable
    private Key unwrapWithAny(String wrapped, KeyCipherImplementationRSA18... candidates) {
        Exception error = null;
        for (KeyCipherImplementationRSA18 rsa : candidates) {
            try {
                Key key = unwrap(rsa, wrapped);
                if (key != null) {
                    return key;
                }
            } catch (Exception e) {
                Log.w(TAG, "Could not check a stored data key", e);
                error = error == null ? e : error;
            }
        }
        failure = failure == null ? error : failure;
        return null;
    }

    /** The data key, or null if it was certainly not wrapped for {@code rsa}. */
    @Nullable
    private static Key unwrap(KeyCipherImplementationRSA18 rsa, String wrapped) throws Exception {
        if (!rsa.exists()) {
            return null;
        }
        byte[] bytes;
        try {
            bytes = Base64.decode(wrapped, Base64.DEFAULT);
        } catch (IllegalArgumentException e) {
            return null;
        }
        Exception error = null;
        for (int attempt = 0; attempt < 2; attempt++) { // Some Keystores fail once and then work.
            try {
                return dataKey(rsa, bytes);
            } catch (Exception e) {
                error = e;
            }
        }
        if (rsa.works()) {
            // The failures so far may be from before it worked again.
            try {
                return dataKey(rsa, bytes);
            } catch (Exception e) {
                if (StorageCipherFactory.isWrongKey(e)) {
                    return null;
                }
                error = e;
            }
        }
        throw StorageCipherFactory.explain(error, false);
    }

    /** Null if {@code rsa} unwraps {@code wrapped} to something else, which some devices do with a wrong key. */
    @Nullable
    private static Key dataKey(KeyCipherImplementationRSA18 rsa, byte[] wrapped) throws Exception {
        Key key = rsa.unwrap(wrapped, StorageCipherImplementationGCM.KEY_ALGORITHM);
        byte[] encoded = key.getEncoded();
        return encoded != null && encoded.length == DATA_KEY_SIZE ? key : null;
    }

    private static SharedPreferences prefs(Context context, FlutterSecureStorageConfig config) {
        return context.getSharedPreferences(config.getEffectiveKeyStoragePrefsName(), Context.MODE_PRIVATE);
    }

    /** Whether any data key is stored that an RSA key protects. */
    public static boolean areStored(Context context, FlutterSecureStorageConfig config) {
        return !names(prefs(context, config)).isEmpty();
    }

    private static List<String> names(SharedPreferences prefs) {
        List<String> names = new ArrayList<>();
        for (String name : new String[] {GCM_KEY, LEGACY_V9_KEY, CBC_KEY}) {
            for (String stored : new String[] {name, name + BACKUP_SUFFIX}) {
                if (prefs.getString(stored, null) != null) {
                    names.add(stored);
                }
            }
        }
        return names;
    }

    // ---- Making room for the keys of this version ----

    /**
     * Wraps the version 9 data keys with the OAEP key, because creating a biometric key replaces
     * the RSA key they were wrapped with. One commit, after checking that they can be unwrapped.
     * Throws if one could not be moved, after moving the others.
     */
    public static void releaseBiometricAlias(Context context, FlutterSecureStorageConfig config) throws Exception {
        SharedPreferences prefs = prefs(context, config);
        List<String> names = names(prefs);
        KeyCipherImplementationRSA18 pkcs1 = new KeyCipherImplementationRSA18(context, config);
        if (names.isEmpty() || !pkcs1.exists()) {
            return;
        }
        SharedPreferences.Editor editor = prefs.edit();
        KeyCipher oaep = null;
        Exception failure = null;
        for (String name : names) {
            Key key;
            try {
                key = unwrap(pkcs1, prefs.getString(name, null));
            } catch (Exception e) {
                failure = failure == null ? e : failure;
                continue;
            }
            if (key == null) {
                continue; // Already moved, or lost.
            }
            oaep = oaep != null ? oaep
                    : KeyCipherAlgorithm.RSA_ECB_OAEPwithSHA_256andMGF1Padding.keyCipher.apply(context, config);
            byte[] wrapped = oaep.wrap(key);
            Key check = oaep.unwrap(wrapped, StorageCipherImplementationGCM.KEY_ALGORITHM);
            if (!Arrays.equals(key.getEncoded(), check.getEncoded())) {
                throw new Exception("A data key of version 9 could not be moved, nothing was changed");
            }
            editor.putString(name, Base64.encodeToString(wrapped, Base64.DEFAULT));
        }
        if (oaep != null) {
            SafeCommit.commit(prefs, editor, "Failed to save key material to disk");
        }
        if (failure != null) {
            throw failure;
        }
    }

    /**
     * Keeps a data key that has to leave the name this version uses if it was wrapped with
     * version 9's RSA key: version 10 stored such keys under the same name.
     */
    static void keepReplacedKey(Context context, FlutterSecureStorageConfig config, SharedPreferences.Editor editor) {
        SharedPreferences prefs = prefs(context, config);
        String wrapped = prefs.getString(GCM_KEY, null);
        boolean isNeeded;
        try {
            isNeeded = wrapped != null
                    && unwrap(new KeyCipherImplementationRSA18(context, config), wrapped) != null;
        } catch (Exception e) {
            isNeeded = true;
        }
        if (isNeeded) {
            editor.putString(prefs.contains(LEGACY_V9_KEY) ? LEGACY_V9_KEY + BACKUP_SUFFIX : LEGACY_V9_KEY, wrapped);
        }
    }

    /**
     * Whether the OAEP key still protects a version 9 data key, see {@link #releaseBiometricAlias}.
     * Also true if that can't be checked now.
     */
    static boolean oaepKeyIsShared(Context context, FlutterSecureStorageConfig config) {
        SharedPreferences prefs = prefs(context, config);
        for (String name : names(prefs)) {
            try {
                if (!name.equals(GCM_KEY)
                        && unwrap(new ExistingOaepKey(context, config), prefs.getString(name, null)) != null) {
                    return true;
                }
            } catch (Exception e) {
                Log.w(TAG, "Could not check a stored data key", e);
                if (FailureClassifier.classify(e) != FailureClassifier.Verdict.KEY_LOST) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * Whether it is proven that no stored data key was wrapped with the OAEP key, although that
     * key can't be tested because it has no certificate.
     *
     * @param isUnfinished whether creating the OAEP key was interrupted, or failed
     */
    static boolean canSpareOaepKey(Context context, FlutterSecureStorageConfig config, boolean isUnfinished) {
        SharedPreferences prefs = prefs(context, config);
        KeyCipherImplementationRSA18 pkcs1 = new KeyCipherImplementationRSA18(context, config);
        KeyCipherImplementationRSA18 oaep = new ExistingOaepKey(context, config);
        for (String name : names(prefs)) {
            String wrapped = prefs.getString(name, null);
            boolean belongsToVersion9;
            try {
                belongsToVersion9 = unwrap(pkcs1, wrapped) != null;
            } catch (Exception e) {
                belongsToVersion9 = false;
            }
            if (!belongsToVersion9 && !(isUnfinished && isRejected(oaep, wrapped))) {
                return false;
            }
        }
        return true;
    }

    /** Whether {@code rsa} ran and found that {@code wrapped} is not for it. */
    private static boolean isRejected(KeyCipherImplementationRSA18 rsa, String wrapped) {
        try {
            rsa.unwrap(Base64.decode(wrapped, Base64.DEFAULT), StorageCipherImplementationGCM.KEY_ALGORITHM);
            return false;
        } catch (Exception e) {
            return StorageCipherFactory.isWrongKey(e);
        }
    }

    /** Deletes the version 9 data keys and their RSA key. */
    static void deleteVersion9Keys(Context context, FlutterSecureStorageConfig config) throws Exception {
        SharedPreferences prefs = prefs(context, config);
        SharedPreferences.Editor editor = prefs.edit();
        for (String name : new String[] {CBC_KEY, LEGACY_V9_KEY}) {
            editor.remove(name).remove(name + BACKUP_SUFFIX);
        }
        SafeCommit.commit(prefs, editor, "Failed to delete key material from disk");
        try {
            new KeyCipherImplementationRSA18(context, config).deleteKey();
        } catch (Exception e) {
            Log.w(TAG, "Could not delete the Keystore key of version 9", e); // It protects nothing now.
        }
    }

    /** The key of {@link KeyCipherImplementationRSAOAEP}, without creating it when it is missing. */
    private static final class ExistingOaepKey extends KeyCipherImplementationRSA18 {
        ExistingOaepKey(Context context, FlutterSecureStorageConfig config) {
            super(context, config);
        }

        @Override
        protected String keyAlias() {
            return context.getPackageName() + ".FlutterSecureStoragePluginKeyOAEP" + config.getKeyAliasSuffix();
        }

        @Override
        protected Cipher getRSACipher() throws Exception {
            return Cipher.getInstance("RSA/ECB/OAEPPadding", "AndroidKeyStoreBCWorkaround");
        }

        @Override
        protected AlgorithmParameterSpec getAlgorithmParameterSpec() {
            return new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA1, PSource.PSpecified.DEFAULT);
        }
    }
}

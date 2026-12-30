package com.it_nomads.fluttersecurestorage.ciphers;

import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyPermanentlyInvalidatedException;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import android.util.Log;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.it_nomads.fluttersecurestorage.FlutterSecureStorageConfig;

import java.security.InvalidAlgorithmParameterException;
import java.security.Key;
import java.security.KeyStore;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;

/**
 * The Keystore key that wraps the app key of a biometric store.
 *
 * <p>Nothing here overwrites a key that still protects an app key. Changing how the key is
 * unlocked creates a second key next to it ({@link #beginReplacement}) and only switches over
 * once the app key is stored under the new one ({@link #commitReplacement}).
 */
public class KeyCipherImplementationAES23 implements KeyCipher {

    private static final String TAG = "AESCipher23";
    private static final String KEYSTORE_PROVIDER_ANDROID = "AndroidKeyStore";
    private static final String KEY_POLICY_PREF = "KeyStoreAuthPolicy1";
    private static final String KEY_SLOT_PREF = "KeyStoreKeySlot1";
    private static final String SECOND_SLOT = "#2";
    private static final int KEY_SIZE = 256;

    private final String baseAlias;
    private final Context context;
    private final FlutterSecureStorageConfig config;

    public KeyCipherImplementationAES23(Context context, FlutterSecureStorageConfig config) {
        this.context = context;
        this.config = config;
        baseAlias = context.getPackageName() + ".FlutterSecureStoragePluginKey" + config.getKeyAliasSuffix();
    }

    @Override
    public byte[] wrap(Key key) throws UnsupportedOperationException {
        throw new UnsupportedOperationException("AES symmetric keys in AndroidKeyStore cannot wrap other keys");
    }

    @Override
    public Key unwrap(byte[] wrappedKey, String algorithm) throws UnsupportedOperationException {
        throw new UnsupportedOperationException("AES symmetric keys in AndroidKeyStore cannot unwrap other keys");
    }

    /** True if an app key is stored, which makes the Keystore key irreplaceable. */
    public boolean hasAppKey() {
        return StorageCipherImplementationAES23.hasApplicationKey(prefs());
    }

    /**
     * A cipher that unwraps the stored app key, or wraps a new one if there is none. It must be
     * authenticated as {@link #policy} says before use.
     */
    @Override
    public Cipher getCipher(Context context) throws Exception {
        return hasAppKey() ? unlockCipher() : createCipher(AuthPolicy.current(context, config));
    }

    /** False for keys made by versions up to 11.2.0, which need replacing: see {@link #keySpec}. */
    public boolean hasRecordedPolicy() {
        return prefs().contains(KEY_POLICY_PREF);
    }

    /** How the active key is unlocked, or null if that can't be determined. */
    @Nullable
    public AuthPolicy policy() {
        String recorded = prefs().getString(KEY_POLICY_PREF, null);
        if (recorded != null) {
            try {
                return AuthPolicy.valueOf(recorded);
            } catch (IllegalArgumentException e) {
                Log.w(TAG, "Unknown recorded key policy '" + recorded + "', asking the Keystore");
            }
        }
        try {
            Key key = loadKey(activeAlias());
            return key instanceof SecretKey ? readPolicy((SecretKey) key) : null;
        } catch (Exception e) {
            Log.w(TAG, "Could not read how the biometric key is unlocked", e);
            return null;
        }
    }

    // Keys created before the policy was recorded.
    private static AuthPolicy readPolicy(SecretKey key) throws Exception {
        SecretKeyFactory factory = SecretKeyFactory.getInstance(key.getAlgorithm(), KEYSTORE_PROVIDER_ANDROID);
        KeyInfo info = (KeyInfo) factory.getKeySpec(key, KeyInfo.class);
        if (!info.isUserAuthenticationRequired()) {
            return AuthPolicy.NONE;
        }
        boolean credential = Build.VERSION.SDK_INT >= Build.VERSION_CODES.R
                && (info.getUserAuthenticationType() & KeyProperties.AUTH_DEVICE_CREDENTIAL) != 0;
        return credential ? AuthPolicy.BIOMETRIC_OR_CREDENTIAL : AuthPolicy.BIOMETRIC;
    }

    /** A cipher that unwraps the stored app key. */
    @NonNull
    Cipher unlockCipher() throws Exception {
        AuthPolicy policy = policy();
        if ((policy != null ? policy : AuthPolicy.requested(config)).isHardwareDown(context)) {
            throw new BiometricUnavailableException("Biometric hardware temporarily unavailable");
        }
        Key key = KeystoreKeys.find(activeAlias());
        if (!(key instanceof SecretKey)) {
            throw new KeyLostException("The Keystore key that protects the stored data no longer exists");
        }
        String iv = prefs().getString(StorageCipherImplementationAES23.APP_KEY_IV_PREF, null);
        if (iv == null) {
            throw new KeyLostException("The IV of the stored app key is missing");
        }
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, Base64.decode(iv, Base64.DEFAULT)));
        return cipher;
    }

    /** A cipher that wraps a first app key, with a Keystore key that follows {@code policy}. */
    @NonNull
    public Cipher createCipher(AuthPolicy policy) throws Exception {
        String alias = activeAlias();
        Key existing = loadKey(alias);
        if (existing instanceof SecretKey && hasRecordedPolicy() && policy() == policy) {
            try {
                return encryptCipher(existing);
            } catch (KeyPermanentlyInvalidatedException e) {
                Log.i(TAG, "Replacing an invalidated key that protects nothing yet");
            }
        }
        // Until the new key exists, the Keystore is the only truth about how it is unlocked.
        commit(prefs().edit().remove(KEY_POLICY_PREF));
        AuthPolicy applied = policy;
        try {
            generateKey(alias, policy);
        } catch (BiometricUnavailableException e) {
            if (config.getEnforceBiometrics()) {
                throw e;
            }
            Log.w(TAG, "The Keystore refuses a biometric key on this device; continuing without "
                    + "authentication (enforceBiometrics=false)", e);
            applied = AuthPolicy.NONE;
            generateKey(alias, applied);
        }
        commit(prefs().edit().putString(KEY_POLICY_PREF, applied.name()));
        return encryptCipher(loadKey(alias));
    }

    /**
     * Creates a second key that follows {@code policy}. The active key and app key stay as they
     * are until {@link #commitReplacement}.
     */
    @NonNull
    public Cipher beginReplacement(AuthPolicy policy) throws Exception {
        String alias = inactiveAlias();
        generateKey(alias, policy);
        return encryptCipher(loadKey(alias));
    }

    /** Stores {@code appKey} under the key from {@link #beginReplacement} and switches to it. */
    public void commitReplacement(Cipher authenticatedCipher, byte[] appKey, AuthPolicy policy) throws Exception {
        String replaced = activeAlias();
        String slot = replaced.equals(baseAlias) ? SECOND_SLOT : "";
        SharedPreferences.Editor editor = prefs().edit();
        StorageCipherImplementationAES23.putWrappedAppKey(editor, authenticatedCipher, appKey);
        commit(editor.putString(KEY_SLOT_PREF, slot).putString(KEY_POLICY_PREF, policy.name()));
        try {
            keyStore().deleteEntry(replaced);
        } catch (Exception e) {
            Log.w(TAG, "Could not delete the replaced key", e);
        }
    }

    /** Deletes the Keystore key and the app key it protects. */
    @Override
    public void deleteKey() throws Exception {
        commit(prefs().edit()
                .remove(StorageCipherImplementationAES23.APP_KEY_PREF)
                .remove(StorageCipherImplementationAES23.APP_KEY_IV_PREF)
                .remove(KEY_POLICY_PREF)
                .remove(KEY_SLOT_PREF));
        KeyStore keyStore = keyStore();
        keyStore.deleteEntry(baseAlias);
        keyStore.deleteEntry(baseAlias + SECOND_SLOT);
    }

    private String activeAlias() {
        return baseAlias + prefs().getString(KEY_SLOT_PREF, "");
    }

    private String inactiveAlias() {
        return activeAlias().equals(baseAlias) ? baseAlias + SECOND_SLOT : baseAlias;
    }

    private SharedPreferences prefs() {
        return context.getSharedPreferences(config.getEffectiveKeyStoragePrefsName(), Context.MODE_PRIVATE);
    }

    private static void commit(SharedPreferences.Editor editor) throws Exception {
        if (!editor.commit()) {
            throw new Exception("Failed to save key material to disk");
        }
    }

    private static KeyStore keyStore() throws Exception {
        return KeystoreKeys.open();
    }

    @Nullable
    private static Key loadKey(String alias) throws Exception {
        return keyStore().getKey(alias, null);
    }

    private static Cipher encryptCipher(Key key) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher;
    }

    private void generateKey(String alias, AuthPolicy policy) throws Exception {
        if (policy == AuthPolicy.NONE) {
            Log.w(TAG, "Creating a key without user authentication (enforceBiometrics=false).");
        }
        keyStore().deleteEntry(alias);
        if (isStrongBoxAvailable()) {
            try {
                generateKey(alias, policy, true);
                return;
            } catch (BiometricUnavailableException e) {
                throw e;
            } catch (Exception e) {
                Log.w(TAG, "Key generation failed with StrongBox. Retrying without StrongBox.", e);
            }
        }
        generateKey(alias, policy, false);
    }

    private void generateKey(String alias, AuthPolicy policy, boolean strongBox) throws Exception {
        KeyGenerator keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER_ANDROID);
        try {
            keyGenerator.init(keySpec(alias, policy, strongBox));
            keyGenerator.generateKey();
        } catch (InvalidAlgorithmParameterException | IllegalStateException e) {
            if (policy.needsPrompt() && hasIllegalState(e)) {
                // "At least one biometric must be enrolled to create keys requiring user
                // authentication for every use": the enrolled biometric is too weak for keys.
                throw new BiometricUnavailableException("The Keystore refused the key: " + e.getMessage());
            }
            throw e;
        }
    }

    private static boolean hasIllegalState(Throwable e) {
        return e instanceof IllegalStateException || e.getCause() instanceof IllegalStateException;
    }

    private static KeyGenParameterSpec keySpec(String alias, AuthPolicy policy, boolean strongBox) {
        KeyGenParameterSpec.Builder builder = new KeyGenParameterSpec.Builder(
                alias, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(KEY_SIZE)
                .setUserAuthenticationRequired(policy.needsPrompt());

        if (policy.needsPrompt()) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                builder.setUserAuthenticationParameters(0, policy.acceptsCredential()
                        ? KeyProperties.AUTH_DEVICE_CREDENTIAL | KeyProperties.AUTH_BIOMETRIC_STRONG
                        : KeyProperties.AUTH_BIOMETRIC_STRONG);
            } else {
                configureLegacyAuth(builder);
            }
            builder.setInvalidatedByBiometricEnrollment(true);
            // Never add setUnlockedDeviceRequired(true). Android 12 to 14 then pass the token of the
            // latest device unlock to the key, and after a PIN unlock a Samsung A55 (Android 14)
            // refused a biometric-only key before any prompt.
        }
        if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setIsStrongBoxBacked(true);
        }
        return builder.build();
    }

    /** Separate function due to build procedure still marking this as deprecated. */
    @SuppressWarnings({"deprecation", "RedundantSuppression"})
    private static void configureLegacyAuth(KeyGenParameterSpec.Builder builder) {
        builder.setUserAuthenticationValidityDurationSeconds(-1);
    }

    private boolean isStrongBoxAvailable() {
        return Build.VERSION.SDK_INT >= Build.VERSION_CODES.P
                && context.getPackageManager().hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE);
    }
}

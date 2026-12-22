package com.it_nomads.fluttersecurestorage.ciphers;

import android.content.Context;
import android.content.SharedPreferences;
import android.util.Base64;

import com.it_nomads.fluttersecurestorage.FlutterSecureStorageConfig;

import java.security.Key;
import java.security.SecureRandom;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public class StorageCipherImplementationAES23 implements StorageCipher {
    private static final int keySize = 32;
    static final int IV_SIZE = 12;
    private static final int AUTHENTICATION_TAG_SIZE = 128;
    private static final String KEY_ALGORITHM = "AES";
    private static final String KEYSTORE_IV_NAME = "BVGhpcyBpcyB0aGUga2V5IGZvciBhIHNlY3VyZSBzdG9yYWdlIEFFUyBLZXkK";
    static final String APP_KEY_PREF = KEYSTORE_IV_NAME;
    static final String APP_KEY_IV_PREF = "KeyStoreIV1";
    private final String keyStoragePrefsName;
    private final Cipher cipher;
    private final SecureRandom secureRandom;
    private final Key secretKey;

    public StorageCipherImplementationAES23(Context context, KeyCipher ignoredKeyCipher, Cipher cipher, FlutterSecureStorageConfig config) throws Exception {
        keyStoragePrefsName = config.getEffectiveKeyStoragePrefsName();
        secureRandom = new SecureRandom();
        this.secretKey = loadOrGenerateApplicationKey(context, cipher);
        this.cipher = getCipher();
    }

    static boolean hasApplicationKey(SharedPreferences preferences) {
        return preferences.contains(KEYSTORE_IV_NAME);
    }

    private SecretKey loadOrGenerateApplicationKey(Context context, Cipher biometricCipher) throws Exception {
        final Cipher cipher = (biometricCipher != null) ? biometricCipher : getCipher();
        assert (cipher != null);
        SharedPreferences preferences = context.getSharedPreferences(keyStoragePrefsName, Context.MODE_PRIVATE);
        String encryptedAppKeyBase64 = preferences.getString(KEYSTORE_IV_NAME, null);

        if (encryptedAppKeyBase64 != null) {
            // Decrypt existing key - may throw BadPaddingException, IllegalBlockSizeException if algorithm changed
            byte[] encryptedAppKey = Base64.decode(encryptedAppKeyBase64, Base64.DEFAULT);
            byte[] appKey = cipher.doFinal(encryptedAppKey);
            if (appKey.length != keySize) {
                throw new KeyLostException("The stored app key is damaged");
            }
            return new SecretKeySpec(appKey, KEY_ALGORITHM);
        }

        // No stored key - generate new one (first initialization)
        byte[] appKey = generateIV(keySize);
        SecretKey secretKey = new SecretKeySpec(appKey, KEY_ALGORITHM);
        SharedPreferences.Editor editor = preferences.edit();
        putWrappedAppKey(editor, cipher, appKey);
        // On disk before any data that needs it.
        if (!editor.commit()) {
            throw new Exception("Failed to save key material to disk");
        }

        return secretKey;
    }

    /**
     * Wraps {@code appKey} and stores it with the IV that unwraps it. They only work together, so
     * they are always written together.
     */
    static void putWrappedAppKey(SharedPreferences.Editor editor, Cipher authenticatedCipher, byte[] appKey) throws Exception {
        byte[] iv = authenticatedCipher.getIV();
        byte[] wrapped = authenticatedCipher.doFinal(appKey);
        editor.putString(APP_KEY_PREF, Base64.encodeToString(wrapped, Base64.DEFAULT))
                .putString(APP_KEY_IV_PREF, Base64.encodeToString(iv, Base64.DEFAULT));
    }

    /** The raw key, for wrapping it again. */
    public byte[] appKey() {
        return secretKey.getEncoded();
    }

    @Override
    public void deleteKey(Context context) {
        SharedPreferences preferences = context.getSharedPreferences(keyStoragePrefsName, Context.MODE_PRIVATE);
        preferences.edit().remove(KEYSTORE_IV_NAME).apply();
    }

    protected Cipher getCipher() throws Exception {
        return Cipher.getInstance("AES/GCM/NoPadding");
    }

    @Override
    public byte[] encrypt(byte[] input) throws Exception {
        byte[] iv = generateIV(IV_SIZE);

        GCMParameterSpec spec = new GCMParameterSpec(AUTHENTICATION_TAG_SIZE, iv);
        cipher.init(Cipher.ENCRYPT_MODE, secretKey, spec);

        byte[] payload = cipher.doFinal(input);

        byte[] combined = new byte[iv.length + payload.length];

        System.arraycopy(iv, 0, combined, 0, iv.length);
        System.arraycopy(payload, 0, combined, iv.length, payload.length);

        return combined;
    }

    @Override
    public byte[] decrypt(byte[] input) throws Exception {
        byte[] iv = new byte[IV_SIZE];
        System.arraycopy(input, 0, iv, 0, iv.length);
        int payloadSize = input.length - IV_SIZE;
        byte[] payload = new byte[payloadSize];
        System.arraycopy(input, iv.length, payload, 0, payloadSize);

        GCMParameterSpec spec = new GCMParameterSpec(AUTHENTICATION_TAG_SIZE, iv);
        cipher.init(Cipher.DECRYPT_MODE, secretKey, spec);

        return cipher.doFinal(payload);
    }

    public byte[] generateIV(int size) {
        byte[] iv = new byte[size];
        secureRandom.nextBytes(iv);
        return iv;
    }

}

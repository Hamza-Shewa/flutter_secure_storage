package io.github.hamzashewa.enhancedsecurestorage;

import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;

import java.nio.charset.StandardCharsets;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.MGF1ParameterSpec;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;

/** Writes keys and values the way version 9.2.4 did. */
final class Version9 {
    static final String CBC_KEY = "VGhpcyBpcyB0aGUga2V5IGZvciBhIHNlY3VyZSBzdG9yYWdlIEFFUyBLZXkK";
    static final String MISTYPED_GCM_KEY = "VGhpcyBpcyB0aGUga2V5IGZvcihBIHNlY3XyZZBzdG9yYWdlIEFFUyBLZXkK";
    static final String PKCS1 = "RSA_ECB_PKCS1Padding";
    static final String OAEP = "RSA_ECB_OAEPwithSHA_256andMGF1Padding";
    static final String CBC = "AES_CBC_PKCS7Padding";
    static final String GCM = "AES_GCM_NoPadding";

    private final StoreHarness store;
    private final byte[] dataKey = new byte[16];
    private final boolean gcm;

    /** @param keyName where the wrapped data key goes; that depends on the version as well */
    Version9(StoreHarness store, String keyCipher, String storageCipher, String keyName) throws Exception {
        this.store = store;
        gcm = GCM.equals(storageCipher);
        new SecureRandom().nextBytes(dataKey);
        boolean oaep = OAEP.equals(keyCipher);
        String alias = alias(store) + (oaep ? "OAEP" : "");
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA", "AndroidKeyStore");
        generator.initialize(new KeyGenParameterSpec.Builder(alias,
                KeyProperties.PURPOSE_DECRYPT | KeyProperties.PURPOSE_ENCRYPT).build());
        generator.generateKeyPair();
        KeyStore keyStore = KeyStore.getInstance("AndroidKeyStore");
        keyStore.load(null);
        Cipher rsa = Cipher.getInstance(oaep ? "RSA/ECB/OAEPPadding" : "RSA/ECB/PKCS1Padding", "AndroidKeyStoreBCWorkaround");
        AlgorithmParameterSpec spec = oaep
                ? new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA1, PSource.PSpecified.DEFAULT) : null;
        rsa.init(Cipher.WRAP_MODE, keyStore.getCertificate(alias).getPublicKey(), spec);
        store.keys().edit().putString(keyName,
                Base64.encodeToString(rsa.wrap(new SecretKeySpec(dataKey, "AES")), Base64.DEFAULT)).commit();
    }

    /** Version 9 without any options. */
    static Version9 defaults(StoreHarness store) throws Exception {
        return new Version9(store, PKCS1, CBC, CBC_KEY);
    }

    static String alias(StoreHarness store) {
        return store.context.getPackageName() + ".FlutterSecureStoragePluginKey";
    }

    Version9 write(String key, String value) throws Exception {
        return write(store.data(), StoreHarness.PREFIX, key, value);
    }

    Version9 write(SharedPreferences data, String prefix, String key, String value) throws Exception {
        byte[] iv = new byte[gcm ? 12 : 16];
        new SecureRandom().nextBytes(iv);
        Cipher aes = Cipher.getInstance(gcm ? "AES/GCM/NoPadding" : "AES/CBC/PKCS7Padding");
        aes.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(dataKey, "AES"),
                gcm ? new GCMParameterSpec(128, iv) : new IvParameterSpec(iv));
        byte[] encrypted = aes.doFinal(value.getBytes(StandardCharsets.UTF_8));
        byte[] stored = new byte[iv.length + encrypted.length];
        System.arraycopy(iv, 0, stored, 0, iv.length);
        System.arraycopy(encrypted, 0, stored, iv.length, encrypted.length);
        data.edit().putString(prefix + "_" + key, Base64.encodeToString(stored, 0)).commit();
        return this;
    }

    static void putMarkers(SharedPreferences prefs, String keyCipher, String storageCipher) {
        prefs.edit().putString("FlutterSecureSAlgorithmKey", keyCipher)
                .putString("FlutterSecureSAlgorithmStorage", storageCipher).commit();
    }
}

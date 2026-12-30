package com.it_nomads.fluttersecurestorage.ciphers;

import android.content.Context;

import com.it_nomads.fluttersecurestorage.FlutterSecureStorageConfig;

import java.security.Key;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.UnrecoverableKeyException;
import java.security.cert.Certificate;
import java.security.spec.AlgorithmParameterSpec;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

/**
 * The RSA key that version 9 wrapped its data key with. Only for reading: a missing key is not
 * created, and nothing new is wrapped with it.
 *
 * <p>The biometric key uses the same alias, so an AES key found there is not this key.
 */
class KeyCipherImplementationRSA18 implements KeyCipher {

    private static final String KEYSTORE_PROVIDER_ANDROID = "AndroidKeyStore";
    private static final String AUTH_INVALIDATED = "User changed or deleted their auth credentials";

    protected final Context context;
    protected final FlutterSecureStorageConfig config;

    KeyCipherImplementationRSA18(Context context, FlutterSecureStorageConfig config) {
        this.context = context;
        this.config = config;
    }

    protected String keyAlias() {
        return context.getPackageName() + ".FlutterSecureStoragePluginKey" + config.getKeyAliasSuffix();
    }

    protected Cipher getRSACipher() throws Exception {
        return Cipher.getInstance("RSA/ECB/PKCS1Padding", "AndroidKeyStoreBCWorkaround");
    }

    protected AlgorithmParameterSpec getAlgorithmParameterSpec() {
        return null;
    }

    /** False only if the key is really gone; a Keystore that can't answer throws. */
    boolean exists() throws Exception {
        try {
            return keyStore().getKey(keyAlias(), null) instanceof PrivateKey;
        } catch (UnrecoverableKeyException e) {
            if (AUTH_INVALIDATED.equals(e.getMessage())) {
                return false; // Only the biometric key can be invalidated.
            }
            throw e;
        }
    }

    /** Whether the key can unwrap what was wrapped for it. */
    boolean works() {
        try {
            byte[] probe = new byte[16];
            new SecureRandom().nextBytes(probe);
            Certificate certificate = keyStore().getCertificate(keyAlias());
            Cipher cipher = getRSACipher();
            cipher.init(Cipher.WRAP_MODE, certificate.getPublicKey(), getAlgorithmParameterSpec());
            byte[] wrapped = cipher.wrap(new SecretKeySpec(probe, "AES"));
            return Arrays.equals(probe, unwrap(wrapped, "AES").getEncoded());
        } catch (Exception e) {
            return false;
        }
    }

    @Override
    public Key unwrap(byte[] wrappedKey, String algorithm) throws Exception {
        Cipher cipher = getRSACipher();
        cipher.init(Cipher.UNWRAP_MODE, keyStore().getKey(keyAlias(), null), getAlgorithmParameterSpec());
        return cipher.unwrap(wrappedKey, algorithm, Cipher.SECRET_KEY);
    }

    @Override
    public byte[] wrap(Key key) {
        throw new UnsupportedOperationException("This key is only used to read old data");
    }

    @Override
    public Cipher getCipher(Context context) {
        return null;
    }

    @Override
    public void deleteKey() throws Exception {
        if (exists()) {
            keyStore().deleteEntry(keyAlias());
        }
    }

    private static KeyStore keyStore() throws Exception {
        KeyStore keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER_ANDROID);
        keyStore.load(null);
        return keyStore;
    }
}

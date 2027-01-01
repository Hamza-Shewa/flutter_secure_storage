package io.github.hamzashewa.enhancedsecurestorage.ciphers;

import android.os.SystemClock;

import androidx.annotation.Nullable;

import java.security.Key;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;

/** Keystore lookups that don't mistake an outage for a missing key. */
public final class KeystoreKeys {

    public static final long RETRY_DELAY_MS = 100;
    private static final int LOOKUPS = 3;

    private KeystoreKeys() {}

    static KeyStore open() throws Exception {
        KeyStore keyStore = KeyStore.getInstance("AndroidKeyStore");
        keyStore.load(null);
        return keyStore;
    }

    /** Whether one lookup finds the key. False can also mean that the Keystore can't be reached. */
    public static boolean seesKey(String alias) throws Exception {
        return open().getKey(alias, null) != null;
    }

    /** False once repeated lookups agree that the key under {@code alias} has no certificate. */
    static boolean hasCertificate(String alias) throws Exception {
        for (int lookup = 1; lookup <= LOOKUPS; lookup++) {
            if (open().getCertificate(alias) != null) {
                return true;
            }
            SystemClock.sleep(RETRY_DELAY_MS * lookup);
        }
        return false;
    }

    /**
     * The key under {@code alias}, or null once repeated lookups agree that there is none. Before
     * Android 12 a Keystore that can't be reached also answers that there is no key.
     */
    @Nullable
    public static Key find(String alias) throws Exception {
        for (int lookup = 1; ; lookup++) {
            KeyStore keyStore = open();
            Key key = keyStore.getKey(alias, null);
            if (key != null) {
                return key;
            }
            if (lookup == LOOKUPS) {
                if (keyStore.isKeyEntry(alias)) {
                    throw new Exception("The Keystore has the key but can't load it now");
                }
                return null;
            }
            SystemClock.sleep(RETRY_DELAY_MS * lookup);
        }
    }

    /** Whether the AES key under {@code alias}, which needs no authentication, decrypts what it encrypts. */
    public static boolean aesKeyWorks(String alias) {
        try {
            byte[] probe = new byte[16];
            new SecureRandom().nextBytes(probe);
            Key key = open().getKey(alias, null);
            Cipher encrypt = Cipher.getInstance("AES/GCM/NoPadding");
            encrypt.init(Cipher.ENCRYPT_MODE, key);
            byte[] encrypted = encrypt.doFinal(probe);
            Cipher decrypt = Cipher.getInstance("AES/GCM/NoPadding");
            decrypt.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, encrypt.getIV()));
            return Arrays.equals(probe, decrypt.doFinal(encrypted));
        } catch (Exception e) {
            return false;
        }
    }
}

package com.it_nomads.fluttersecurestorage.ciphers;

import android.os.SystemClock;

import androidx.annotation.Nullable;

import java.security.Key;
import java.security.KeyStore;

/** Keystore lookups that don't mistake an outage for a missing key. */
final class KeystoreKeys {

    static final long RETRY_DELAY_MS = 100;
    private static final int LOOKUPS = 3;

    private KeystoreKeys() {}

    static KeyStore open() throws Exception {
        KeyStore keyStore = KeyStore.getInstance("AndroidKeyStore");
        keyStore.load(null);
        return keyStore;
    }

    /**
     * The key under {@code alias}, or null once repeated lookups agree that there is none. Before
     * Android 12 a Keystore that can't be reached also answers that there is no key.
     */
    @Nullable
    static Key find(String alias) throws Exception {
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
}

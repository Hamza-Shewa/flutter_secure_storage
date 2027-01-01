package io.github.hamzashewa.enhancedsecurestorage;

import io.github.hamzashewa.enhancedsecurestorage.ciphers.AuthPolicy;

import javax.crypto.Cipher;

/** Shows the prompt that unlocks one Keystore cipher. */
interface BiometricAuthenticator {

    /**
     * Asks the user to unlock {@code cipher}, whose key follows {@code policy}. The callback runs
     * exactly once, on the thread that runs the storage operations.
     */
    void authenticate(Cipher cipher, AuthPolicy policy, FlutterSecureStorageConfig config,
                      SecurePreferencesCallback<Cipher> callback) throws Exception;

    /**
     * Dismisses the prompt this object has on screen, if any. Its callback has run when this
     * returns.
     */
    void cancel();
}

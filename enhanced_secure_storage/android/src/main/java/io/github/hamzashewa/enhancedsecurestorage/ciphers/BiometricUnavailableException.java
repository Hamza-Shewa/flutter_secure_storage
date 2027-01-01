package io.github.hamzashewa.enhancedsecurestorage.ciphers;

/**
 * Authentication is needed but can't happen right now. Says nothing about the stored data, which
 * must be left alone.
 */
public final class BiometricUnavailableException extends Exception {
    public BiometricUnavailableException(String reason) {
        super("BIOMETRIC_UNAVAILABLE: " + reason);
    }
}

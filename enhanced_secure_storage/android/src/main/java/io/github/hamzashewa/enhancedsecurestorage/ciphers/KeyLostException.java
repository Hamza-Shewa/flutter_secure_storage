package io.github.hamzashewa.enhancedsecurestorage.ciphers;

/** The key that protects the stored data is gone for good, so the data can't be decrypted again. */
public final class KeyLostException extends Exception {
    public KeyLostException(String message) {
        super(message);
    }

    public KeyLostException(String message, Throwable cause) {
        super(message, cause);
    }
}

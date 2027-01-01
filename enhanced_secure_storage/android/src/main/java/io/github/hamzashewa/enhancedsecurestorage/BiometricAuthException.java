package io.github.hamzashewa.enhancedsecurestorage;

/**
 * The prompt ended without unlocking anything: cancelled, timed out, locked out. The message is
 * "Biometric authentication error [code]: text", the format the Dart side parses the code from.
 */
final class BiometricAuthException extends Exception {
    BiometricAuthException(int errorCode, CharSequence errorText) {
        super("Biometric authentication error [" + errorCode + "]: " + errorText);
    }
}

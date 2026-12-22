package com.it_nomads.fluttersecurestorage;

import android.os.Build;
import android.security.KeyStoreException;
import android.security.keystore.KeyPermanentlyInvalidatedException;
import android.security.keystore.UserNotAuthenticatedException;

import com.it_nomads.fluttersecurestorage.ciphers.BiometricUnavailableException;
import com.it_nomads.fluttersecurestorage.ciphers.KeyLostException;

import java.security.UnrecoverableKeyException;

import javax.crypto.BadPaddingException;

/** Decides whether a failure to open a store says anything about the data in it. */
final class FailureClassifier {

    private static final String INVALIDATED_MESSAGE = "User changed or deleted their auth credentials";

    enum Verdict {
        /** The same call can succeed later. */
        TEMPORARY,
        /** The key is gone: the data can never be decrypted again. */
        KEY_LOST,
        /** No proof either way, so the data must be kept. */
        UNKNOWN
    }

    private FailureClassifier() {}

    static Verdict classify(Throwable failure) {
        boolean lost = false;
        Throwable cause = failure;
        for (int depth = 0; cause != null && depth < 20; depth++, cause = cause.getCause()) {
            if (isTemporary(cause)) {
                return Verdict.TEMPORARY;
            }
            lost |= isLost(cause);
        }
        return lost ? Verdict.KEY_LOST : Verdict.UNKNOWN;
    }

    private static boolean isTemporary(Throwable e) {
        return e instanceof BiometricAuthException
                || e instanceof BiometricUnavailableException
                || e instanceof UserNotAuthenticatedException
                || (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU
                        && e instanceof KeyStoreException
                        && ((KeyStoreException) e).isTransientFailure());
    }

    private static boolean isLost(Throwable e) {
        return e instanceof KeyLostException
                || e instanceof KeyPermanentlyInvalidatedException
                || e instanceof BadPaddingException
                // KeyStore.getKey turns a KeyPermanentlyInvalidatedException into this one and keeps
                // only the message.
                || (e instanceof UnrecoverableKeyException && INVALIDATED_MESSAGE.equals(e.getMessage()))
                || isCorrupted(e);
    }

    private static boolean isCorrupted(Throwable e) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            return e instanceof KeyStoreException
                    && ((KeyStoreException) e).getNumericErrorCode() == KeyStoreException.ERROR_KEY_CORRUPTED;
        }
        // The class isn't public there, but its message is fixed.
        return "Invalid key blob".equals(e.getMessage());
    }
}

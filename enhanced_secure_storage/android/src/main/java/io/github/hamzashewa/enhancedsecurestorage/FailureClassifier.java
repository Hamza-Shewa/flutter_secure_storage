package io.github.hamzashewa.enhancedsecurestorage;

import android.os.Build;
import android.security.KeyStoreException;
import android.security.keystore.KeyPermanentlyInvalidatedException;
import android.security.keystore.UserNotAuthenticatedException;

import androidx.annotation.RequiresApi;

import io.github.hamzashewa.enhancedsecurestorage.ciphers.BiometricUnavailableException;
import io.github.hamzashewa.enhancedsecurestorage.ciphers.KeyLostException;

import java.security.UnrecoverableKeyException;
import java.util.Arrays;
import java.util.List;

import javax.crypto.BadPaddingException;

/** Decides whether a failure to open a store says anything about the data in it. */
public final class FailureClassifier {

    // By name, because the first is new in Android 12 and the second is hidden.
    private static final List<String> BUSY_EXCEPTIONS = Arrays.asList(
            "android.security.keystore.BackendBusyException",
            "android.security.keystore.KeyStoreConnectException");

    private static final String INVALIDATED_MESSAGE = "User changed or deleted their auth credentials";

    public enum Verdict {
        /** The same call can succeed later. */
        TEMPORARY,
        /** The key is gone: the data can never be decrypted again. */
        KEY_LOST,
        /** No proof either way, so the data must be kept. */
        UNKNOWN
    }

    private FailureClassifier() {}

    public static Verdict classify(Throwable failure) {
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
                || BUSY_EXCEPTIONS.contains(e.getClass().getName())
                || (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU
                        && e instanceof KeyStoreException
                        && isTemporary((KeyStoreException) e));
    }

    @RequiresApi(Build.VERSION_CODES.TIRAMISU)
    private static boolean isTemporary(KeyStoreException e) {
        return e.isTransientFailure()
                // Among others the lost connection to the Keystore service.
                || e.getNumericErrorCode() == KeyStoreException.ERROR_INTERNAL_SYSTEM_ERROR;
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
        // By name, because the class isn't public before Android 13.
        if (!e.getClass().getName().equals("android.security.KeyStoreException")) {
            return false;
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU
                && ((KeyStoreException) e).getNumericErrorCode() == KeyStoreException.ERROR_KEY_CORRUPTED) {
            return true;
        }
        // The public code for an invalid blob is the same as for any other KeyMint failure. The
        // message is fixed, but Android 13 and up add details after it.
        String message = e.getMessage();
        return message != null
                && (message.startsWith("Invalid key blob") || message.startsWith("Key blob corrupted"));
    }
}

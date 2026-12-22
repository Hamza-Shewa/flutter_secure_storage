package com.it_nomads.fluttersecurestorage;

import android.content.Context;
import android.hardware.biometrics.BiometricPrompt;
import android.os.Build;
import android.os.CancellationSignal;

import com.it_nomads.fluttersecurestorage.ciphers.AuthPolicy;
import com.it_nomads.fluttersecurestorage.ciphers.BiometricUnavailableException;

import java.util.concurrent.Executor;

import javax.crypto.Cipher;

/** The framework's BiometricPrompt. */
final class SystemBiometricAuthenticator implements BiometricAuthenticator {

    private final Context context;
    private final Executor executor;
    private CancellationSignal cancellation;

    /** @param executor runs the callbacks; must be the thread that runs the storage operations. */
    SystemBiometricAuthenticator(Context context, Executor executor) {
        this.context = context;
        this.executor = executor;
    }

    @Override
    public void authenticate(Cipher cipher, AuthPolicy policy, FlutterSecureStorageConfig config,
                             SecurePreferencesCallback<Cipher> callback) throws Exception {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
            throw new BiometricUnavailableException("Biometric authentication requires Android 9 (API 28) or higher");
        }

        // Success, error and the negative button each complete the operation through here,
        // once: the framework prompt reports its negative button only to the button's listener.
        BiometricPromptOutcome<Cipher> outcome = new BiometricPromptOutcome<>(callback);

        BiometricPrompt.Builder builder = new BiometricPrompt.Builder(context)
                .setTitle(config.getBiometricPromptTitle())
                .setSubtitle(config.getPrefOptionBiometricPromptSubtitle());
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            builder.setAllowedAuthenticators(policy.authenticators());
        }
        if (!policy.acceptsCredential()) {
            // Required without a credential fallback, and not allowed with one.
            String text = config.getBiometricPromptNegativeButton();
            builder.setNegativeButton(text, executor, (dialog, which) -> outcome.negativeButton(text));
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setConfirmationRequired(config.isBiometricConfirmationRequired());
        }

        cancellation = new CancellationSignal();
        builder.build().authenticate(new BiometricPrompt.CryptoObject(cipher), cancellation, executor,
                new BiometricPrompt.AuthenticationCallback() {
                    @Override
                    public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result) {
                        outcome.succeeded(cipher);
                    }

                    @Override
                    public void onAuthenticationError(int errorCode, CharSequence errString) {
                        outcome.failed(errorCode, errString);
                    }
                });
    }

    @Override
    public void cancel() {
        if (cancellation != null) {
            cancellation.cancel();
            cancellation = null;
        }
    }
}

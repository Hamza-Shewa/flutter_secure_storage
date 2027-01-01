package io.github.hamzashewa.enhancedsecurestorage;

import android.app.ActivityManager;
import android.content.Context;
import android.hardware.biometrics.BiometricPrompt;
import android.os.Build;
import android.os.CancellationSignal;

import io.github.hamzashewa.enhancedsecurestorage.ciphers.AuthPolicy;
import io.github.hamzashewa.enhancedsecurestorage.ciphers.BiometricUnavailableException;

import java.util.concurrent.Executor;

import javax.crypto.Cipher;

/** The framework's BiometricPrompt. */
final class SystemBiometricAuthenticator implements BiometricAuthenticator {

    /** {@code BiometricPrompt.BIOMETRIC_ERROR_CANCELED}. */
    private static final int ERROR_CANCELED = 5;

    private final Context context;
    private final Executor executor;
    private CancellationSignal cancellation;
    private BiometricPromptOutcome<Cipher> latest;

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

        failInBackground();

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
        latest = outcome;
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

    /**
     * Android 9 to 11 ignore a prompt from an app in the background without calling back, and the
     * operation would wait forever. This is the same check as the system's. Later versions report
     * the same error.
     */
    private static void failInBackground() throws BiometricAuthException {
        if (Build.VERSION.SDK_INT > Build.VERSION_CODES.R) {
            return;
        }
        ActivityManager.RunningAppProcessInfo process = new ActivityManager.RunningAppProcessInfo();
        ActivityManager.getMyMemoryState(process);
        if (process.importance > ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND_SERVICE) {
            throw new BiometricAuthException(ERROR_CANCELED, "The app is not in the foreground");
        }
    }

    @Override
    public void cancel() {
        // Android 9 and 10 cancel whichever prompt is open, so not when ours has already ended:
        // it could be the one of another engine.
        if (latest != null && !latest.isCompleted()) {
            cancellation.cancel();
            // Don't rely on the system to report it, the operations of other engines are waiting.
            latest.failed(ERROR_CANCELED, "The prompt was dismissed because the app closed");
        }
    }
}

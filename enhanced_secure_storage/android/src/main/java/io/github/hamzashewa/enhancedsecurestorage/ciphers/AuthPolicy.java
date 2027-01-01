package io.github.hamzashewa.enhancedsecurestorage.ciphers;

import android.app.KeyguardManager;
import android.content.Context;
import android.hardware.biometrics.BiometricManager;
import android.hardware.fingerprint.FingerprintManager;
import android.os.Build;

import androidx.annotation.Nullable;
import androidx.annotation.RequiresApi;

import io.github.hamzashewa.enhancedsecurestorage.FlutterSecureStorageConfig;

/**
 * What unlocks the biometric key. Key generation and the prompt both follow this one decision:
 * a prompt that accepts something the key doesn't would succeed and still leave the key locked.
 */
public enum AuthPolicy {
    /** No authentication. Only used when enforceBiometrics is off and there is nothing to ask for. */
    NONE,
    /** Class 3 biometric only. */
    BIOMETRIC,
    /** Class 3 biometric, or the device PIN, pattern or password. Android 11 and up. */
    BIOMETRIC_OR_CREDENTIAL;

    public boolean needsPrompt() {
        return this != NONE;
    }

    public boolean acceptsCredential() {
        return this == BIOMETRIC_OR_CREDENTIAL;
    }

    /** What the options ask for, whether or not this device can do it. */
    public static AuthPolicy requested(FlutterSecureStorageConfig config) {
        // Before Android 11 a key that is unlocked per use can't accept the device credential.
        return Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && !config.isStrongBiometricOnly()
                ? BIOMETRIC_OR_CREDENTIAL
                : BIOMETRIC;
    }

    /**
     * What applies on this device now. Falls back to {@link #NONE} only when enforceBiometrics
     * is off.
     */
    public static AuthPolicy current(Context context, FlutterSecureStorageConfig config)
            throws BiometricUnavailableException {
        AuthPolicy requested = requested(config);
        String reason = unavailableReason(context, requested);
        if (reason == null) {
            return requested;
        }
        if (config.getEnforceBiometrics()) {
            throw new BiometricUnavailableException(reason);
        }
        return NONE;
    }

    /** Why this policy can't be satisfied on this device now, or null if it can. */
    @Nullable
    public String unavailableReason(Context context) throws BiometricUnavailableException {
        return unavailableReason(context, this);
    }

    @Nullable
    private static String unavailableReason(Context context, AuthPolicy policy) throws BiometricUnavailableException {
        if (policy == NONE) {
            return null;
        }
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
            return "Biometric authentication requires Android 9 (API 28) or higher";
        }
        if (!isDeviceSecure(context)) {
            return "Device has no PIN, pattern, password, or biometric enrolled. "
                    + "Please secure your device in Settings.";
        }
        if (Build.VERSION.SDK_INT == Build.VERSION_CODES.P) {
            return fingerprintUnavailableReason(context);
        }
        return biometricUnavailableReason(context, policy);
    }

    /**
     * Whether the sensor that this policy depends on is down. Until it is back, Android reports a
     * good key as permanently invalidated. With a credential the key has another way in.
     */
    @SuppressWarnings("deprecation")
    boolean isHardwareDown(Context context) {
        if (this != BIOMETRIC || Build.VERSION.SDK_INT < Build.VERSION_CODES.P || !isDeviceSecure(context)) {
            return false;
        }
        try {
            if (Build.VERSION.SDK_INT == Build.VERSION_CODES.P) {
                FingerprintManager manager = context.getSystemService(FingerprintManager.class);
                return manager != null && !manager.isHardwareDetected();
            }
            BiometricManager manager = context.getSystemService(BiometricManager.class);
            return manager != null
                    && canAuthenticate(manager, this) == BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE;
        } catch (SecurityException e) {
            return false;
        }
    }

    public static boolean isDeviceSecure(Context context) {
        KeyguardManager keyguardManager = (KeyguardManager) context.getSystemService(Context.KEYGUARD_SERVICE);
        return keyguardManager != null && keyguardManager.isDeviceSecure();
    }

    // Android 9 has BiometricPrompt but no BiometricManager.
    @SuppressWarnings("deprecation")
    @Nullable
    private static String fingerprintUnavailableReason(Context context) {
        try {
            FingerprintManager manager = context.getSystemService(FingerprintManager.class);
            if (manager == null || !manager.isHardwareDetected()) {
                return "No biometric hardware detected on this device";
            }
            return manager.hasEnrolledFingerprints() ? null : "No fingerprint enrolled. Please enroll in Settings.";
        } catch (SecurityException e) {
            // The app holds USE_BIOMETRIC but not USE_FINGERPRINT. The prompt reports the problem.
            return null;
        }
    }

    @RequiresApi(Build.VERSION_CODES.Q)
    @SuppressWarnings("deprecation")
    private static int canAuthenticate(BiometricManager manager, AuthPolicy policy) {
        return Build.VERSION.SDK_INT >= Build.VERSION_CODES.R
                ? manager.canAuthenticate(policy.authenticators())
                : manager.canAuthenticate();
    }

    @RequiresApi(Build.VERSION_CODES.Q)
    @Nullable
    private static String biometricUnavailableReason(Context context, AuthPolicy policy)
            throws BiometricUnavailableException {
        BiometricManager manager = context.getSystemService(BiometricManager.class);
        if (manager == null) {
            return "BiometricManager not available on this device";
        }
        int result;
        try {
            result = canAuthenticate(manager, policy);
        } catch (SecurityException e) {
            // A mistake in the app, not a property of the device: never a reason to go without.
            throw new BiometricUnavailableException(
                    "The app must declare the android.permission.USE_BIOMETRIC permission");
        }
        return switch (result) {
            case BiometricManager.BIOMETRIC_SUCCESS -> null;
            case BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE -> "No biometric hardware detected on this device";
            case BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE -> "Biometric hardware temporarily unavailable";
            case BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED ->
                    "No fingerprint or face enrolled. Please enroll in Settings.";
            case BiometricManager.BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED ->
                    "Security update required for biometric authentication";
            default -> "Unknown biometric status (code: " + result + ")";
        };
    }

    /** The BiometricManager.Authenticators flags for this policy. */
    @RequiresApi(Build.VERSION_CODES.R)
    public int authenticators() {
        return acceptsCredential()
                ? BiometricManager.Authenticators.BIOMETRIC_STRONG | BiometricManager.Authenticators.DEVICE_CREDENTIAL
                : BiometricManager.Authenticators.BIOMETRIC_STRONG;
    }
}

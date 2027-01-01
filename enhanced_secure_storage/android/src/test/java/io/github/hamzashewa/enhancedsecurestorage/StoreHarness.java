package io.github.hamzashewa.enhancedsecurestorage;

import android.app.KeyguardManager;
import android.content.Context;
import android.content.SharedPreferences;
import android.hardware.biometrics.BiometricManager;
import android.hardware.fingerprint.FingerprintManager;
import android.os.Build;

import org.robolectric.RuntimeEnvironment;
import org.robolectric.Shadows;
import org.robolectric.shadow.api.Shadow;
import org.robolectric.shadows.ShadowBiometricManager;
import org.robolectric.shadows.ShadowFingerprintManager;

import java.util.HashMap;
import java.util.Map;

/** Drives a store the way the plugin does, against the fake Keystore and prompt. */
final class StoreHarness {

    static final String BIOMETRIC = "AES_GCM_NoPadding";
    static final String PREFIX = "VGhpcyBpcyB0aGUgcHJlZml4IGZvciBhIHNlY3VyZSBzdG9yYWdlCg";
    static final String DATA_PREFS = "FlutterSecureStorage";
    static final String KEY_PREFS = "FlutterSecureKeyStorage";

    final Context context = RuntimeEnvironment.getApplication();
    final FakePrompt prompt = new FakePrompt();
    FlutterSecureStorage storage;

    /** One call's outcome. */
    static final class Outcome<T> implements SecurePreferencesCallback<T> {
        T value;
        Exception error;
        int replies;

        @Override public void onSuccess(T result) { value = result; replies++; }
        @Override public void onError(Exception e) { error = e; replies++; }

        T get() {
            if (replies != 1) {
                throw new AssertionError("Expected one reply, got " + replies);
            }
            if (error != null) {
                throw new AssertionError("Expected success", error);
            }
            return value;
        }

        Exception failure() {
            if (replies != 1 || error == null) {
                throw new AssertionError("Expected one error, got " + replies + " replies, value " + value);
            }
            return error;
        }
    }

    StoreHarness() {
        FakeAndroidKeyStore.install();
        setDeviceSecure(true);
        setBiometricUsable(true);
        restart();
    }

    void close() {
        FakeAndroidKeyStore.uninstall();
    }

    /** A new process: nothing in memory, everything on disk. */
    void restart() {
        storage = new FlutterSecureStorage(context, prompt);
    }

    void setDeviceSecure(boolean secure) {
        KeyguardManager keyguard = context.getSystemService(KeyguardManager.class);
        Shadows.shadowOf(keyguard).setIsDeviceSecure(secure);
    }

    void setBiometricUsable(boolean usable) {
        FakeAndroidKeyStore.setBiometricEnrolled(usable);
        if (Build.VERSION.SDK_INT == Build.VERSION_CODES.P) {
            ShadowFingerprintManager shadow = Shadow.extract(context.getSystemService(FingerprintManager.class));
            shadow.setIsHardwareDetected(true);
            shadow.setDefaultFingerprints(usable ? 1 : 0);
        } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            ShadowBiometricManager shadow = Shadow.extract(context.getSystemService(BiometricManager.class));
            shadow.setCanAuthenticate(usable);
        }
    }

    static Map<String, Object> options(String... pairs) {
        Map<String, Object> options = new HashMap<>();
        options.put("resetOnError", "true");
        for (int i = 0; i < pairs.length; i += 2) {
            options.put(pairs[i], pairs[i + 1]);
        }
        return options;
    }

    static Map<String, Object> biometric(String... pairs) {
        Map<String, Object> options = options(pairs);
        options.put("keyCipherAlgorithm", BIOMETRIC);
        return options;
    }

    Outcome<Void> open(Map<String, Object> options) {
        Outcome<Void> outcome = new Outcome<>();
        storage.initialize(new FlutterSecureStorageConfig(options), outcome);
        return outcome;
    }

    void write(Map<String, Object> options, String key, String value) {
        open(options).get();
        Outcome<Void> outcome = new Outcome<>();
        storage.write(storage.addPrefixToKey(key), value, outcome);
        outcome.get();
    }

    void delete(Map<String, Object> options, String key) {
        open(options).get();
        try {
            storage.delete(storage.addPrefixToKey(key));
        } catch (Exception e) {
            throw new AssertionError(e);
        }
    }

    String read(Map<String, Object> options, String key) {
        open(options).get();
        Outcome<String> outcome = new Outcome<>();
        storage.read(storage.addPrefixToKey(key), outcome);
        return outcome.get();
    }

    Outcome<Map<String, String>> readAll(Map<String, Object> options) {
        open(options).get();
        Outcome<Map<String, String>> outcome = new Outcome<>();
        storage.readAll(outcome);
        return outcome;
    }

    SharedPreferences data() {
        return context.getSharedPreferences(DATA_PREFS, Context.MODE_PRIVATE);
    }

    SharedPreferences keys() {
        return context.getSharedPreferences(KEY_PREFS, Context.MODE_PRIVATE);
    }

    Map<String, Object> upgradeStatus(Map<String, Object> options) {
        return UpgradeInspector.inspect(context, new FlutterSecureStorageConfig(options));
    }
}

package com.it_nomads.fluttersecurestorage;

import static com.it_nomads.fluttersecurestorage.FailureClassifier.Verdict.KEY_LOST;
import static com.it_nomads.fluttersecurestorage.FailureClassifier.Verdict.TEMPORARY;
import static com.it_nomads.fluttersecurestorage.FailureClassifier.Verdict.UNKNOWN;
import static com.it_nomads.fluttersecurestorage.StoreHarness.PREFIX;
import static com.it_nomads.fluttersecurestorage.StoreHarness.biometric;
import static com.it_nomads.fluttersecurestorage.StoreHarness.options;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;

import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.hardware.biometrics.BiometricManager;
import android.hardware.fingerprint.FingerprintManager;
import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.security.keystore.UserNotAuthenticatedException;
import android.util.Base64;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.Shadows;
import org.robolectric.annotation.Config;
import org.robolectric.shadow.api.Shadow;
import org.robolectric.shadows.ShadowBiometricManager;
import org.robolectric.shadows.ShadowFingerprintManager;
import org.robolectric.util.ReflectionHelpers;
import org.robolectric.util.ReflectionHelpers.ClassParameter;

import java.security.InvalidKeyException;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

import javax.crypto.BadPaddingException;
import javax.crypto.IllegalBlockSizeException;

/** Keys that fail, disappear or come from an older version: what survives, and how to get out. */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 34)
public class KeyRecoveryTest {

    private static final String RSA_WRAPPED_KEY = "AESVGhpcyBpcyB0aGUga2V5IGZvciBhIHNlY3VyZSBzdG9yYWdlIEFFUyBLZXkK";
    private static final String BIOMETRIC_WRAPPED_KEY = "BVGhpcyBpcyB0aGUga2V5IGZvciBhIHNlY3VyZSBzdG9yYWdlIEFFUyBLZXkK";
    private static final Map<String, Object> KEEP = options("resetOnError", "false");
    private static final Map<String, Object> STRONG = biometric("biometricType", "strongBiometricOnly");

    private StoreHarness store;

    @Before
    public void setUp() {
        store = new StoreHarness();
    }

    @After
    public void tearDown() {
        store.close();
    }

    /** What versions up to 11.2.0 left behind: the unlocked-device rule and no recorded policy. */
    private void makeKeyLikeAnOlderVersion() {
        FakeAndroidKeyStore.requireUnlockedDeviceForExistingKeys();
        store.keys().edit().remove("KeyStoreAuthPolicy1").remove("KeyStoreKeySlot1").commit();
    }

    private void deleteAll(Map<String, Object> options) throws Exception {
        store.storage.initializeWithoutUnlocking(new FlutterSecureStorageConfig(options));
        store.storage.deleteAll();
    }

    private byte[] wrappedRsaKey() {
        return Base64.decode(store.keys().getString(RSA_WRAPPED_KEY, null), Base64.DEFAULT);
    }

    private static InvalidKeyException failedUnwrap(Throwable cause) {
        return new InvalidKeyException("Failed to unwrap key", cause);
    }

    // ---- What a failure proves ----

    private static Exception keystoreFailure(int code, String message) {
        return ReflectionHelpers.callConstructor(android.security.KeyStoreException.class,
                ClassParameter.from(int.class, code), ClassParameter.from(String.class, message));
    }

    private static Exception hidden(String className, ClassParameter<?>... arguments) throws Exception {
        return (Exception) ReflectionHelpers.callConstructor(Class.forName(className), arguments);
    }

    private static void assertVerdict(FailureClassifier.Verdict expected, Exception failure) {
        assertEquals(failure.toString(), expected, FailureClassifier.classify(new InvalidKeyException(failure)));
    }

    @Test
    @Config(sdk = {28, 32, 33, 35})
    public void corruptedKey_isLost() {
        assertVerdict(KEY_LOST, keystoreFailure(-33, "Invalid key blob"));
        assertVerdict(KEY_LOST, keystoreFailure(-33, "Invalid key blob (internal Keystore code: -33 message: x)"));
        assertVerdict(KEY_LOST, keystoreFailure(8, "Key blob corrupted"));
        assertVerdict(UNKNOWN, keystoreFailure(-1000, "Unknown error"));
        assertVerdict(UNKNOWN, new IllegalStateException("Invalid key blob"));
    }

    @Test
    @Config(sdk = {28, 32, 35})
    public void busyKeystore_isTemporary() throws Exception {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            assertVerdict(TEMPORARY, hidden("android.security.keystore.BackendBusyException",
                    ClassParameter.from(long.class, 10L)));
        }
        assertVerdict(TEMPORARY, hidden("android.security.keystore.KeyStoreConnectException"));
    }
}

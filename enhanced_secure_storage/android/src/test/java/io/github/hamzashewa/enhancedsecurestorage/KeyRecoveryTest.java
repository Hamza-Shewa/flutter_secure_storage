package io.github.hamzashewa.enhancedsecurestorage;

import static io.github.hamzashewa.enhancedsecurestorage.FailureClassifier.Verdict.KEY_LOST;
import static io.github.hamzashewa.enhancedsecurestorage.FailureClassifier.Verdict.TEMPORARY;
import static io.github.hamzashewa.enhancedsecurestorage.FailureClassifier.Verdict.UNKNOWN;
import static io.github.hamzashewa.enhancedsecurestorage.StoreHarness.PREFIX;
import static io.github.hamzashewa.enhancedsecurestorage.StoreHarness.biometric;
import static io.github.hamzashewa.enhancedsecurestorage.StoreHarness.options;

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

    // ---- The unlocked-device rule ----

    private static void assertBiometricForEveryUseOnly(KeyGenParameterSpec spec) {
        assertFalse("a PIN unlock must not block the key", spec.isUnlockedDeviceRequired());
        assertTrue(spec.isUserAuthenticationRequired());
        assertEquals(KeyProperties.AUTH_BIOMETRIC_STRONG, spec.getUserAuthenticationType());
        assertTrue(spec.isInvalidatedByBiometricEnrollment());
    }

    @Test
    @Config(sdk = {30, 34, 35})
    public void newKey_afterStrongBoxFailed_hasTheSameRules() {
        Shadows.shadowOf(store.context.getPackageManager())
                .setSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE, true);
        store.open(STRONG).get();
        assertTrue(FakeAndroidKeyStore.onlyAesSpec().isStrongBoxBacked());
        assertBiometricForEveryUseOnly(FakeAndroidKeyStore.onlyAesSpec());

        FakeAndroidKeyStore.failStrongBox();
        FakeAndroidKeyStore.loseAllKeys();
        store.restart();
        store.open(STRONG).get();
        assertFalse(FakeAndroidKeyStore.onlyAesSpec().isStrongBoxBacked());
        assertBiometricForEveryUseOnly(FakeAndroidKeyStore.onlyAesSpec());
    }

    @Test
    @Config(sdk = {28, 30, 34})
    public void oldKeyWithTheRule_isReplacedAfterItsNextUnlock() {
        store.write(biometric(), "token", "secret");
        makeKeyLikeAnOlderVersion();
        FakeAndroidKeyStore.setUnlockedWithPin(true);
        store.restart();
        assertTrue(store.open(biometric()).failure() instanceof UserNotAuthenticatedException);

        FakeAndroidKeyStore.setUnlockedWithPin(false);
        store.restart();
        int prompts = store.prompt.shown.size();
        assertEquals("secret", store.read(biometric(), "token"));
        assertEquals("one extra prompt", prompts + 2, store.prompt.shown.size());
        assertFalse(FakeAndroidKeyStore.onlyAesSpec().isUnlockedDeviceRequired());

        FakeAndroidKeyStore.setUnlockedWithPin(true);
        store.restart();
        assertEquals("secret", store.read(biometric(), "token"));
        assertEquals("only once", prompts + 3, store.prompt.shown.size());
    }

    @Test
    public void replacingAnOldKey_isPutOffWhenItsPromptFails() {
        Map<String, Object> options = biometric("requireBiometricsPerOperation", "true");
        store.write(options, "token", "secret");
        makeKeyLikeAnOlderVersion();

        store.restart();
        store.prompt.succeedNext().failNextWith(FakePrompt.USER_CANCELED);
        int prompts = store.prompt.shown.size();
        assertEquals("secret", store.read(options, "token"));
        assertEquals(prompts + 2, store.prompt.shown.size());
        assertEquals("secret", store.read(options, "token"));
        assertEquals("not asked again right away", prompts + 3, store.prompt.shown.size());

        store.restart();
        assertEquals("secret", store.read(options, "token"));
        assertFalse(FakeAndroidKeyStore.onlyAesSpec().isUnlockedDeviceRequired());
        store.restart();
        assertEquals("secret", store.read(options, "token"));
    }

    @Test
    public void unusedOldKey_isNotReused() {
        store.open(biometric()).get();
        FakeAndroidKeyStore.requireUnlockedDeviceForExistingKeys();
        store.keys().edit().clear().commit();

        store.restart();
        store.open(biometric()).get();

        assertFalse(FakeAndroidKeyStore.onlyAesSpec().isUnlockedDeviceRequired());
    }

    // ---- deleteAll() as the way out ----

    @Test
    public void temporaryFailureThatStays_isLeftBehindByDeleteAll() throws Exception {
        store.write(biometric(), "token", "secret");
        store.restart();
        FakeAndroidKeyStore.failExistingAesKeysWith(new UserNotAuthenticatedException());
        store.open(biometric()).failure();

        deleteAll(biometric());
        store.write(biometric(), "token", "new");

        store.restart();
        assertEquals("new", store.read(biometric(), "token"));
    }

    @Test
    public void refusedPrompt_neverReplacesTheKeyOfAnEmptyStore() {
        store.open(biometric()).get();
        String key = store.keys().getString(BIOMETRIC_WRAPPED_KEY, null);

        store.restart();
        store.prompt.failNextWith(FakePrompt.USER_CANCELED);
        store.open(biometric()).failure();

        assertNotNull(key);
        assertEquals(key, store.keys().getString(BIOMETRIC_WRAPPED_KEY, null));
    }

    @Test
    public void failingKey_isNotReplacedWhileAStoreInAnotherFileUsesIt() throws Exception {
        for (boolean hasConfigFile : new boolean[] {true, false}) {
            // With a config file, any key prefix is recognised.
            Map<String, Object> other = biometric("sharedPreferencesName", "Other" + hasConfigFile,
                    "preferencesKeyPrefix", hasConfigFile ? "custom" : PREFIX);
            store.restart();
            store.write(other, "k", "v");
            if (!hasConfigFile) {
                // Version 10.0 kept the markers of every store in one global file.
                store.context.getSharedPreferences("FlutterSecureStorageConfiguration:Otherfalse", Context.MODE_PRIVATE)
                        .edit().clear().commit();
                store.context.getSharedPreferences("Othertrue", Context.MODE_PRIVATE).edit().clear().commit();
                store.context.getSharedPreferences("FlutterSecureStorageConfiguration", Context.MODE_PRIVATE).edit()
                        .putString("FlutterSecureSAlgorithmKey", StoreHarness.BIOMETRIC)
                        .putString("FlutterSecureSAlgorithmStorage", "AES_GCM_NoPadding").commit();
            }
            store.restart();
            FakeAndroidKeyStore.failAesInitWith(new InvalidKeyException("Keystore operation failed"));
            store.open(biometric()).failure();

            FakeAndroidKeyStore.failAesInitWith(null);
            store.restart();
            assertEquals("v", store.read(other, "k"));
        }
    }

    @Test
    public void failingKey_isReplacedWhenOtherStoresHaveTheirOwnKeys() {
        store.write(biometric("storageNamespace", "ns"), "k", "v");
        store.restart();
        store.write(options("sharedPreferencesName", "Rsa"), "k", "v");
        store.restart();
        store.open(biometric()).get();

        store.restart();
        FakeAndroidKeyStore.failExistingAesKeysWith(new UserNotAuthenticatedException());
        store.write(biometric(), "token", "new");
        assertEquals("new", store.read(biometric(), "token"));

        FakeAndroidKeyStore.failExistingAesKeysWith(null);
        store.restart();
        assertEquals("v", store.read(biometric("storageNamespace", "ns"), "k"));
        store.restart();
        assertEquals("v", store.read(options("sharedPreferencesName", "Rsa"), "k"));
    }

    // ---- Keys that only seem to be missing ----

    @Test
    public void missingCertificate_doesNotReplaceTheRsaKey() {
        store.write(KEEP, "token", "secret");

        store.restart();
        FakeAndroidKeyStore.hideCertificates(100);
        assertEquals("secret", store.read(KEEP, "token"));

        FakeAndroidKeyStore.hideCertificates(0);
        store.restart();
        assertEquals("secret", store.read(KEEP, "token"));
    }

    @Test
    public void certificateMissingForAMoment_doesNotFailTheFirstWrite() {
        FakeAndroidKeyStore.hideCertificates(2);
        store.write(KEEP, "token", "secret");

        store.restart();
        assertEquals("secret", store.read(KEEP, "token"));
    }

    @Test
    @Config(sdk = {28, 30, 34})
    public void keyMissingForAMoment_isNotReplacedOrReportedLost() {
        store.write(options(), "token", "secret");
        store.restart();
        store.write(biometric("storageNamespace", "bio"), "token", "secret");

        store.restart();
        FakeAndroidKeyStore.hideKeys(2);
        assertEquals("secret", store.read(options(), "token"));

        store.restart();
        FakeAndroidKeyStore.hideKeys(2);
        assertEquals("secret", store.read(biometric("storageNamespace", "bio"), "token"));
    }

    @Test
    @Config(sdk = {28, 34})
    public void backupRestoredOnANewPhone_isStillRecognisedAsLost() {
        for (Map<String, Object> options : new Map[] {options(), biometric("storageNamespace", "bio")}) {
            store.restart();
            store.write(options, "token", "secret");

            store.restart();
            FakeAndroidKeyStore.loseAllKeys();
            assertNull(store.read(options, "token"));
            assertEquals("legacyDataDiscarded", store.upgradeStatus(options).get("state"));
            store.write(options, "token", "new");
            assertEquals("new", store.read(options, "token"));
        }
    }

    // ---- Failed and wrong unwraps ----

    @Test
    public void outageThatEndsBeforeTheProbe_keepsTheData() {
        store.write(options(), "token", "secret");

        store.restart();
        FakeAndroidKeyStore.failRsaUnwrapWith(failedUnwrap(new IllegalBlockSizeException()), 2);

        assertEquals("secret", store.read(options(), "token"));
    }

    @Test
    public void failureThatProvesNothing_keepsTheData() {
        store.write(options(), "token", "secret");
        InvalidKeyException[] failures = {
                new InvalidKeyException("Keystore operation failed"),
                failedUnwrap(new IllegalBlockSizeException().initCause(keystoreFailure(-49, "Secure hardware communication failed")))};

        for (InvalidKeyException failure : failures) {
            store.restart();
            // Only this data key fails, so the probe says that the Keystore works.
            FakeAndroidKeyStore.answerRsaUnwrapOf(wrappedRsaKey(), failure);
            store.open(options()).failure();
        }

        FakeAndroidKeyStore.answerRsaUnwrapOf(null, null);
        store.restart();
        assertEquals("secret", store.read(options(), "token"));
    }

    @Test
    public void badPaddingWhileTheKeystoreIsBroken_keepsTheData() {
        store.write(options(), "token", "secret");

        store.restart();
        FakeAndroidKeyStore.failRsaUnwrapWith(failedUnwrap(new BadPaddingException()), 100);
        store.open(options()).failure();

        FakeAndroidKeyStore.failRsaUnwrapWith(null, 0);
        store.restart();
        assertEquals("secret", store.read(options(), "token"));
    }

    @Test
    public void unwrapThatReturnsGarbage_isAFailedUnwrap() {
        for (int length : new int[] {5, 0}) {
            store.write(options(), "token", "secret");

            store.restart();
            FakeAndroidKeyStore.answerRsaUnwrapOf(wrappedRsaKey(), new byte[length]);
            assertNull(store.read(options(), "token"));
            store.write(options(), "token", "new");

            store.restart();
            assertEquals("new", store.read(options(), "token"));
        }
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

    // ---- Switching between sharedPreferencesName and storageNamespace ----

    @Test
    public void namespaceSwitchDuringAnOutage_failsAndRecoversLater() {
        store.write(options("sharedPreferencesName", "App"), "token", "secret");

        store.restart();
        FakeAndroidKeyStore.failRsaUnwrapWith(new InvalidKeyException("Keystore operation failed"), 100);
        store.open(options("storageNamespace", "App")).failure();

        store.restart();
        FakeAndroidKeyStore.failRsaUnwrapWith(new InvalidKeyException("Keystore operation failed"), 1);
        assertEquals("secret", store.read(options("storageNamespace", "App"), "token"));
    }

    @Test
    public void namespaceSwitchWithDamagedEntries_stillFindsTheKey() {
        store.write(options("sharedPreferencesName", "App"), "token", "secret");
        SharedPreferences data = store.context.getSharedPreferences("App", Context.MODE_PRIVATE);
        for (int i = 0; i < 20; i++) {
            data.edit().putString(PREFIX + "_damaged" + i, "bm90IGNpcGhlcnRleHQgYXQgYWxsIGF0IGFsbA==").commit();
        }

        store.restart();
        assertEquals("secret", store.read(options("storageNamespace", "App"), "token"));
    }

    @Test
    public void namespaceSwitchWithALostKey_startsOver() {
        store.write(options("sharedPreferencesName", "App"), "token", "secret");

        store.restart();
        FakeAndroidKeyStore.loseAllKeys();
        assertNull(store.read(options("storageNamespace", "App"), "token"));
        store.write(options("storageNamespace", "App"), "token", "new");
        assertEquals("new", store.read(options("storageNamespace", "App"), "token"));
    }

    // ---- Biometric hardware that is down ----

    private void setBiometricHardwareDown(boolean down) {
        FakeAndroidKeyStore.setBiometricHardwareDown(down);
        if (Build.VERSION.SDK_INT == Build.VERSION_CODES.P) {
            ShadowFingerprintManager shadow = Shadow.extract(store.context.getSystemService(FingerprintManager.class));
            shadow.setIsHardwareDetected(!down);
        } else {
            ShadowBiometricManager shadow = Shadow.extract(store.context.getSystemService(BiometricManager.class));
            shadow.setCanAuthenticate(!down);
            // The shadow answers with this value when it isn't 0.
            shadow.setAuthenticatorType(down ? BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE : 0);
        }
    }

    @Test
    @Config(sdk = {28, 29, 34})
    public void biometricHardwareDown_isNotAnInvalidatedKey() {
        store.write(STRONG, "token", "secret");

        store.restart();
        setBiometricHardwareDown(true);
        Exception error = store.open(STRONG).failure();
        assertTrue(error.toString(), error.getMessage().startsWith("BIOMETRIC_UNAVAILABLE: "));

        setBiometricHardwareDown(false);
        store.restart();
        assertEquals("secret", store.read(STRONG, "token"));
        assertTrue(FakeAndroidKeyStore.onlyAesSpec().isUserAuthenticationRequired());
    }

    // ---- Writing ----

    @Test
    public void writeThatDoesNotReachTheDisk_fails() {
        store.write(options(), "token", "old");
        SharedPreferences data = store.data();
        ReflectionHelpers.setField(store.storage, "preferences", StoreMigrationTest.withFailingCommit(data));

        StoreHarness.Outcome<Void> outcome = new StoreHarness.Outcome<>();
        store.storage.write(PREFIX + "_token", "new", outcome);
        outcome.failure();
        StoreHarness.Outcome<Void> added = new StoreHarness.Outcome<>();
        store.storage.write(PREFIX + "_added", "new", added);
        added.failure();

        assertEquals("old", store.read(options(), "token"));
        assertFalse(data.contains(PREFIX + "_added"));
    }

    // ---- Use without the plugin ----

    @Test
    public void storageCanBeCreatedFromNativeCode() throws Exception {
        // getConstructor only finds public ones.
        store.storage = FlutterSecureStorage.class.getConstructor(Context.class).newInstance(store.context);

        store.write(options(), "token", "secret");
        assertEquals("secret", store.read(options(), "token"));
    }

    // ---- A reset that doesn't help ----

    @Test
    public void newKeyFailsAfterAReset_saysThatTheDataIsGone() {
        store.write(biometric(), "token", "secret");
        store.restart();
        store.write(options("sharedPreferencesName", "Other"), "k", "v");
        Set<String> aliases = new HashSet<>(FakeAndroidKeyStore.aliases());

        store.restart();
        FakeAndroidKeyStore.invalidateAuthBoundKeys();
        InvalidKeyException newKeyFailure = new InvalidKeyException("Keystore operation failed");
        FakeAndroidKeyStore.failNewAesKeysWith(newKeyFailure);
        Exception error = store.open(biometric()).failure();

        assertTrue(error.toString(), error.getMessage().startsWith("STORAGE_RESET_FAILED: "));
        assertSame(newKeyFailure, error.getCause());
        assertFalse(store.data().contains(PREFIX + "_token"));
        assertEquals(aliases, FakeAndroidKeyStore.aliases());

        // Nothing is left to delete now, so it must not be reported again.
        assertSame(newKeyFailure, store.open(biometric()).failure());

        FakeAndroidKeyStore.failNewAesKeysWith(null);
        store.write(biometric(), "token", "new");
        assertEquals("new", store.read(biometric(), "token"));
        store.restart();
        assertEquals("v", store.read(options("sharedPreferencesName", "Other"), "k"));
    }

    @Test
    public void refusedPromptAfterAReset_isReportedAsSuch() {
        store.write(biometric(), "token", "secret");

        store.restart();
        FakeAndroidKeyStore.invalidateAuthBoundKeys();
        store.prompt.failNextWith(FakePrompt.USER_CANCELED);

        assertTrue(store.open(biometric()).failure() instanceof BiometricAuthException);
    }

    @Test
    public void failureWithoutResetOnError_isNotAReset() {
        Map<String, Object> options = biometric("resetOnError", "false");
        store.write(options, "token", "secret");
        String key = store.keys().getString(BIOMETRIC_WRAPPED_KEY, null);

        store.restart();
        FakeAndroidKeyStore.invalidateAuthBoundKeys();
        String message = String.valueOf(store.open(options).failure().getMessage());

        assertFalse(message, message.startsWith("STORAGE_RESET_FAILED"));
        assertTrue(store.data().contains(PREFIX + "_token"));
        assertEquals(key, store.keys().getString(BIOMETRIC_WRAPPED_KEY, null));
    }
}

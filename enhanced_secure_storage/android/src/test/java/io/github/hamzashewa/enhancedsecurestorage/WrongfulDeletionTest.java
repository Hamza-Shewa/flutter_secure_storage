package io.github.hamzashewa.enhancedsecurestorage;

import static io.github.hamzashewa.enhancedsecurestorage.StoreHarness.PREFIX;
import static io.github.hamzashewa.enhancedsecurestorage.StoreHarness.biometric;
import static io.github.hamzashewa.enhancedsecurestorage.StoreHarness.options;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import android.security.keystore.KeyPermanentlyInvalidatedException;
import android.security.keystore.UserNotAuthenticatedException;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import java.security.InvalidKeyException;
import java.util.Collections;
import java.util.Map;

/** Stored data may only be deleted when its key is proven lost and resetOnError is on. */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 34)
public class WrongfulDeletionTest {

    private static final int[] TEMPORARY_PROMPT_ERRORS = {
            FakePrompt.TIMEOUT, FakePrompt.LOCKOUT, FakePrompt.USER_CANCELED, FakePrompt.NEGATIVE_BUTTON};

    private StoreHarness store;

    @Before
    public void setUp() {
        store = new StoreHarness();
    }

    @After
    public void tearDown() {
        store.close();
    }

    @Test
    public void unansweredPromptWhileTurningBiometricsOn_keepsData() {
        store.write(options(), "token", "secret");

        for (int error : TEMPORARY_PROMPT_ERRORS) {
            store.restart();
            store.prompt.failNextWith(error);
            assertTrue(store.open(biometric()).failure().getMessage().contains("[" + error + "]"));
        }

        store.restart();
        assertEquals("secret", store.read(biometric(), "token"));
    }

    @Test
    public void cancelTurningBiometricsOn_storeStillOpensWithoutBiometrics() {
        for (String reset : new String[] {"true", "false"}) {
            store.restart();
            store.write(options("resetOnError", reset, "storageNamespace", "ns" + reset), "token", "secret");
            store.restart();
            store.prompt.failNextWith(FakePrompt.NEGATIVE_BUTTON);
            store.open(biometric("resetOnError", reset, "storageNamespace", "ns" + reset)).failure();

            store.restart();
            assertEquals("secret",
                    store.read(options("resetOnError", reset, "storageNamespace", "ns" + reset), "token"));
        }
    }

    @Test
    public void unansweredPromptWhileTurningBiometricsOff_keepsData() {
        store.write(biometric(), "token", "secret");

        for (int error : TEMPORARY_PROMPT_ERRORS) {
            store.restart();
            store.prompt.failNextWith(error);
            store.open(options()).failure();
        }

        store.restart();
        assertEquals("secret", store.read(options(), "token"));
    }

    @Test
    public void lockedDevice_keepsData() {
        store.write(biometric(), "token", "secret");

        store.restart();
        FakeAndroidKeyStore.failAesInitWith(new UserNotAuthenticatedException());
        store.open(biometric()).failure();

        FakeAndroidKeyStore.failAesInitWith(null);
        store.restart();
        assertEquals("secret", store.read(biometric(), "token"));
    }

    @Test
    public void unexplainedKeystoreFailure_keepsBiometricData() {
        store.write(biometric(), "token", "secret");

        store.restart();
        FakeAndroidKeyStore.failAesInitWith(new InvalidKeyException("Keystore operation failed"));
        store.open(biometric()).failure();

        FakeAndroidKeyStore.failAesInitWith(null);
        store.restart();
        assertEquals("secret", store.read(biometric(), "token"));
    }

    @Test
    public void invalidatedKey_withResetOnError_startsEmptyAndReportsTheLoss() {
        store.write(biometric(), "token", "secret");

        store.restart();
        FakeAndroidKeyStore.invalidateAuthBoundKeys();
        assertNull(store.read(biometric(), "token"));
        store.write(biometric(), "token", "new");

        assertEquals("legacyDataDiscarded", store.upgradeStatus(biometric()).get("state"));
        store.restart();
        assertEquals("new", store.read(biometric(), "token"));
    }

    @Test
    public void invalidatedKey_withoutResetOnError_keepsCiphertextUntilDeleteAll() throws Exception {
        Map<String, Object> options = biometric("resetOnError", "false");
        store.write(options, "token", "secret");
        String ciphertext = store.data().getString(PREFIX + "_token", null);

        store.restart();
        FakeAndroidKeyStore.invalidateAuthBoundKeys();
        store.open(options).failure();
        assertEquals(ciphertext, store.data().getString(PREFIX + "_token", null));

        // The app's way out: the key can't come back, so an emptied store starts over.
        store.storage.initializeWithoutUnlocking(new FlutterSecureStorageConfig(options));
        store.storage.deleteAll();
        store.write(options, "token", "new");
        assertEquals("new", store.read(options, "token"));
    }

    @Test
    public void keyThatStaysBroken_failsInsteadOfLooping() {
        store.write(biometric(), "token", "secret");

        store.restart();
        int promptsBefore = store.prompt.shown.size();
        FakeAndroidKeyStore.failAesInitWith(new KeyPermanentlyInvalidatedException());
        store.open(biometric()).failure();

        assertEquals(promptsBefore, store.prompt.shown.size());
    }

    @Test
    public void filesRestoredOnAnotherDevice_startEmptyInDefaultMode() {
        store.write(options(), "token", "secret");

        store.restart();
        FakeAndroidKeyStore.loseAllKeys();
        assertNull(store.read(options(), "token"));
        store.write(options(), "token", "new");
        assertEquals("new", store.read(options(), "token"));
    }

    @Test
    public void oneOffKeystoreFailure_keepsDefaultModeData() {
        store.write(options(), "token", "secret");

        store.restart();
        FakeAndroidKeyStore.failRsaUnwrapWith(new InvalidKeyException("Failed to unwrap key"), 1);

        assertEquals("secret", store.read(options(), "token"));
    }

    @Test
    @Config(sdk = {26, 32, 34})
    public void keystoreThatKeepsFailing_keepsDefaultModeData() {
        store.write(options(), "token", "secret");

        store.restart();
        FakeAndroidKeyStore.failRsaUnwrapWith(new InvalidKeyException("Failed to unwrap key"), 100);
        store.open(options()).failure();
        assertEquals(false, store.upgradeStatus(options()).get("willDiscardOnNextAccess"));

        FakeAndroidKeyStore.failRsaUnwrapWith(null, 0);
        store.restart();
        assertEquals("secret", store.read(options(), "token"));
    }

    @Test
    public void biometricKeyThatKeepsFailing_isReplacedAfterDeleteAll() throws Exception {
        store.write(biometric(), "token", "secret");

        store.restart();
        FakeAndroidKeyStore.failExistingAesKeysWith(new InvalidKeyException("Keystore operation failed"));
        store.open(biometric()).failure();
        store.storage.initializeWithoutUnlocking(new FlutterSecureStorageConfig(biometric()));
        store.storage.deleteAll();

        store.write(biometric(), "token", "new");
        assertEquals("new", store.read(biometric(), "token"));
    }

    @Test
    public void failingKey_isNotReplacedWhileAnotherKeyPrefixUsesIt() {
        store.write(biometric("preferencesKeyPrefix", "other"), "token", "secret");

        store.restart();
        FakeAndroidKeyStore.failAesInitWith(new InvalidKeyException("Keystore operation failed"));
        store.open(biometric()).failure();

        FakeAndroidKeyStore.failAesInitWith(null);
        store.restart();
        assertEquals("secret", store.read(biometric("preferencesKeyPrefix", "other"), "token"));
    }

    @Test
    public void invalidatedKeyReportedByGetKey_startsEmpty() {
        store.write(biometric(), "token", "secret");

        store.restart();
        FakeAndroidKeyStore.invalidateAuthBoundKeys();
        FakeAndroidKeyStore.reportInvalidatedKeysFromGetKey();
        assertNull(store.read(biometric(), "token"));
    }

    @Test
    public void resettingOneStore_leavesTheOtherAlgorithmsKeyAlone() {
        store.write(biometric(), "token", "secret");
        store.restart();
        store.write(options("sharedPreferencesName", "Other"), "k", "v");

        // Both stores keep their wrapped keys in the same file. Break only the RSA one.
        store.keys().edit().putString(
                "AESVGhpcyBpcyB0aGUga2V5IGZvciBhIHNlY3VyZSBzdG9yYWdlIEFFUyBLZXkK", "AAAA").commit();
        store.restart();
        assertNull(store.read(options("sharedPreferencesName", "Other"), "k"));

        store.restart();
        assertEquals("secret", store.read(biometric(), "token"));
    }

    @Test
    public void readAllWithADamagedEntry_dropsOnlyThatEntry() {
        store.write(options(), "good", "kept");
        store.write(options(), "bad", "lost");
        store.data().edit().putString(PREFIX + "_bad", "bm90IGNpcGhlcnRleHQgYXQgYWxsIGF0IGFsbA==").commit();

        assertEquals(Collections.singletonMap("good", "kept"), store.readAll(options()).get());

        assertFalse(store.data().contains(PREFIX + "_bad"));
        assertEquals("legacyDataDiscarded", store.upgradeStatus(options()).get("state"));
    }

    @Test
    public void readAllWithADamagedEntry_withoutResetOnError_failsAndDeletesNothing() {
        Map<String, Object> options = options("resetOnError", "false");
        store.write(options, "good", "kept");
        store.write(options, "bad", "lost");
        store.data().edit().putString(PREFIX + "_bad", "AAAA").commit();

        assertNotNull(store.readAll(options).failure());

        assertTrue(store.data().contains(PREFIX + "_bad"));
        assertEquals("kept", store.read(options, "good"));
    }

    @Test
    public void deleteAll_leavesKeysThatOnlyContainThePrefix() throws Exception {
        store.write(options("preferencesKeyPrefix", "myapp"), "k", "mine");
        store.restart();
        store.write(options("preferencesKeyPrefix", "app"), "k", "other");
        store.storage.deleteAll();

        store.restart();
        assertEquals("mine", store.read(options("preferencesKeyPrefix", "myapp"), "k"));
        store.restart();
        assertNull(store.read(options("preferencesKeyPrefix", "app"), "k"));
    }

    @Test
    public void readAll_returnsPlainKeysForAPrefixWithRegexCharacters() {
        Map<String, Object> options = options("preferencesKeyPrefix", "a+b(");
        store.write(options, "k", "v");

        assertEquals(Collections.singletonMap("k", "v"), store.readAll(options).get());
    }
}

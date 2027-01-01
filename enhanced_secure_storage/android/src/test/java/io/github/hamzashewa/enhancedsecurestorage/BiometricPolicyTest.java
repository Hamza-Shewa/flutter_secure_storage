package io.github.hamzashewa.enhancedsecurestorage;

import static io.github.hamzashewa.enhancedsecurestorage.StoreHarness.biometric;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import android.content.Context;
import android.os.Build;
import android.security.keystore.KeyProperties;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import java.util.Map;

/** Biometric protection is applied or refused, never silently skipped. */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 34)
public class BiometricPolicyTest {

    private static final Map<String, Object> ENFORCED = biometric("enforceBiometrics", "true");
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

    private void assertUnavailable(Exception error) {
        assertTrue(error.toString(), error.getMessage().startsWith("BIOMETRIC_UNAVAILABLE: "));
    }

    @Test
    @Config(sdk = {28, 29, 30, 33, 35})
    public void biometricStore_worksWithOnePromptPerStart() {
        store.write(biometric(), "token", "secret");
        store.restart();
        assertEquals("secret", store.read(biometric(), "token"));

        assertEquals(2, store.prompt.shown.size());
        assertTrue(FakeAndroidKeyStore.onlyAesSpec().isUserAuthenticationRequired());
        assertEquals(Build.VERSION.SDK_INT >= 30, store.prompt.shown.get(0).acceptsCredential());
    }

    @Test
    @Config(sdk = {26, 28, 29, 30, 34})
    public void enforcedWithoutLockScreen_isRefused() {
        store.setDeviceSecure(false);
        store.setBiometricUsable(false);

        assertUnavailable(store.open(ENFORCED).failure());
        assertTrue(store.data().getAll().isEmpty());
    }

    @Test
    @Config(sdk = {26, 28, 29, 30, 34})
    public void notEnforcedWithoutLockScreen_worksWithoutPrompt() {
        store.setDeviceSecure(false);
        store.setBiometricUsable(false);
        store.write(biometric(), "token", "secret");
        store.restart();

        assertEquals("secret", store.read(biometric(), "token"));
        assertTrue(store.prompt.shown.isEmpty());
        assertFalse(FakeAndroidKeyStore.onlyAesSpec().isUserAuthenticationRequired());
    }

    @Test
    @Config(sdk = {28, 29})
    public void pinWithoutFingerprintBeforeAndroid11_degradesOrIsRefused() {
        store.setBiometricUsable(false);

        assertUnavailable(store.open(ENFORCED).failure());
        store.restart();
        store.write(biometric(), "token", "secret");
        assertTrue(store.prompt.shown.isEmpty());
    }

    @Test
    @Config(sdk = 26)
    public void beforeAndroid9_enforcedIsRefusedEvenWithALockScreen() {
        assertUnavailable(store.open(ENFORCED).failure());
        store.restart();
        store.write(biometric(), "token", "secret");
        assertEquals("secret", store.read(biometric(), "token"));
    }

    @Test
    public void storeCreatedWithoutLockScreen_isProtectedOnceThereIsOne() {
        store.setDeviceSecure(false);
        store.setBiometricUsable(false);
        store.write(biometric(), "token", "secret");
        store.setDeviceSecure(true);
        store.setBiometricUsable(true);

        store.restart();
        assertEquals("secret", store.read(biometric(), "token"));
        assertTrue(FakeAndroidKeyStore.onlyAesSpec().isUserAuthenticationRequired());
        assertEquals(1, store.prompt.shown.size());

        store.restart();
        assertEquals("secret", store.read(biometric(), "token"));
        assertEquals(2, store.prompt.shown.size());
    }

    @Test
    public void switchingToStrongBiometricOnly_replacesTheKey() {
        store.write(biometric(), "token", "secret");

        store.restart();
        assertEquals("secret", store.read(STRONG, "token"));

        assertEquals(KeyProperties.AUTH_BIOMETRIC_STRONG,
                FakeAndroidKeyStore.onlyAesSpec().getUserAuthenticationType());
        // The prompt for the old key must accept what the old key accepts.
        assertTrue(store.prompt.shown.get(1).acceptsCredential());
        assertFalse(store.prompt.shown.get(2).acceptsCredential());

        store.restart();
        assertEquals("secret", store.read(STRONG, "token"));
        assertEquals(4, store.prompt.shown.size());
    }

    @Test
    public void keyFromAnOlderVersion_isReadAndUpgraded() {
        store.write(biometric(), "token", "secret");
        // Older versions didn't record how the key is unlocked.
        store.keys().edit().remove("KeyStoreAuthPolicy1").remove("KeyStoreKeySlot1").commit();

        store.restart();
        assertEquals("secret", store.read(biometric(), "token"));
        // One to unlock the old key and one to replace it.
        assertEquals(3, store.prompt.shown.size());
        store.restart();
        assertEquals("secret", store.read(STRONG, "token"));
        assertEquals(5, store.prompt.shown.size());
    }

    @Test
    public void cancelWhileReplacingTheKey_keepsTheOldOne() {
        store.write(biometric(), "token", "secret");

        store.restart();
        store.prompt.succeedNext().failNextWith(FakePrompt.USER_CANCELED);
        store.open(STRONG).failure();

        store.restart();
        assertEquals("secret", store.read(biometric(), "token"));
        store.restart();
        assertEquals("secret", store.read(STRONG, "token"));
    }

    @Test
    public void optionChangeWhileRunning_isEnforcedAtOnce() {
        store.setDeviceSecure(false);
        store.setBiometricUsable(false);
        store.write(biometric(), "token", "secret");

        assertUnavailable(store.open(ENFORCED).failure());
        assertEquals("secret", store.read(biometric(), "token"));
    }

    @Test
    public void protectedKeyWhileBiometricsAreUnavailable_isNotDowngraded() {
        store.write(STRONG, "token", "secret");

        store.restart();
        store.setBiometricUsable(false);
        assertUnavailable(store.open(STRONG).failure());

        store.setBiometricUsable(true);
        store.restart();
        assertEquals("secret", store.read(STRONG, "token"));
        assertTrue(FakeAndroidKeyStore.onlyAesSpec().isUserAuthenticationRequired());
    }

    @Test
    @Config(sdk = {30, 34, 35})
    public void unlockedDeviceRequired_neverSet() {
        store.open(biometric()).get();

        assertFalse(FakeAndroidKeyStore.onlyAesSpec().isUnlockedDeviceRequired());
    }

    @Test
    public void perOperation_promptsForEachReadAndWrite() {
        Map<String, Object> options = biometric("requireBiometricsPerOperation", "true");
        store.open(options).get();
        assertEquals(0, store.prompt.shown.size());

        store.write(options, "token", "secret");
        assertEquals(1, store.prompt.shown.size());
        assertEquals("secret", store.read(options, "token"));
        assertEquals("secret", store.read(options, "token"));
        assertEquals(3, store.prompt.shown.size());
    }

    @Test
    public void switchingToANamespace_movesTheBiometricKey() {
        store.write(biometric("sharedPreferencesName", "App"), "token", "secret");

        store.restart();
        Map<String, Object> namespaced = biometric("storageNamespace", "App");
        assertEquals("secret", store.read(namespaced, "token"));
        store.restart();
        assertEquals("secret", store.read(namespaced, "token"));
    }

    @Test
    public void namespaceRecovery_ignoresOtherStoresKeyWithoutPrompting() {
        store.write(biometric("sharedPreferencesName", "Other"), "k", "v");
        store.restart();
        store.write(StoreHarness.options("storageNamespace", "App"), "token", "secret");
        int prompts = store.prompt.shown.size();

        store.restart();
        assertEquals("secret", store.read(StoreHarness.options("storageNamespace", "App"), "token"));
        assertEquals(prompts, store.prompt.shown.size());
    }

    @Test
    public void perOperation_alsoPromptsForEachReadAfterAMigration() {
        store.write(StoreHarness.options(), "token", "secret");

        Map<String, Object> options = biometric("requireBiometricsPerOperation", "true");
        assertEquals("secret", store.read(options, "token"));
        int prompts = store.prompt.shown.size();
        assertEquals("secret", store.read(options, "token"));
        assertEquals("secret", store.read(options, "token"));
        assertEquals(prompts + 2, store.prompt.shown.size());
    }

    /** Some biometrics count as strong for the prompt, but the Keystore still refuses them. */
    @Test
    public void keystoreRefusesTheBiometric_degradesOrIsRefused() {
        FakeAndroidKeyStore.setBiometricEnrolled(false);

        assertUnavailable(store.open(biometric("biometricType", "strongBiometricOnly",
                "enforceBiometrics", "true")).failure());
        assertTrue(FakeAndroidKeyStore.aliases().isEmpty());

        store.restart();
        store.write(STRONG, "token", "secret");
        assertTrue(store.prompt.shown.isEmpty());
        assertFalse(FakeAndroidKeyStore.onlyAesSpec().isUserAuthenticationRequired());
    }

    @Test
    public void namespaceRecovery_doesNotTakeTheKeyOfAnotherStore() {
        Map<String, Object> app = biometric("storageNamespace", "App", "resetOnError", "false");
        Map<String, Object> other = biometric("sharedPreferencesName", "Other", "resetOnError", "false");
        store.write(app, "token", "secret");
        store.write(other, "k", "v");
        store.context.getSharedPreferences("FlutterSecureKeyStorage:App", Context.MODE_PRIVATE)
                .edit().clear().commit();

        store.restart();
        store.write(app, "new", "value");

        // Encrypted with a key of its own, so the other store can't read it.
        String stored = store.context.getSharedPreferences("App", Context.MODE_PRIVATE)
                .getString(StoreHarness.PREFIX + "_new", null);
        store.context.getSharedPreferences("Other", Context.MODE_PRIVATE)
                .edit().putString(StoreHarness.PREFIX + "_new", stored).commit();
        store.restart();
        store.open(other).get();
        StoreHarness.Outcome<String> outcome = new StoreHarness.Outcome<>();
        store.storage.read(StoreHarness.PREFIX + "_new", outcome);
        outcome.failure();
        assertEquals("v", store.read(other, "k"));
    }
}

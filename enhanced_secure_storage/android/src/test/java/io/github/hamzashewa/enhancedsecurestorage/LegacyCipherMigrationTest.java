package io.github.hamzashewa.enhancedsecurestorage;

import static io.github.hamzashewa.enhancedsecurestorage.StoreHarness.PREFIX;
import static io.github.hamzashewa.enhancedsecurestorage.StoreHarness.biometric;
import static io.github.hamzashewa.enhancedsecurestorage.StoreHarness.options;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import android.content.Context;
import android.content.SharedPreferences;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import java.security.InvalidKeyException;
import java.util.Map;
import java.util.Set;

/** Opening data that version 9 or 10 wrote with version 9's ciphers. */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 34)
public class LegacyCipherMigrationTest {

    private static final String GCM_KEY = "AESVGhpcyBpcyB0aGUga2V5IGZvciBhIHNlY3VyZSBzdG9yYWdlIEFFUyBLZXkK";

    private StoreHarness store;

    @Before
    public void setUp() {
        store = new StoreHarness();
    }

    @After
    public void tearDown() {
        store.close();
    }

    private SharedPreferences prefs(String name) {
        return store.context.getSharedPreferences(name, Context.MODE_PRIVATE);
    }

    private SharedPreferences markers() {
        return prefs("FlutterSecureStorageConfiguration:FlutterSecureStorage");
    }

    private void assertMigrated(Map<String, Object> options) {
        String before = store.data().getString(PREFIX + "_token", null);
        assertEquals("sécret", store.read(options, "token"));
        assertFalse(before.equals(store.data().getString(PREFIX + "_token", null)));
        store.restart();
        assertEquals("sécret", store.read(options, "token"));
        assertFalse(store.upgradeStatus(options).get("state").equals("legacyDataDiscarded"));
    }

    @Test
    public void defaultStore_movesToTheCurrentCipher() throws Exception {
        Version9.defaults(store).write("token", "sécret").write("empty", "");

        assertMigrated(options());

        assertEquals("", store.read(options(), "empty"));
        assertEquals(Version9.OAEP, markers().getString("FlutterSecureSAlgorithmKey", null));
        assertEquals(Version9.GCM, markers().getString("FlutterSecureSAlgorithmStorage", null));
    }

    @Test
    public void defaultStore_movesToBiometrics() throws Exception {
        Version9.defaults(store).write("token", "sécret");

        assertMigrated(biometric());
    }

    @Test
    public void defaultStore_movesToBiometricsPerOperation() throws Exception {
        Version9.defaults(store).write("token", "sécret");

        assertMigrated(biometric("requireBiometricsPerOperation", "true"));
    }

    @Test
    public void cancelledPrompt_keepsTheOldData() throws Exception {
        Version9.defaults(store).write("token", "sécret");
        Map<String, ?> before = Map.copyOf(store.data().getAll());

        store.prompt.failNextWith(FakePrompt.USER_CANCELED);
        store.open(biometric()).failure();

        assertEquals(before, store.data().getAll());
        store.restart();
        assertMigrated(biometric());
    }

    @Test
    public void everyCipherOfVersion9_isRead() throws Exception {
        String[][] stores = {
                {Version9.PKCS1, Version9.CBC, Version9.CBC_KEY},
                {Version9.OAEP, Version9.CBC, Version9.CBC_KEY},
                {Version9.PKCS1, Version9.GCM, Version9.MISTYPED_GCM_KEY},
                {Version9.OAEP, Version9.GCM, Version9.MISTYPED_GCM_KEY},
                {Version9.PKCS1, Version9.GCM, GCM_KEY}, // Version 10.
        };
        for (String[] ciphers : stores) {
            for (Map<String, Object> target : new Map[] {options(), biometric()}) {
                for (String place : new String[] {"data", "config"}) {
                    store.close();
                    store = new StoreHarness();
                    store.data().edit().clear().commit();
                    store.keys().edit().clear().commit();
                    markers().edit().clear().commit();
                    new Version9(store, ciphers[0], ciphers[1], ciphers[2]).write("token", "sécret");
                    Version9.putMarkers(place.equals("data") ? store.data() : markers(), ciphers[0], ciphers[1]);

                    assertMigrated(target);
                }
            }
        }
    }

    @Test
    public void unmarkedDataInTheCurrentCipher_isLeftAlone() {
        store.write(options(), "token", "secret");
        String stored = store.data().getString(PREFIX + "_token", null);
        markers().edit().clear().commit();

        store.restart();
        assertEquals("secret", store.read(options(), "token"));
        assertEquals(stored, store.data().getString(PREFIX + "_token", null));
        assertEquals(Version9.OAEP, markers().getString("FlutterSecureSAlgorithmKey", null));
    }

    @Test
    public void failingKeystore_deletesNothing() throws Exception {
        Version9.defaults(store).write("token", "sécret");
        Map<String, ?> before = Map.copyOf(store.data().getAll());

        FakeAndroidKeyStore.failRsaUnwrapWith(new InvalidKeyException("Keystore busy"), 1000);
        store.open(options()).failure();
        assertEquals("legacyDataUnreadable", store.upgradeStatus(options()).get("state"));
        assertEquals(false, store.upgradeStatus(options()).get("willDiscardOnNextAccess"));
        assertEquals(before, store.data().getAll());

        FakeAndroidKeyStore.failRsaUnwrapWith(null, 0);
        store.restart();
        assertMigrated(options());
    }

    @Test
    public void keyThatIsHiddenForAMoment_isNotLost() throws Exception {
        Version9.defaults(store).write("token", "sécret");

        FakeAndroidKeyStore.hideKeys(2);
        assertMigrated(options());
    }

    @Test
    public void keyThatIsHiddenForAMoment_isNotReplacedByTheBiometricKey() throws Exception {
        Version9.defaults(store).write("token", "sécret");

        FakeAndroidKeyStore.hideKeys(2);
        assertMigrated(biometric());
    }

    @Test
    public void failureWhileMovingTheOldKey_deletesNothing() throws Exception {
        Version9.defaults(store).write("token", "sécret");
        String wrapped = store.keys().getString(Version9.CBC_KEY, null);

        FakeAndroidKeyStore.failRsaUnwrapWith(new InvalidKeyException("Keystore busy"), 1000);
        store.open(biometric()).failure();
        assertEquals(wrapped, store.keys().getString(Version9.CBC_KEY, null));

        FakeAndroidKeyStore.failRsaUnwrapWith(null, 0);
        store.restart();
        assertMigrated(biometric());
    }

    @Test
    public void lostKey_startsOverOnlyWithResetOnError() throws Exception {
        Version9.defaults(store).write("token", "sécret");
        FakeAndroidKeyStore.loseAllKeys();
        Map<String, ?> before = Map.copyOf(store.data().getAll());

        store.open(options("resetOnError", "false")).failure();
        assertEquals(before, store.data().getAll());

        store.restart();
        assertNull(store.read(options(), "token"));
        assertEquals("legacyDataDiscarded", store.upgradeStatus(options()).get("state"));
    }

    @Test
    public void freshInstall_createsNoOldKeys() {
        store.write(options(), "token", "secret");

        assertEquals(Set.of(GCM_KEY), store.keys().getAll().keySet());
        assertEquals(Set.of(Version9.alias(store) + "OAEP"), FakeAndroidKeyStore.aliases());
    }

    @Test
    public void oldCiphers_canNotBeChosen() {
        Map<String, Object> options = options("keyCipherAlgorithm", Version9.PKCS1, "storageCipherAlgorithm", Version9.CBC);
        store.write(options, "token", "secret");

        store.restart();
        assertEquals("secret", store.read(options(), "token"));
        assertEquals(Set.of(GCM_KEY), store.keys().getAll().keySet());
    }

    @Test
    public void storesThatShareTheKey_allMigrate() throws Exception {
        Version9.defaults(store).write("token", "sécret")
                .write(store.data(), "other", "k", "v")
                .write(prefs("Other"), PREFIX, "k", "w");

        assertMigrated(biometric());
        store.restart();
        assertEquals("v", store.read(biometric("preferencesKeyPrefix", "other"), "k"));
        store.restart();
        assertEquals("w", store.read(options("sharedPreferencesName", "Other"), "k"));
    }

    @Test
    public void otherStoreReplacingASharedKey_keepsItForOldData() throws Exception {
        new Version9(store, Version9.PKCS1, Version9.GCM, GCM_KEY).write(prefs("Other"), PREFIX, "k", "w");
        Version9.putMarkers(prefs("FlutterSecureStorageConfiguration:Other"), Version9.PKCS1, Version9.GCM);

        store.write(options(), "token", "secret");
        store.restart();
        assertEquals("w", store.read(options("sharedPreferencesName", "Other"), "k"));
        store.restart();
        assertEquals("secret", store.read(options(), "token"));
    }

    @Test
    public void resetOfAnotherStore_keepsTheMovedKey() throws Exception {
        Version9.defaults(store).write(prefs("Other"), PREFIX, "k", "w");
        store.write(biometric(), "token", "secret"); // Moves the old key under the current RSA key.
        store.restart();
        Map<String, Object> third = options("sharedPreferencesName", "Third");
        store.write(third, "a", "1");
        store.keys().edit().putString(GCM_KEY, "ZGFtYWdlZA==").commit();
        store.restart();
        assertNull(store.read(third, "a"));

        store.restart();
        assertEquals("w", store.read(options("sharedPreferencesName", "Other"), "k"));
    }

    @Test
    public void crashBeforeTheMarkersAreSaved_isCompleted() throws Exception {
        Version9.defaults(store).write("token", "sécret");
        store.read(biometric(), "token");
        markers().edit().clear().commit();
        store.data().edit().putString("FlutterSecureStorageMigratedTo", Version9.GCM + "|" + Version9.GCM).commit();
        store.restart();

        assertEquals("sécret", store.read(biometric(), "token"));
        assertEquals(Version9.GCM, markers().getString("FlutterSecureSAlgorithmKey", null));
    }

    @Test
    public void newStorageNamespace_stillFindsTheOldKey() throws Exception {
        Version9.defaults(store).write("token", "sécret");

        assertMigrated(options("storageNamespace", "FlutterSecureStorage"));
    }

    @Test
    public void markersInAnEmptyDataFile_areNoData() {
        store.write(biometric(), "token", "secret");
        store.delete(biometric(), "token");
        Version9.putMarkers(store.data(), Version9.PKCS1, Version9.CBC);
        store.restart();

        // Only an empty store replaces a key that fails for an unknown reason.
        FakeAndroidKeyStore.failExistingAesKeysWith(new InvalidKeyException("Unknown"));
        store.write(biometric(), "token", "new");
        assertEquals("new", store.read(biometric(), "token"));
    }

    @Test
    public void upgradeStatus_isOkAndReadOnly() throws Exception {
        Version9.defaults(store).write("token", "sécret");
        Map<String, ?> data = Map.copyOf(store.data().getAll());
        Map<String, ?> keys = Map.copyOf(store.keys().getAll());
        Set<String> aliases = Set.copyOf(FakeAndroidKeyStore.aliases());

        for (Map<String, Object> options : new Map[] {options(), biometric()}) {
            Map<String, Object> status = store.upgradeStatus(options);
            assertEquals("ok", status.get("state"));
            assertEquals(1, status.get("entryCount"));
            assertEquals(false, status.get("willDiscardOnNextAccess"));
        }

        assertEquals(data, store.data().getAll());
        assertEquals(keys, store.keys().getAll());
        assertEquals(aliases, FakeAndroidKeyStore.aliases());
        assertTrue(markers().getAll().isEmpty());
        assertTrue(store.prompt.shown.isEmpty());
    }

    @Test
    public void withoutMigration_dataOfAnotherKeyPrefixIsNotGivenUp() throws Exception {
        Version9.defaults(store).write("token", "sécret").write(store.data(), "other", "k", "v");
        Map<String, ?> before = Map.copyOf(store.data().getAll());

        store.open(options("migrateOnAlgorithmChange", "false")).failure();
        assertEquals(before, store.data().getAll());

        store.restart();
        assertEquals("v", store.read(options("preferencesKeyPrefix", "other"), "k"));
    }

    @Test
    public void withoutMigration_ownDataIsDeleted() throws Exception {
        Version9.defaults(store).write("token", "sécret");

        assertEquals(true, store.upgradeStatus(options("migrateOnAlgorithmChange", "false")).get("willDiscardOnNextAccess"));
        assertNull(store.read(options("migrateOnAlgorithmChange", "false"), "token"));
        assertEquals("legacyDataDiscarded", store.upgradeStatus(options()).get("state"));
    }
}

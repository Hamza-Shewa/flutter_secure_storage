package io.github.hamzashewa.enhancedsecurestorage;

import static io.github.hamzashewa.enhancedsecurestorage.StoreHarness.PREFIX;
import static io.github.hamzashewa.enhancedsecurestorage.StoreHarness.biometric;
import static io.github.hamzashewa.enhancedsecurestorage.StoreHarness.options;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNull;

import android.content.Context;
import android.content.SharedPreferences;
import android.util.Base64;

import io.github.hamzashewa.enhancedsecurestorage.ciphers.KeyCipherAlgorithm;
import io.github.hamzashewa.enhancedsecurestorage.ciphers.StorageCipherFactory;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;
import org.robolectric.util.ReflectionHelpers;
import org.robolectric.util.ReflectionHelpers.ClassParameter;

import java.security.InvalidKeyException;
import java.security.Key;
import java.security.KeyStore;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import javax.crypto.BadPaddingException;

/** One store in trouble must not cost another store its key, or itself data that is still readable. */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 34)
public class UnprovenLossTest {

    private static final InvalidKeyException BROKEN = new InvalidKeyException("Unknown Keystore error");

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

    private void deleteAll(Map<String, Object> options) throws Exception {
        store.restart();
        store.storage.initializeWithoutUnlocking(new FlutterSecureStorageConfig(options));
        store.storage.deleteAll();
        store.restart();
    }

    @Test
    public void lostBiometricKeyBehindWrongMarkers_keepsTheKeyOfOtherStores() {
        Map<String, Object> other = options("sharedPreferencesName", "Other");
        store.write(other, "k", "w");
        store.restart();
        store.write(biometric(), "token", "secret");
        // 11.2.0 saved the new markers first and was killed before it converted the data.
        Version9.putMarkers(prefs("FlutterSecureStorageConfiguration:FlutterSecureStorage"), Version9.OAEP, Version9.GCM);
        store.restart();
        FakeAndroidKeyStore.invalidateAuthBoundKeys();

        assertNull(store.read(options(), "token"));
        store.write(options(), "token", "new");
        store.restart();
        assertEquals("w", store.read(other, "k"));
        store.restart();
        assertEquals("new", store.read(options(), "token"));
    }

    @Test
    public void badPaddingFromABrokenKeystore_doesNotProveThatAVersion9KeyIsLost() throws Exception {
        Version9.defaults(store).write("token", "secret");
        Map<String, ?> data = Map.copyOf(store.data().getAll());
        Map<String, ?> keys = Map.copyOf(store.keys().getAll());

        FakeAndroidKeyStore.failRsaUnwrapWith(new InvalidKeyException("Failed", new BadPaddingException()), 100000);
        for (Map<String, Object> options : new Map[] {options(), biometric()}) {
            store.open(options).failure();
            store.restart();
            assertEquals(data, store.data().getAll());
            assertEquals(keys, store.keys().getAll());
        }

        FakeAndroidKeyStore.failRsaUnwrapWith(null, 0);
        assertEquals("secret", store.read(biometric(), "token"));
    }

    @Test
    public void shortOutage_keepsVersion9Data() throws Exception {
        for (Map<String, Object> options : new Map[] {options(), biometric()}) {
            for (int failures = 1; failures <= 15; failures++) {
                for (boolean hidden : new boolean[] {false, true}) {
                    if (hidden && failures > 8) {
                        continue; // For about a second there is no key, which looks like a missing one.
                    }
                    String run = options + ", " + failures + (hidden ? " hidden lookups" : " failed unwraps");
                    store.data().edit().clear().commit();
                    store.keys().edit().clear().commit();
                    new NamespacedConfigSource(store.context, StoreHarness.DATA_PREFS).edit().clear().commit();
                    FakeAndroidKeyStore.loseAllKeys();
                    Version9.defaults(store).write("token", "secret");
                    store.restart();

                    if (hidden) {
                        FakeAndroidKeyStore.hideKeys(failures);
                    } else {
                        FakeAndroidKeyStore.failRsaUnwrapWith(BROKEN, failures);
                    }
                    store.open(options); // May fail.
                    FakeAndroidKeyStore.hideKeys(0);
                    FakeAndroidKeyStore.failRsaUnwrapWith(null, 0);

                    store.restart();
                    assertEquals(run, "secret", store.read(options, "token"));
                }
            }
        }
    }

    @Test
    public void version9KeyThatFailsTwice_isTriedAgain() throws Exception {
        for (Map<String, Object> options : new Map[] {options(), biometric()}) {
            tearDown();
            setUp();
            store.data().edit().clear().commit();
            store.keys().edit().clear().commit();
            new NamespacedConfigSource(store.context, StoreHarness.DATA_PREFS).edit().clear().commit();
            Version9.defaults(store).write("token", "secret");

            FakeAndroidKeyStore.failRsaUnwrapWith(BROKEN, 2);
            assertEquals("secret", store.read(options, "token"));
        }
    }

    @Test
    public void version9KeyThatIsRefusedByAWorkingKeystore_isNotLost() throws Exception {
        Version9.defaults(store).write("token", "secret");
        Map<String, ?> data = Map.copyOf(store.data().getAll());
        Map<String, ?> keys = Map.copyOf(store.keys().getAll());
        byte[] wrapped = Base64.decode(store.keys().getString(Version9.CBC_KEY, null), Base64.DEFAULT);

        FakeAndroidKeyStore.answerRsaUnwrapOf(wrapped, BROKEN);
        for (Map<String, Object> options : new Map[] {options(), biometric()}) {
            store.open(options).failure();
            store.restart();
            assertEquals(data, store.data().getAll());
            assertEquals(keys, store.keys().getAll());
        }

        FakeAndroidKeyStore.answerRsaUnwrapOf(null, null);
        assertEquals("secret", store.read(biometric(), "token"));
    }

    @Test
    public void version9KeyThatUnwrapsToNothing_isLost() throws Exception {
        for (Map<String, Object> options : new Map[] {options(), biometric()}) {
            tearDown();
            setUp();
            store.data().edit().clear().commit();
            store.keys().edit().clear().commit();
            new NamespacedConfigSource(store.context, StoreHarness.DATA_PREFS).edit().clear().commit();
            Version9.defaults(store).write("token", "secret");
            byte[] wrapped = Base64.decode(store.keys().getString(Version9.CBC_KEY, null), Base64.DEFAULT);

            FakeAndroidKeyStore.answerRsaUnwrapOf(wrapped, new byte[0]);
            assertNull(store.read(options, "token"));
            store.write(options, "token", "new");
            store.restart();
            assertEquals("new", store.read(options, "token"));
        }
    }

    @Test
    public void emptyStoreDuringAnOutage_keepsTheMovedKeyOfAnotherStore() throws Exception {
        Map<String, Object> other = biometric("sharedPreferencesName", "Other");
        Version9.defaults(store).write(prefs("Other"), PREFIX, "k", "w");
        store.prompt.failNextWith(FakePrompt.USER_CANCELED);
        store.open(other).failure(); // The old key was moved under the current RSA key.
        store.restart();

        FakeAndroidKeyStore.hideCertificates(100000);
        FakeAndroidKeyStore.failRsaUnwrapWith(BROKEN, 100000);
        store.open(options("sharedPreferencesName", "Third")).failure();

        FakeAndroidKeyStore.hideCertificates(0);
        FakeAndroidKeyStore.failRsaUnwrapWith(null, 0);
        store.restart();
        assertEquals("w", store.read(other, "k"));
    }

    @Test
    public void biometricKeyAtTheOtherLocation_isUsedBeforeDataIsDiscarded() {
        Map<String, Object> plain = biometric("sharedPreferencesName", "N");
        Map<String, Object> other = biometric("sharedPreferencesName", "X");
        store.write(biometric("storageNamespace", "N"), "token", "secret");
        store.restart();
        store.write(other, "k", "x"); // The key location that "plain" shares has a key now.
        store.restart();

        assertEquals("secret", store.read(plain, "token"));
        store.restart();
        assertEquals("secret", store.read(plain, "token"));
        store.restart();
        assertEquals("x", store.read(other, "k"));
    }

    @Test
    public void lostBiometricKey_keepsDataOfTheKeyAtTheOtherLocation() throws Exception {
        Map<String, Object> plain = biometric("sharedPreferencesName", "N");
        store.write(biometric("storageNamespace", "N"), "token", "secret");
        store.restart();
        store.write(biometric("sharedPreferencesName", "X"), "k", "x");
        store.restart();
        KeyStore keyStore = KeyStore.getInstance("AndroidKeyStore");
        keyStore.load(null);
        keyStore.deleteEntry(Version9.alias(store));

        assertEquals("secret", store.read(plain, "token"));
        store.restart();
        assertEquals("secret", store.read(plain, "token"));
    }

    @Test
    public void lostBiometricKeysAtBothLocations_startOver() {
        store.write(biometric("storageNamespace", "N"), "token", "secret");
        store.restart();
        store.write(biometric("sharedPreferencesName", "X"), "k", "x");
        store.restart();
        FakeAndroidKeyStore.invalidateAuthBoundKeys();

        Map<String, Object> plain = biometric("sharedPreferencesName", "N");
        assertNull(store.read(plain, "token"));
        store.write(plain, "token", "new");
        store.restart();
        assertEquals("new", store.read(plain, "token"));
    }

    @Test
    public void deleteAll_getsOutOfAVersion9KeyThatKeepsFailing() throws Exception {
        for (Map<String, Object> options : new Map[] {biometric(), options()}) {
            FakeAndroidKeyStore.failRsaUnwrapWith(null, 0);
            Version9.defaults(store).write("token", "secret");
            FakeAndroidKeyStore.failRsaUnwrapWith(BROKEN, 100000);
            store.open(options).failure();
            deleteAll(options);

            // For RSA options the new key is the same kind, so only that one works again.
            FakeAndroidKeyStore.failRsaUnwrapWith(BROKEN, options.equals(options()) ? 0 : 100000);
            store.write(options, "token", "new");
            store.restart();
            assertEquals("new", store.read(options, "token"));
            deleteAll(options);
        }
    }

    @Test
    public void version9KeyThatFailsForAnEmptyStore_isKeptForOtherData() throws Exception {
        Version9.defaults(store).write(prefs("Other"), PREFIX, "k", "w");
        FakeAndroidKeyStore.failRsaUnwrapWith(BROKEN, 100000);
        store.open(biometric()).failure();

        FakeAndroidKeyStore.failRsaUnwrapWith(null, 0);
        store.restart();
        assertEquals("w", store.read(options("sharedPreferencesName", "Other"), "k"));
    }

    @Test
    public void oneWrongLookup_doesNotReplaceTheRsaKeyOfVersion9() throws Exception {
        new Version9(store, Version9.OAEP, Version9.GCM, Version9.MISTYPED_GCM_KEY).write("token", "secret");

        FakeAndroidKeyStore.hideKeys(1);
        new StorageCipherFactory(new NamespacedConfigSource(store.context, StoreHarness.DATA_PREFS),
                Version9.OAEP, Version9.GCM, new FlutterSecureStorageConfig(options()))
                .getCurrentKeyCipher(store.context);

        assertEquals("secret", store.read(options(), "token"));
    }

    @Test
    public void upgradeStatus_warnsThatBiometricDataIsDeletedWithoutMigration() {
        Map<String, Object> options = options("migrateOnAlgorithmChange", "false");
        store.write(biometric(), "token", "secret");
        store.restart();

        assertEquals("authenticationRequired", store.upgradeStatus(options).get("reason"));
        assertEquals(true, store.upgradeStatus(options).get("willDiscardOnNextAccess"));
        assertEquals(false, store.upgradeStatus(biometric()).get("willDiscardOnNextAccess"));
        assertNull(store.read(options, "token"));
    }

    @Test
    public void upgradeStatus_usesTheMarkersOfVersion9() throws Exception {
        Map<String, Object> options = options("migrateOnAlgorithmChange", "false");
        new Version9(store, Version9.OAEP, Version9.GCM, Version9.MISTYPED_GCM_KEY).write("token", "secret");
        Version9.putMarkers(store.data(), Version9.OAEP, Version9.GCM);

        assertEquals(false, store.upgradeStatus(options).get("willDiscardOnNextAccess"));
        assertEquals("secret", store.read(options, "token"));
    }

    private static InvalidKeyException corruptedKey() {
        return new InvalidKeyException(ReflectionHelpers.<Exception>callConstructor(android.security.KeyStoreException.class,
                ClassParameter.from(int.class, -33), ClassParameter.from(String.class, "Invalid key blob")));
    }

    @Test
    public void version9DataUnderAnotherKeyPrefix_keepsItsKeyDuringAnOutage() throws Exception {
        Version9.defaults(store).write(prefs("Other"), "mine", "k", "w");
        FakeAndroidKeyStore.failRsaUnwrapWith(BROKEN, 100000);
        store.open(biometric()).failure();

        FakeAndroidKeyStore.failRsaUnwrapWith(null, 0);
        store.restart();
        assertEquals("w", store.read(options("sharedPreferencesName", "Other", "preferencesKeyPrefix", "mine"), "k"));
    }

    @Test
    public void filesThatAreNoStores_doNotBlockTheWayOut() throws Exception {
        // How shared_preferences used to store lists, and a kept copy of an old key.
        String list = "VGhpcyBpcyB0aGUgcHJlZml4IGZvciBhIGxpc3Qu" + Base64.encodeToString(new byte[100], Base64.DEFAULT);
        prefs("FlutterSharedPreferences").edit().putString("flutter.recent_items", list).commit();
        Version9.defaults(store).write("token", "secret");
        store.keys().edit().putString("Some_Key_BACKUP", Base64.encodeToString(new byte[256], Base64.DEFAULT)).commit();
        FakeAndroidKeyStore.failRsaUnwrapWith(BROKEN, 100000);
        deleteAll(biometric());

        store.write(biometric(), "token", "new");
        assertEquals("new", store.read(biometric(), "token"));
    }

    @Test
    public void leftoverBackupAndDamagedEntry_leaveTheRestReadable() {
        Map<String, Object> options = options("resetOnError", "false");
        store.write(options, "token", "secret");
        prefs("FlutterSecureStorageConfiguration:FlutterSecureStorage").edit().clear()
                .putString("FlutterSecureStorageBackupStatus", "complete").commit(); // As 11.2.0 left it.
        String token = PREFIX + "_token";
        String damaged = Base64.encodeToString(new byte[40], Base64.DEFAULT);
        store.data().edit().putString(token + "_BACKUP", store.data().getString(token, null))
                .putString(PREFIX + "_bad", damaged).putString(PREFIX + "_bad_BACKUP", damaged).commit();
        store.restart();

        assertEquals("secret", store.read(options, "token"));
        store.restart();
        assertEquals("secret", store.read(options, "token"));
        assertEquals(damaged, store.data().getString(PREFIX + "_bad", null));
    }

    @Test
    public void corruptedRsaKey_isReplacedAlthoughItAlsoProtectsAnOldKey() throws Exception {
        Map<String, Object> other = options("sharedPreferencesName", "Other");
        Version9.defaults(store).write("token", "secret");
        store.read(biometric(), "token"); // Moves the old key under the RSA key.
        store.restart();
        store.write(other, "k", "w");
        store.restart();
        Map<String, Object> third = options("sharedPreferencesName", "Third");
        store.write(third, "a", "1");
        store.restart();

        String alias = Version9.alias(store) + "OAEP";
        Key broken = rsaKey(alias);
        FakeAndroidKeyStore.failRsaUnwrapWith(corruptedKey(), 100000);
        store.read(third, "a");

        assertNotEquals("The corrupted key is still there", broken, rsaKey(alias));
    }

    private static Key rsaKey(String alias) throws Exception {
        KeyStore keyStore = KeyStore.getInstance("AndroidKeyStore");
        keyStore.load(null);
        return keyStore.getKey(alias, null);
    }

    @Test
    public void lostStoreNextToAnotherOne_isEmptiedAtOnce() throws Exception {
        store.write(biometric("sharedPreferencesName", "X"), "k", "x");
        store.restart();
        Map<String, Object> namespaced = biometric("storageNamespace", "N");
        store.write(namespaced, "token", "secret");
        store.restart();
        KeyStore keyStore = KeyStore.getInstance("AndroidKeyStore");
        keyStore.load(null);
        for (String alias : List.copyOf(FakeAndroidKeyStore.aliases())) {
            if (!alias.equals(Version9.alias(store))) {
                keyStore.deleteEntry(alias);
            }
        }

        store.open(namespaced).get();
        assertEquals(Set.of(), entries("N"));
        store.restart();
        assertEquals("x", store.read(biometric("sharedPreferencesName", "X"), "k"));
    }

    private Set<String> entries(String file) {
        Set<String> keys = new HashSet<>(prefs(file).getAll().keySet());
        keys.removeIf(key -> !key.startsWith(PREFIX));
        return keys;
    }

    @Test
    public void outageWithoutMigration_doesNotDeleteDataInTheCurrentFormat() {
        Map<String, Object> options = options("migrateOnAlgorithmChange", "false");
        store.write(options, "token", "secret");
        prefs("FlutterSecureStorageConfiguration:FlutterSecureStorage").edit().clear().commit(); // As 11.2.0 left it.
        store.restart();
        FakeAndroidKeyStore.failRsaUnwrapWith(BROKEN, 100000);
        store.open(options).failure();

        FakeAndroidKeyStore.failRsaUnwrapWith(null, 0);
        store.restart();
        assertEquals("secret", store.read(options, "token"));
    }

    @Test
    public void leftoverBackupWithoutMigration_doesNotDeleteDataInTheCurrentFormat() {
        Map<String, Object> options = options("migrateOnAlgorithmChange", "false");
        store.write(options, "token", "secret");
        SharedPreferences config = prefs("FlutterSecureStorageConfiguration:FlutterSecureStorage");
        config.edit().clear().putString("FlutterSecureStorageBackupStatus", "complete").commit();
        String token = PREFIX + "_token";
        store.data().edit().putString(token + "_BACKUP", store.data().getString(token, null)).commit();
        store.restart();

        assertEquals("secret", store.read(options, "token"));
    }

    @Test
    public void goingBackToVersion9_andUpdatingAgain_keepsTheNewData() throws Exception {
        store.write(biometric(), "token", "old");
        deleteAll(biometric());
        Version9.defaults(store).write("token", "secret");

        assertEquals("secret", store.read(options(), "token"));
        store.restart();
        assertEquals("secret", store.read(options(), "token"));
    }

    @Test
    public void rsaKeyThatMayProtectAnOldKey_isNotDeletedDuringAnOutage() throws Exception {
        Version9.defaults(store).write("token", "secret");
        store.prompt.failNextWith(FakePrompt.USER_CANCELED);
        store.open(biometric()).failure(); // The old key was moved under the current RSA key.
        store.restart();

        FakeAndroidKeyStore.failRsaUnwrapWith(BROKEN, 100000);
        StorageCipherFactory.deleteKeyMaterial(store.context, new FlutterSecureStorageConfig(options()),
                KeyCipherAlgorithm.RSA_ECB_OAEPwithSHA_256andMGF1Padding);

        FakeAndroidKeyStore.failRsaUnwrapWith(null, 0);
        assertEquals("secret", store.read(biometric(), "token"));
    }
}

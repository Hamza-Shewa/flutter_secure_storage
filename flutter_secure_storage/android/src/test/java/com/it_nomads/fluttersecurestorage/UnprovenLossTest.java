package com.it_nomads.fluttersecurestorage;

import static com.it_nomads.fluttersecurestorage.StoreHarness.PREFIX;
import static com.it_nomads.fluttersecurestorage.StoreHarness.biometric;
import static com.it_nomads.fluttersecurestorage.StoreHarness.options;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

import android.content.Context;
import android.content.SharedPreferences;

import com.it_nomads.fluttersecurestorage.ciphers.StorageCipherFactory;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import java.security.InvalidKeyException;
import java.security.KeyStore;
import java.util.Map;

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
}

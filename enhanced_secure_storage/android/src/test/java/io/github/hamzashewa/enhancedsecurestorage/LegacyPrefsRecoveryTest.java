package io.github.hamzashewa.enhancedsecurestorage;

import static io.github.hamzashewa.enhancedsecurestorage.StoreHarness.PREFIX;
import static io.github.hamzashewa.enhancedsecurestorage.StoreHarness.biometric;
import static io.github.hamzashewa.enhancedsecurestorage.StoreHarness.options;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import android.content.Context;
import android.os.SystemClock;

import com.google.crypto.tink.Aead;
import com.google.crypto.tink.DeterministicAead;
import com.google.crypto.tink.KeyTemplates;
import com.google.crypto.tink.KeysetHandle;
import com.google.crypto.tink.RegistryConfiguration;
import com.google.crypto.tink.aead.AeadConfig;
import com.google.crypto.tink.daead.DeterministicAeadConfig;
import com.google.crypto.tink.integration.android.AndroidKeysetManager;
import io.github.hamzashewa.enhancedsecurestorage.crypto.EncryptedSharedPreferences;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;
import org.robolectric.util.ReflectionHelpers;
import org.robolectric.util.ReflectionHelpers.ClassParameter;

import java.security.InvalidKeyException;
import java.security.KeyStore;
import java.util.Map;

/** When data that v9 left in EncryptedSharedPreferences is copied, and when it must stay away. */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 34)
public class LegacyPrefsRecoveryTest {

    private static final Map<String, Object> OFF = options("legacyEncryptedPrefsRecovery", "off");
    private static final Map<String, Object> FILL = options("legacyEncryptedPrefsRecovery", "fillMissing");

    private StoreHarness store;

    @Before
    public void setUp() throws Exception {
        store = new StoreHarness();
        AeadConfig.register();
        DeterministicAeadConfig.register();
        EncryptedSharedPreferences.forTest(StoreHarness.DATA_PREFS, store.data(),
                        keyset(LegacyEncryptedPrefsMigration.VALUE_KEYSET_ALIAS, "AES256_GCM")
                                .getPrimitive(RegistryConfiguration.get(), Aead.class),
                        keyset(LegacyEncryptedPrefsMigration.KEY_KEYSET_ALIAS, "AES256_SIV")
                                .getPrimitive(RegistryConfiguration.get(), DeterministicAead.class))
                .edit().putString(PREFIX + "_a", "1").putString("other_b", "2").commit();
    }

    private KeysetHandle keyset(String alias, String template) throws Exception {
        return new AndroidKeysetManager.Builder()
                .withKeyTemplate(KeyTemplates.get(template))
                .withSharedPref(store.context, alias, StoreHarness.DATA_PREFS)
                .withMasterKeyUri("android-keystore://" + LegacyEncryptedPrefsMigration.MASTER_KEY_ALIAS)
                .build()
                .getKeysetHandle();
    }

    @After
    public void tearDown() {
        store.close();
    }

    private static void deleteKeystoreKey(String alias) throws Exception {
        KeyStore keyStore = KeyStore.getInstance("AndroidKeyStore");
        keyStore.load(null);
        keyStore.deleteEntry(alias);
    }

    /** The app ran on current storage while the old data was still there, as 11.0 to 11.2 did. */
    private void useStoreWithoutRecovery() {
        store.write(OFF, "session", "x");
        store.restart();
    }

    @Test
    public void usedStore_oldValuesStayAwayAfterItIsEmptied() {
        useStoreWithoutRecovery();
        store.delete(options(), "session");
        store.restart();

        assertNull(store.read(options(), "a"));
        assertEquals("ok", store.upgradeStatus(options()).get("state"));
        store.restart();
        assertEquals("1", store.read(FILL, "a"));
    }

    @Test
    public void lostKey_doesNotBringOldValuesBack() throws Exception {
        useStoreWithoutRecovery();
        deleteKeystoreKey(Version9.alias(store) + "OAEP");

        assertNull(store.read(options(), "a"));
        assertNull(store.read(options(), "session"));
    }

    @Test
    public void biometricsPerOperation_copiesTheData() {
        Map<String, Object> options = biometric("requireBiometricsPerOperation", "true");
        // 11.2.0 opened the store without a key, so it copied nothing but saved its markers.
        Version9.putMarkers(store.context.getSharedPreferences(
                "FlutterSecureStorageConfiguration:FlutterSecureStorage", Context.MODE_PRIVATE), Version9.GCM, Version9.GCM);

        assertEquals("1", store.read(options, "a"));
        store.restart();
        store.prompt.shown.clear();
        assertEquals("1", store.read(options, "a"));
        assertEquals(1, store.prompt.shown.size());
    }

    @Test
    public void twoKeyPrefixes_areBothCopied() {
        assertEquals("1", store.read(options(), "a"));
        assertEquals("1", store.read(options(), "a"));
        store.restart();

        assertEquals("2", store.read(options("preferencesKeyPrefix", "other"), "b"));
        assertTrue(!LegacyEncryptedPrefsMigration.hasKeysets(store.data()));
    }

    @Test
    public void flagOfVersion10WithoutACopy_isIgnored() {
        store.context.getSharedPreferences("FlutterSecureStorageConfiguration:FlutterSecureStorage", Context.MODE_PRIVATE)
                .edit().putBoolean(LegacyEncryptedPrefsMigration.MIGRATED_FLAG, true).commit();

        assertEquals("1", store.read(options(), "a"));
    }

    @Test
    public void upgradeStatus_tellsRecoverableFromLost() throws Exception {
        assertEquals("ok", store.upgradeStatus(options()).get("state"));
        assertEquals(1, store.upgradeStatus(options()).get("entryCount"));
        assertEquals("legacyDataUnreadable", store.upgradeStatus(OFF).get("state"));
        assertEquals("ok", store.upgradeStatus(options("preferencesKeyPrefix", "third")).get("state"));

        deleteKeystoreKey(LegacyEncryptedPrefsMigration.MASTER_KEY_ALIAS);
        assertEquals("legacyDataUnreadable", store.upgradeStatus(options()).get("state"));
    }

    @Test
    public void leftoversOfTheOldFormat_areNoData() throws Exception {
        deleteKeystoreKey(LegacyEncryptedPrefsMigration.MASTER_KEY_ALIAS);
        store.write(biometric(), "token", "secret");
        store.delete(biometric(), "token");
        store.restart();

        // Only an empty store replaces a key that fails for an unknown reason.
        FakeAndroidKeyStore.failExistingAesKeysWith(new InvalidKeyException("Unknown"));
        store.write(biometric(), "token", "new");
        assertEquals("new", store.read(biometric(), "token"));
    }

    private void deleteAll(String key) throws Exception {
        store.restart();
        store.storage.initializeWithoutUnlocking(new FlutterSecureStorageConfig(options()));
        if (key == null) {
            store.storage.deleteAll();
        } else {
            store.storage.delete(store.storage.addPrefixToKey(key));
        }
        store.restart();
    }

    @Test
    public void failingMasterKey_doesNotHideTheOldValues() {
        FakeAndroidKeyStore.failExistingAesKeysWith(new InvalidKeyException("Keystore busy"));
        store.open(options()).failure();
        store.open(biometric("requireBiometricsPerOperation", "true")).failure();

        FakeAndroidKeyStore.failExistingAesKeysWith(null);
        store.restart();
        assertEquals("1", store.read(options(), "a"));
    }

    @Test
    public void damagedKeyset_opensTheStoreWithoutTheOldValues() {
        store.data().edit().putString(LegacyEncryptedPrefsMigration.VALUE_KEYSET_ALIAS, "00").commit();

        assertNull(store.read(options(), "a"));
        store.write(options(), "a", "new");
        assertEquals("new", store.read(options(), "a"));
    }

    @Test
    public void deleteAll_isTheWayOutOfAFailingMasterKey() throws Exception {
        FakeAndroidKeyStore.failExistingAesKeysWith(new InvalidKeyException("Unknown"));
        store.open(options()).failure();
        deleteAll(null);

        assertNull(store.read(options(), "a"));
    }

    @Test
    public void deletedWhileTheMasterKeyIsHidden_staysDeleted() throws Exception {
        FakeAndroidKeyStore.hideKeys(1000);
        deleteAll(null);

        FakeAndroidKeyStore.hideKeys(0);
        assertNull(store.read(options(), "a"));
    }

    @Test
    public void deleteThatCanNotReachTheOldValue_isAnError() throws Exception {
        FakeAndroidKeyStore.failExistingAesKeysWith(new InvalidKeyException("Keystore busy"));
        assertThrows(Exception.class, () -> deleteAll("a"));

        FakeAndroidKeyStore.failExistingAesKeysWith(null);
        deleteAll("a");
        assertNull(store.read(options(), "a"));
    }

    @Test
    public void corruptedMasterKey_opensTheStoreWithoutTheOldValues() {
        FakeAndroidKeyStore.failExistingAesKeysWith(new InvalidKeyException(ReflectionHelpers.<Exception>callConstructor(
                android.security.KeyStoreException.class, ClassParameter.from(int.class, -33),
                ClassParameter.from(String.class, "Invalid key blob"))));

        assertNull(store.read(options(), "a"));
        store.write(options(), "a", "new");
        assertEquals("new", store.read(options(), "a"));
    }

    @Test
    public void lostMasterKey_doesNotSlowDownEveryDelete() throws Exception {
        deleteKeystoreKey(LegacyEncryptedPrefsMigration.MASTER_KEY_ALIAS);
        store.write(options(), "b", "1");
        store.restart();
        store.write(options(), "b", "2");

        long before = SystemClock.uptimeMillis();
        deleteAll("b");
        deleteAll(null);
        assertEquals(0, SystemClock.uptimeMillis() - before);
    }

    @Test
    public void outageDuringTheUpgradeCheck_doesNotHideTheOldValuesLater() {
        FakeAndroidKeyStore.hideKeys(100000);
        store.upgradeStatus(options());
        FakeAndroidKeyStore.hideKeys(0);

        assertEquals("1", store.read(options(), "a"));
    }

    @Test
    public void outageThatEndsAtAnyMoment_provesNoLoss() {
        FlutterSecureStorageConfig config = new FlutterSecureStorageConfig(options());
        for (int failures = 1; failures <= 12; failures++) {
            FakeAndroidKeyStore.failExistingAesKeysWith(new InvalidKeyException("Unknown Keystore error"), failures);
            assertTrue("After " + failures, LegacyEncryptedPrefsMigration.isPending(store.context, config,
                    store.data(), new NamespacedConfigSource(store.context, StoreHarness.DATA_PREFS)));
        }
    }

    @Test
    public void valueDeletedDuringAShortFailure_staysDeletedWithFillMissing() throws Exception {
        useStoreWithoutRecovery();
        FakeAndroidKeyStore.failExistingAesKeysWith(new InvalidKeyException("Unknown Keystore error"), 2);
        deleteAll("a");

        store.restart();
        assertNull(store.read(FILL, "a"));
    }
}

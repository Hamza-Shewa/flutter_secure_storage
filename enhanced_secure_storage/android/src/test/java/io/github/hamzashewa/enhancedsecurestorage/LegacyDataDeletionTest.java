package io.github.hamzashewa.enhancedsecurestorage;

import static io.github.hamzashewa.enhancedsecurestorage.StoreHarness.PREFIX;
import static io.github.hamzashewa.enhancedsecurestorage.StoreHarness.options;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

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

/** Deleting data that v9 left in EncryptedSharedPreferences and that was never migrated. */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 34)
public class LegacyDataDeletionTest {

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
                .edit().putString(PREFIX + "_a", "1").putString(PREFIX + "_b", "2").commit();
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

    @Test
    public void withoutDeleting_theDataIsMigrated() {
        assertEquals("1", store.read(options(), "a"));
        assertEquals("2", store.read(options(), "b"));
    }

    @Test
    public void deletedEntry_doesNotComeBack() throws Exception {
        store.storage.initializeWithoutUnlocking(new FlutterSecureStorageConfig(options()));
        store.storage.delete(PREFIX + "_a");

        assertNull(store.read(options(), "a"));
        assertEquals("2", store.read(options(), "b"));
    }

    @Test
    public void deleteAll_leavesNothingToComeBack() throws Exception {
        store.storage.initializeWithoutUnlocking(new FlutterSecureStorageConfig(options()));
        store.storage.deleteAll();

        assertNull(store.read(options(), "a"));
        assertNull(store.read(options(), "b"));
    }

    @Test
    public void deleteAllWithDamagedKeysets_stillSucceeds() throws Exception {
        String keyset = store.data().getString(LegacyEncryptedPrefsMigration.KEY_KEYSET_ALIAS, null);
        store.data().edit().putString(LegacyEncryptedPrefsMigration.KEY_KEYSET_ALIAS, "damaged").commit();
        store.storage.initializeWithoutUnlocking(new FlutterSecureStorageConfig(options()));
        store.storage.deleteAll();

        store.data().edit().putString(LegacyEncryptedPrefsMigration.KEY_KEYSET_ALIAS, keyset).commit();
        assertNull(store.read(options(), "a"));
    }
}

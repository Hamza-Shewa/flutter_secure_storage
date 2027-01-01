package io.github.hamzashewa.enhancedsecurestorage;

import static io.github.hamzashewa.enhancedsecurestorage.StoreHarness.PREFIX;
import static io.github.hamzashewa.enhancedsecurestorage.StoreHarness.biometric;
import static io.github.hamzashewa.enhancedsecurestorage.StoreHarness.options;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import android.content.Context;
import android.content.SharedPreferences;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import java.util.Map;

/** Switching a store between default and biometric protection. */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 34)
public class MigrationSafetyTest {

    private static final String CONFIG_PREFS = "FlutterSecureStorageConfiguration:FlutterSecureStorage";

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
    public void defaultMode_neverPrompts() {
        store.write(options(), "token", "secret");
        store.restart();

        assertEquals("secret", store.read(options(), "token"));
        assertTrue(store.prompt.shown.isEmpty());
    }

    @Test
    public void roundTrip_keepsDataAndLeavesNoCopies() {
        for (String backup : new String[] {"false", "true"}) {
            store.restart();
            store.write(options("migrateWithBackup", backup), "token", "secret" + backup);
            store.restart();
            assertEquals("secret" + backup, store.read(biometric("migrateWithBackup", backup), "token"));
            store.restart();
            assertEquals("secret" + backup, store.read(options("migrateWithBackup", backup), "token"));

            assertEquals(1, store.readAll(options("migrateWithBackup", backup)).get().size());
            for (String key : store.data().getAll().keySet()) {
                assertFalse(key, key.endsWith("_BACKUP"));
            }
        }
    }

    @Test
    public void optionChangeWhileRunning_appliesAtOnce() {
        store.write(options(), "token", "secret");
        String unprotected = store.data().getString(PREFIX + "_token", null);

        assertEquals("secret", store.read(biometric(), "token"));

        assertEquals(1, store.prompt.shown.size());
        assertFalse(unprotected.equals(store.data().getString(PREFIX + "_token", null)));
    }

    @Test
    public void crashBeforeTheMarkersAreSaved_isCompletedOnTheNextStart() {
        store.write(options(), "token", "secret");
        store.restart();
        store.read(biometric(), "token");

        // What the disk holds if the process dies between the two commits.
        SharedPreferences markers = store.context.getSharedPreferences(CONFIG_PREFS, Context.MODE_PRIVATE);
        String rsa = "RSA_ECB_OAEPwithSHA_256andMGF1Padding";
        store.data().edit().putString("FlutterSecureStorageMigratedTo",
                StoreHarness.BIOMETRIC + "|AES_GCM_NoPadding").commit();
        markers.edit().putString("FlutterSecureSAlgorithmKey", rsa).commit();
        store.restart();

        assertEquals("authenticationRequired", store.upgradeStatus(biometric()).get("reason"));
        assertEquals("secret", store.read(biometric(), "token"));
        assertEquals(StoreHarness.BIOMETRIC, markers.getString("FlutterSecureSAlgorithmKey", null));
        assertFalse(store.data().contains("FlutterSecureStorageMigratedTo"));
    }

    @Test
    public void entriesOfAnotherKeyPrefix_moveAlong() {
        store.write(options("preferencesKeyPrefix", "other"), "k", "v");
        store.restart();
        store.write(options(), "token", "secret");
        store.restart();
        store.read(biometric(), "token");

        store.restart();
        assertEquals("v", store.read(biometric("preferencesKeyPrefix", "other"), "k"));
    }

    @Test
    public void otherInstanceOfTheSameFile_noticesTheMigration() {
        store.write(options("preferencesKeyPrefix", "other"), "k", "v");
        FlutterSecureStorage openedBefore = store.storage;
        store.restart();
        store.write(options(), "token", "secret");
        store.read(biometric(), "token");
        store.storage = openedBefore;

        assertEquals("v", store.read(biometric("preferencesKeyPrefix", "other"), "k"));
    }

    @Test
    public void storesInOtherFiles_keepTheirSharedKey() {
        store.write(options("sharedPreferencesName", "Other"), "k", "v");
        store.restart();
        store.write(options(), "token", "secret");
        store.restart();
        store.read(biometric(), "token");
        store.restart();
        store.open(biometric("migrateOnAlgorithmChange", "false", "sharedPreferencesName", "Third")).get();

        store.restart();
        assertEquals("v", store.read(options("sharedPreferencesName", "Other"), "k"));
    }

    @Test
    public void namespacedStore_deletesTheOldKey() {
        store.write(options("storageNamespace", "ns"), "token", "secret");
        store.restart();
        assertEquals("secret", store.read(biometric("storageNamespace", "ns"), "token"));

        for (String alias : FakeAndroidKeyStore.aliases()) {
            assertFalse(alias, alias.contains("KeyOAEP"));
        }
    }

    @Test
    public void damagedEntry_isDroppedOnlyWithResetOnError() {
        for (String reset : new String[] {"false", "true"}) {
            String name = "Damaged" + reset;
            Map<String, Object> from = options("resetOnError", reset, "sharedPreferencesName", name);
            Map<String, Object> to = biometric("resetOnError", reset, "sharedPreferencesName", name);
            store.restart();
            store.write(from, "good", "kept");
            SharedPreferences data = store.context.getSharedPreferences(name, Context.MODE_PRIVATE);
            data.edit().putString(PREFIX + "_bad", "bm90IGNpcGhlcnRleHQgYXQgYWxsIGF0IGFsbA==").commit();
            Map<String, ?> before = Map.copyOf(data.getAll());
            store.restart();

            if (reset.equals("false")) {
                store.open(to).failure();
                assertEquals(before, data.getAll());
            } else {
                assertEquals("kept", store.read(to, "good"));
                assertFalse(data.contains(PREFIX + "_bad"));
                assertEquals("legacyDataDiscarded", store.upgradeStatus(to).get("state"));
            }
        }
    }

    @Test
    public void lostKeyFromAnEarlierBiometricPeriod_isReplacedWithoutLosingData() {
        store.write(biometric(), "token", "secret");
        store.restart();
        store.read(options(), "token");
        FakeAndroidKeyStore.invalidateAuthBoundKeys();

        store.restart();
        assertEquals("secret", store.read(biometric(), "token"));
        assertEquals("ok", store.upgradeStatus(options()).get("state").equals("legacyDataDiscarded") ? "lost" : "ok");
    }

    @Test
    public void backupLeftByAnInterruptedOlderMigration_isRecovered() {
        store.write(options(), "token", "secret");
        moveToBackup(store.data());
        moveToBackup(store.keys());
        store.context.getSharedPreferences(CONFIG_PREFS, Context.MODE_PRIVATE).edit()
                .putString("FlutterSecureStorageBackupStatus", "complete").commit();

        store.restart();
        assertEquals("secret", store.read(biometric("migrateWithBackup", "true"), "token"));
        assertFalse(store.data().contains(PREFIX + "_token_BACKUP"));
    }

    @Test
    public void staleBackup_doesNotReplaceNewerData() {
        store.write(options(), "token", "old");
        String old = store.data().getString(PREFIX + "_token", null);
        store.write(options(), "token", "new");
        store.data().edit().putString(PREFIX + "_token_BACKUP", old).commit();
        store.context.getSharedPreferences(CONFIG_PREFS, Context.MODE_PRIVATE).edit()
                .putString("FlutterSecureStorageBackupStatus", "complete").commit();

        store.restart();
        assertEquals("new", store.read(biometric("migrateWithBackup", "true"), "token"));
    }

    private static void moveToBackup(SharedPreferences prefs) {
        SharedPreferences.Editor editor = prefs.edit();
        for (Map.Entry<String, ?> entry : prefs.getAll().entrySet()) {
            editor.remove(entry.getKey()).putString(entry.getKey() + "_BACKUP", (String) entry.getValue());
        }
        editor.commit();
    }
}

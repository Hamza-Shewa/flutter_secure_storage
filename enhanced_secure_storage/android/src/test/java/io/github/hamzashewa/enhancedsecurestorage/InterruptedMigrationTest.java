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
import android.util.Base64;

import io.github.hamzashewa.enhancedsecurestorage.ciphers.KeyCipherAlgorithm;
import io.github.hamzashewa.enhancedsecurestorage.ciphers.StorageCipherFactory;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import java.security.InvalidKeyException;
import java.util.Map;

import javax.crypto.BadPaddingException;

/** What a migration of 10.x or 11.0 to 11.2 leaves on disk when the process dies in it. */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 34)
public class InterruptedMigrationTest {

    private static final String STATUS = "FlutterSecureStorageBackupStatus";
    private static final String TOKEN = PREFIX + "_token";

    private StoreHarness store;

    @Before
    public void setUp() {
        store = new StoreHarness();
    }

    @After
    public void tearDown() {
        store.close();
    }

    private SharedPreferences config() {
        return store.context.getSharedPreferences(
                "FlutterSecureStorageConfiguration:FlutterSecureStorage", Context.MODE_PRIVATE);
    }

    private void setMarkers(String keyCipher) {
        Version9.putMarkers(config(), keyCipher, Version9.GCM);
        store.restart();
        store.prompt.shown.clear();
    }

    private static void moveToBackup(SharedPreferences prefs) {
        SharedPreferences.Editor editor = prefs.edit();
        for (Map.Entry<String, ?> entry : prefs.getAll().entrySet()) {
            editor.remove(entry.getKey()).putString(entry.getKey() + "_BACKUP", (String) entry.getValue());
        }
        editor.commit();
    }

    @Test
    public void toBiometrics_dataConvertedButMarkersOld() {
        store.write(options(), "other", "x"); // The old key still exists.
        store.delete(options(), "other");
        store.restart();
        store.write(biometric(), "token", "secret");
        config().edit().putString(STATUS, "deleted").commit();
        setMarkers(Version9.OAEP);

        assertEquals("secret", store.read(biometric("migrateWithBackup", "true"), "token"));
        assertFalse("legacyDataDiscarded".equals(store.upgradeStatus(biometric()).get("state")));
    }

    @Test
    public void toBiometrics_dataConvertedAndOldKeyGone() {
        store.write(biometric(), "token", "secret");
        setMarkers(Version9.OAEP);

        assertEquals("secret", store.read(biometric(), "token"));
    }

    @Test
    public void fromBiometrics_dataConvertedButMarkersOld() {
        store.write(options(), "token", "secret");
        setMarkers(StoreHarness.BIOMETRIC);

        assertEquals("secret", store.read(options("migrateWithBackup", "true"), "token"));
        assertTrue(store.prompt.shown.isEmpty());
    }

    @Test
    public void toBiometrics_markersNewButDataOld() {
        store.write(options(), "token", "secret");
        setMarkers(StoreHarness.BIOMETRIC);

        assertEquals("ok", store.upgradeStatus(biometric()).get("state"));
        assertEquals("secret", store.read(biometric(), "token"));
        store.restart();
        assertEquals("secret", store.read(biometric(), "token"));
        assertEquals(2, store.prompt.shown.size());
    }

    @Test
    public void toBiometricsPerOperation_markersNewButDataOld() {
        store.write(options(), "token", "secret");
        setMarkers(StoreHarness.BIOMETRIC);

        assertEquals("secret", store.read(biometric("requireBiometricsPerOperation", "true"), "token"));
    }

    @Test
    public void fromBiometrics_markersNewButDataOld() {
        store.write(biometric(), "token", "secret");
        setMarkers(Version9.OAEP);

        assertEquals("authenticationRequired", store.upgradeStatus(options()).get("reason"));
        assertEquals("secret", store.read(options(), "token"));
        store.restart();
        assertEquals("secret", store.read(options(), "token"));
        assertEquals(1, store.prompt.shown.size());
    }

    /** Both keys were used since: the app kept writing after the interrupted migration. */
    private void writeWithBothKeys(boolean endBiometric) {
        store.write(endBiometric ? options() : biometric(), "old", "1");
        String old = store.data().getString(PREFIX + "_old", null);
        store.delete(options(), "old");
        store.restart();
        store.write(endBiometric ? biometric() : options(), "new", "2");
        store.data().edit().putString(PREFIX + "_old", old).commit();
        store.restart();
    }

    @Test
    public void entryLeftUnderTheOldKey_isRecoveredWhenRead() {
        for (boolean endBiometric : new boolean[] {true, false}) {
            Map<String, Object> options = endBiometric ? biometric() : options();
            writeWithBothKeys(endBiometric);

            assertEquals("1", store.read(options, "old"));
            assertEquals("2", store.read(options, "new"));
            store.restart();
            assertEquals(Map.of("old", "1", "new", "2"), store.readAll(options).get());
            store.delete(options, "old");
            store.delete(options, "new");
            store.restart();
        }
    }

    @Test
    public void entryLeftUnderTheOldKey_isInReadAll() {
        writeWithBothKeys(false);

        assertEquals(Map.of("old", "1", "new", "2"), store.readAll(options()).get());
    }

    @Test
    public void unansweredPrompt_doesNotDiscardAnEntryLeftUnderTheOldKey() {
        writeWithBothKeys(false);
        store.open(options()).get();
        store.prompt.failNextWith(FakePrompt.USER_CANCELED);

        StoreHarness.Outcome<String> outcome = new StoreHarness.Outcome<>();
        store.storage.read(PREFIX + "_old", outcome);

        outcome.failure();
        assertEquals("1", store.read(options(), "old"));
    }

    @Test
    public void failingOldKey_doesNotDiscardAnEntryLeftUnderIt() {
        writeWithBothKeys(true);
        store.open(biometric()).get();
        FakeAndroidKeyStore.failRsaUnwrapWith(new InvalidKeyException("Keystore busy"), 1000);
        StoreHarness.Outcome<String> outcome = new StoreHarness.Outcome<>();
        store.storage.read(PREFIX + "_old", outcome);
        outcome.failure();

        FakeAndroidKeyStore.failRsaUnwrapWith(null, 0);
        assertEquals("1", store.read(biometric(), "old"));
    }

    @Test
    public void lostBiometricKey_keepsWhatTheOldKeyDecrypts() {
        writeWithBothKeys(true);
        FakeAndroidKeyStore.invalidateAuthBoundKeys();

        assertEquals("1", store.read(biometric(), "old"));
        assertNull(store.read(biometric(), "new"));
    }

    @Test
    public void onlyTheBackupIsLeft_isRestoredWithItsKeys() {
        store.write(options(), "token", "secret");
        moveToBackup(store.data());
        moveToBackup(store.keys());
        config().edit().putString(STATUS, "complete").commit();
        store.restart();

        assertEquals("secret", store.read(options(), "token"));
        for (SharedPreferences prefs : new SharedPreferences[] {store.data(), store.keys()}) {
            for (String key : prefs.getAll().keySet()) {
                assertFalse(key, key.endsWith("_BACKUP"));
            }
        }
        store.restart();
        assertEquals("secret", store.read(options(), "token"));
    }

    @Test
    public void appKeysThatEndLikeABackup_areKept() throws Exception {
        store.write(options(), "token", "secret");
        store.write(options(), "x_BACKUP", "mine");
        store.data().edit().putString(TOKEN + "_BACKUP", store.data().getString(TOKEN, null)).commit();
        config().edit().putString(STATUS, "complete").commit();
        store.restart();

        assertEquals("mine", store.read(options(), "x_BACKUP"));
        assertFalse(store.data().contains(TOKEN + "_BACKUP"));

        config().edit().putString(STATUS, "deleted").commit();
        store.write(options(), "x", "1");
        store.delete(options(), "x");
        assertEquals("mine", store.read(options(), "x_BACKUP"));
    }

    @Test
    public void damagedEntryNextToABackup_doesNotLockTheStore() {
        Map<String, Object> options = options("resetOnError", "false");
        store.write(options, "token", "secret");
        store.data().edit().putString(TOKEN + "_BACKUP", store.data().getString(TOKEN, null))
                .putString(PREFIX + "_bad", "bm90IGNpcGhlcnRleHQgYXQgYWxsIGF0IGFsbA==").commit();
        config().edit().putString(STATUS, "complete").commit();
        store.restart();

        assertEquals("secret", store.read(options, "token"));
        assertTrue(store.data().contains(PREFIX + "_bad"));
    }

    @Test
    public void onlyTheBackupIsLeft_isReported() {
        store.write(options(), "token", "secret");
        moveToBackup(store.data());
        moveToBackup(store.keys());
        config().edit().putString(STATUS, "complete").commit();
        store.restart();

        Map<String, Object> status = store.upgradeStatus(options());
        assertEquals("ok", status.get("state"));
        assertEquals(1, status.get("entryCount"));
    }

    // ---- Killed while Android creates the RSA key ----

    @Test
    public void killedWhileCreatingTheRsaKey_version9DataIsStillReadable() throws Exception {
        for (Map<String, Object> options : new Map[] {options(), biometric()}) {
            Version9.defaults(store).write("token", "secret");
            FakeAndroidKeyStore.killRsaGeneration(true);
            store.open(options).failure();
            FakeAndroidKeyStore.killRsaGeneration(false);

            store.restart();
            assertEquals("secret", store.read(options, "token"));
            store.write(options, "other", "1");
            store.restart();
            assertEquals("secret", store.read(options, "token"));
            store.close();
            store = new StoreHarness();
        }
    }

    @Test
    public void killedWhileReplacingALostRsaKey_startsOver() {
        store.write(options(), "token", "secret");
        store.restart();
        FakeAndroidKeyStore.loseAllKeys(); // The files were restored on another phone.
        FakeAndroidKeyStore.killRsaGeneration(true);
        store.open(options()).failure();
        FakeAndroidKeyStore.killRsaGeneration(false);

        store.restart();
        assertNull(store.read(options(), "token"));
        store.write(options(), "token", "new");
        store.restart();
        assertEquals("new", store.read(options(), "token"));
    }

    @Test
    public void certificateHiddenRightAfterCreatingTheKey_doesNotReplaceIt() {
        store.write(options(), "token", "secret");
        store.restart();
        FakeAndroidKeyStore.hideCertificates(100);
        store.read(options(), "token");

        FakeAndroidKeyStore.hideCertificates(0);
        store.restart();
        assertEquals("secret", store.read(options(), "token"));
    }

    @Test
    public void halfRsaKeyOfAnOlderVersion_isReplacedIfNothingNeedsIt() throws Exception {
        Version9.defaults(store).write("token", "secret");
        FakeAndroidKeyStore.killRsaGeneration(true);
        store.open(options()).failure();
        FakeAndroidKeyStore.killRsaGeneration(false);
        store.keys().edit().remove("UnfinishedKeyOAEP").commit(); // Older versions don't set it.

        store.restart();
        assertEquals("secret", store.read(options(), "token"));
        store.restart();
        assertEquals("secret", store.read(options(), "token"));
    }

    @Test
    public void markerLeftByAnOutage_doesNotReplaceAKeyInUse() {
        store.write(options(), "token", "secret");
        store.restart();
        store.keys().edit().putBoolean("UnfinishedKeyOAEP", true).commit();
        FakeAndroidKeyStore.hideCertificates(100000);
        store.open(options());

        FakeAndroidKeyStore.hideCertificates(0);
        store.restart();
        assertEquals("secret", store.read(options(), "token"));
    }

    @Test
    public void keyRefusingItsDataKeyForAMoment_isNotReplacedWithoutAMarker() {
        store.write(options(), "token", "secret");
        store.restart();
        String wrapped = StorageCipherFactory.readWrappedKey(store.context,
                new FlutterSecureStorageConfig(options()), KeyCipherAlgorithm.RSA_ECB_OAEPwithSHA_256andMGF1Padding);
        FakeAndroidKeyStore.answerRsaUnwrapOf(Base64.decode(wrapped, Base64.DEFAULT),
                new InvalidKeyException(new BadPaddingException()));
        FakeAndroidKeyStore.hideCertificates(100000);
        store.open(options());

        FakeAndroidKeyStore.answerRsaUnwrapOf(null, null);
        FakeAndroidKeyStore.hideCertificates(0);
        store.restart();
        assertEquals("secret", store.read(options(), "token"));
    }

    @Test
    public void backupUnderTheOldKeyAndDamagedEntry_leaveTheRestReadable() throws Exception {
        String token = PREFIX + "_token";
        Version9.defaults(store).write("token", "secret");
        String oldValue = store.data().getString(token, null);
        Map<String, ?> oldKeys = Map.copyOf(store.keys().getAll());
        store.read(options(), "token"); // Converts it.

        SharedPreferences.Editor keys = store.keys().edit();
        for (Map.Entry<String, ?> old : oldKeys.entrySet()) {
            keys.putString(old.getKey(), (String) old.getValue());
        }
        keys.commit();
        // As 10.3.4 left it when it was killed before it saved the markers.
        store.context.getSharedPreferences("FlutterSecureStorageConfiguration:FlutterSecureStorage", Context.MODE_PRIVATE)
                .edit().clear().putString("FlutterSecureStorageBackupStatus", "complete").commit();
        store.data().edit().putString(token + "_BACKUP", oldValue).putString(PREFIX + "_bad", "AAAA").commit();
        store.restart();

        assertEquals("secret", store.read(options("resetOnError", "false"), "token"));
    }
}

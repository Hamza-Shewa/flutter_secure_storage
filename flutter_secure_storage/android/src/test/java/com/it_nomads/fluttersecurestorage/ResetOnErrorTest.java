package com.it_nomads.fluttersecurestorage;

import android.app.KeyguardManager;
import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.hardware.biometrics.BiometricManager;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.Shadows;
import org.robolectric.annotation.Config;
import org.robolectric.shadow.api.Shadow;
import org.robolectric.shadows.ShadowBiometricManager;

import java.io.InputStream;
import java.io.OutputStream;
import java.security.InvalidKeyException;
import java.security.Key;
import java.security.KeyStoreSpi;
import java.security.Provider;
import java.security.ProviderException;
import java.security.SecureRandom;
import java.security.Security;
import java.security.cert.Certificate;
import java.security.spec.AlgorithmParameterSpec;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import javax.crypto.KeyGeneratorSpi;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

/** resetOnError when the Keystore key can't be used, before and after the reset (#1282). */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 34)
public class ResetOnErrorTest {

    private static final String NAMESPACE = "reset_on_error_test";
    private static final String OTHER_STORE = "other_store";

    private Context context;
    private FlutterSecureStorageConfig config;
    private SharedPreferences dataPrefs;

    @Before
    public void setUp() {
        FakeKeystore.keys.clear();
        FakeKeystore.generated = 0;
        FakeKeystore.unusableKeys = 0;
        FakeKeystore.strongBoxFails = false;
        FakeKeystore.lastSpec = null;
        Security.addProvider(new FakeKeystore());

        context = RuntimeEnvironment.getApplication();
        Shadows.shadowOf(context.getSystemService(KeyguardManager.class)).setIsDeviceSecure(true);
        ShadowBiometricManager biometrics =
                Shadow.extract(context.getSystemService(BiometricManager.class));
        biometrics.setCanAuthenticate(true);

        config = config("true", "true");
        dataPrefs = context.getSharedPreferences(config.getEffectiveDataPrefsName(), Context.MODE_PRIVATE);
        dataPrefs.edit().putString(storedKey(), "c3RvcmVk").commit();
        SharedPreferences.Editor markers =
                new NamespacedConfigSource(context, config.getEffectiveDataPrefsName()).edit();
        markers.putString("FlutterSecureSAlgorithmKey", "AES_GCM_NoPadding");
        markers.putString("FlutterSecureSAlgorithmStorage", "AES_GCM_NoPadding");
        markers.commit();
    }

    @After
    public void tearDown() {
        Security.removeProvider("AndroidKeyStore");
    }

    private FlutterSecureStorageConfig config(String resetOnError, String migrateOnAlgorithmChange) {
        Map<String, Object> options = new HashMap<>();
        options.put("storageNamespace", NAMESPACE);
        options.put("keyCipherAlgorithm", "AES_GCM_NoPadding");
        options.put("storageCipherAlgorithm", "AES_GCM_NoPadding");
        options.put("enforceBiometrics", "true");
        options.put("requireBiometricsPerOperation", "true");
        options.put("biometricType", "strongBiometricOnly");
        options.put("resetOnError", resetOnError);
        options.put("migrateOnAlgorithmChange", migrateOnAlgorithmChange);
        return new FlutterSecureStorageConfig(options);
    }

    private String storedKey() {
        return config.getSharedPreferencesKeyPrefix() + "_password";
    }

    private Outcome initialize(FlutterSecureStorageConfig config) {
        Outcome outcome = new Outcome();
        new FlutterSecureStorage(context).initialize(config, outcome);
        return outcome;
    }

    private void assertStopsAfterOneReset(FlutterSecureStorageConfig config) {
        FakeKeystore.unusableKeys = Integer.MAX_VALUE;

        Outcome outcome = initialize(config);

        assertEquals(0, outcome.successes);
        assertEquals("the caller is answered once", 1, outcome.errors.size());
        Exception error = outcome.errors.get(0);
        assertTrue(error.getMessage(), error.getMessage().startsWith("STORAGE_RESET_FAILED: "));
        assertTrue("keeps the cause", error.getCause() instanceof InvalidKeyException);
        assertEquals("the original key and the one made by the reset", 2, FakeKeystore.generated);
        assertFalse(dataPrefs.contains(storedKey()));
    }

    @Test
    public void newKeyFailsToo_stopsAfterOneReset() {
        assertStopsAfterOneReset(config("true", "false"));
    }

    @Test
    public void newKeyFailsToo_withMigrationOn_stopsAfterOneReset() {
        assertStopsAfterOneReset(config("true", "true"));
    }

    @Test
    public void newKeyFailsToo_leavesOtherStoresAlone() {
        SharedPreferences other = context.getSharedPreferences(OTHER_STORE, Context.MODE_PRIVATE);
        other.edit().putString(storedKey(), "kept").commit();
        FakeKeystore.unusableKeys = Integer.MAX_VALUE;

        initialize(config("true", "false"));

        assertEquals("kept", other.getString(storedKey(), null));
    }

    @Test
    public void laterCall_canResetAgain_andWorksOnceKeysDo() {
        FakeKeystore.unusableKeys = 2;
        FlutterSecureStorage storage = new FlutterSecureStorage(context);
        Outcome first = new Outcome();
        Outcome second = new Outcome();

        storage.initialize(config("true", "false"), first);
        storage.initialize(config("true", "false"), second);

        assertEquals(1, first.errors.size());
        assertEquals(second.errors.toString(), 1, second.successes);
    }

    @Test
    public void newKeyWorks_resetSucceeds() {
        FakeKeystore.unusableKeys = 1;

        Outcome outcome = initialize(config("true", "false"));

        assertEquals(outcome.errors.toString(), 1, outcome.successes);
        assertEquals(2, FakeKeystore.generated);
        assertFalse(dataPrefs.contains(storedKey()));
    }

    @Test
    public void resetOff_keepsTheDataAndTheKey() {
        FakeKeystore.unusableKeys = Integer.MAX_VALUE;

        Outcome outcome = initialize(config("false", "false"));

        assertEquals(1, outcome.errors.size());
        assertEquals(1, FakeKeystore.generated);
        assertTrue(dataPrefs.contains(storedKey()));
    }

    private void assertNeedsAStrongBiometricButNotAnUnlockedDevice(KeyGenParameterSpec spec) {
        assertFalse("a PIN unlock must not block the key", spec.isUnlockedDeviceRequired());
        assertTrue(spec.isUserAuthenticationRequired());
        assertEquals("every use", 0, spec.getUserAuthenticationValidityDurationSeconds());
        assertEquals(KeyProperties.AUTH_BIOMETRIC_STRONG, spec.getUserAuthenticationType());
        assertTrue(spec.isInvalidatedByBiometricEnrollment());
    }

    @Test
    public void newKey_needsAStrongBiometric_butNotAnUnlockedDevice() {
        initialize(config("true", "false"));

        assertNeedsAStrongBiometricButNotAnUnlockedDevice(FakeKeystore.lastSpec);
    }

    @Test
    public void newKey_afterStrongBoxFailed_hasTheSameRules() {
        Shadows.shadowOf(context.getPackageManager())
                .setSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE, true);
        FakeKeystore.strongBoxFails = true;

        initialize(config("true", "false"));

        assertFalse(FakeKeystore.lastSpec.isStrongBoxBacked());
        assertNeedsAStrongBiometricButNotAnUnlockedDevice(FakeKeystore.lastSpec);
    }

    /** A key from an older version keeps the old rule, so its first failure must replace it. */
    @Test
    public void keyFromAnOlderVersionFails_isReplacedByOneWithoutTheRule() {
        FakeKeystore.unusableKeys = 1;

        Outcome outcome = initialize(config("true", "false"));

        assertEquals(outcome.errors.toString(), 1, outcome.successes);
        assertEquals(2, FakeKeystore.generated);
        assertNeedsAStrongBiometricButNotAnUnlockedDevice(FakeKeystore.lastSpec);
    }

    private static final class Outcome implements SecurePreferencesCallback<Void> {
        int successes = 0;
        final List<Exception> errors = new ArrayList<>();

        @Override
        public void onSuccess(Void unused) {
            successes++;
        }

        @Override
        public void onError(Exception e) {
            errors.add(e);
        }
    }

    /**
     * Stands in for AndroidKeyStore, which Robolectric doesn't have. The first
     * {@link #unusableKeys} keys it generates make Cipher.init throw InvalidKeyException, the
     * type of the UserNotAuthenticatedException a locked Keystore throws.
     */
    public static final class FakeKeystore extends Provider {
        static final Map<String, Key> keys = new HashMap<>();
        static int generated;
        static int unusableKeys;
        static boolean strongBoxFails;
        static KeyGenParameterSpec lastSpec;

        @SuppressWarnings("deprecation")
        FakeKeystore() {
            super("AndroidKeyStore", 1.0, "test");
            put("KeyStore.AndroidKeyStore", Store.class.getName());
            put("KeyGenerator.AES", Generator.class.getName());
        }

        public static final class Generator extends KeyGeneratorSpi {
            private String alias;

            @Override
            protected void engineInit(AlgorithmParameterSpec params, SecureRandom random) {
                lastSpec = (KeyGenParameterSpec) params;
                alias = lastSpec.getKeystoreAlias();
            }

            @Override
            protected void engineInit(SecureRandom random) {}

            @Override
            protected void engineInit(int keySize, SecureRandom random) {}

            @Override
            protected SecretKey engineGenerateKey() {
                if (strongBoxFails && lastSpec.isStrongBoxBacked()) {
                    throw new ProviderException("no StrongBox");
                }
                boolean unusable = generated++ < unusableKeys;
                SecretKey key = new SecretKeySpec(new byte[unusable ? 5 : 32], "AES");
                keys.put(alias, key);
                return key;
            }
        }

        public static final class Store extends KeyStoreSpi {
            @Override public Key engineGetKey(String alias, char[] password) { return keys.get(alias); }
            @Override public void engineDeleteEntry(String alias) { keys.remove(alias); }
            @Override public boolean engineContainsAlias(String alias) { return keys.containsKey(alias); }
            @Override public boolean engineIsKeyEntry(String alias) { return keys.containsKey(alias); }
            @Override public int engineSize() { return keys.size(); }
            @Override public Enumeration<String> engineAliases() { return Collections.enumeration(keys.keySet()); }
            @Override public void engineLoad(InputStream stream, char[] password) {}
            @Override public void engineStore(OutputStream stream, char[] password) {}
            @Override public Certificate[] engineGetCertificateChain(String alias) { return null; }
            @Override public Certificate engineGetCertificate(String alias) { return null; }
            @Override public Date engineGetCreationDate(String alias) { return null; }
            @Override public boolean engineIsCertificateEntry(String alias) { return false; }
            @Override public String engineGetCertificateAlias(Certificate cert) { return null; }
            @Override public void engineSetKeyEntry(String a, Key k, char[] p, Certificate[] c) {}
            @Override public void engineSetKeyEntry(String a, byte[] k, Certificate[] c) {}
            @Override public void engineSetCertificateEntry(String a, Certificate c) {}
        }
    }
}

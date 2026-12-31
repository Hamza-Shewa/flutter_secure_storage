package com.it_nomads.fluttersecurestorage.ciphers;

import android.content.Context;
import android.content.SharedPreferences;
import android.content.res.Configuration;
import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;

import androidx.annotation.RequiresApi;

import com.it_nomads.fluttersecurestorage.FlutterSecureStorageConfig;

import java.math.BigInteger;
import java.security.Key;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.MGF1ParameterSpec;
import java.util.Arrays;
import java.util.Calendar;
import java.util.Locale;

import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;
import javax.security.auth.x500.X500Principal;

class KeyCipherImplementationRSAOAEP implements KeyCipher {

    private static final String KEYSTORE_PROVIDER_ANDROID = "AndroidKeyStore";
    private static final String TYPE_RSA = "RSA";
    // Set while the key is being created. Before Android 12 a process that is killed then can
    // leave a private key without a certificate, which can't wrap anything.
    private static final String UNFINISHED_KEY = "UnfinishedKeyOAEP";
    private final String keyAlias;
    private final Context context;
    private final FlutterSecureStorageConfig config;

    public KeyCipherImplementationRSAOAEP(Context context, FlutterSecureStorageConfig config) throws Exception {
        this.context = context;
        this.config = config;
        keyAlias = keyAlias(context, config);
        createRSAKeysIfNeeded();
    }

    private static String keyAlias(Context context, FlutterSecureStorageConfig config) {
        return context.getPackageName() + ".FlutterSecureStoragePluginKeyOAEP" + config.getKeyAliasSuffix();
    }

    /** Whether the key can unwrap what it wraps. */
    static boolean works(Context context, FlutterSecureStorageConfig config) {
        try {
            KeyCipherImplementationRSAOAEP key = new KeyCipherImplementationRSAOAEP(context, config);
            byte[] probe = new byte[16];
            new SecureRandom().nextBytes(probe);
            Key unwrapped = key.unwrap(key.wrap(new SecretKeySpec(probe, "AES")), "AES");
            return Arrays.equals(probe, unwrapped.getEncoded());
        } catch (Exception e) {
            return false;
        }
    }

    /** Deletes the key without first creating one, as the constructor would. */
    static void deleteKey(Context context, FlutterSecureStorageConfig config) throws Exception {
        KeyStore ks = KeyStore.getInstance(KEYSTORE_PROVIDER_ANDROID);
        ks.load(null);
        ks.deleteEntry(keyAlias(context, config));
    }

    @Override
    public void deleteKey() throws Exception {
        deleteKey(context, config);
    }

    @Override
    public byte[] wrap(Key key) throws Exception {
        PublicKey publicKey = getPublicKey();
        Cipher cipher = getRSACipher();
        cipher.init(Cipher.WRAP_MODE, publicKey, getAlgorithmParameterSpec());
        return cipher.wrap(key);
    }

    @Override
    public Key unwrap(byte[] wrappedKey, String algorithm) throws Exception {
        PrivateKey privateKey = getPrivateKey();
        Cipher cipher = getRSACipher();
        cipher.init(Cipher.UNWRAP_MODE, privateKey, getAlgorithmParameterSpec());
        return cipher.unwrap(wrappedKey, algorithm, Cipher.SECRET_KEY);
    }

    @Override
    public Cipher getCipher(Context context) {
        return null;
    }

    private PrivateKey getPrivateKey() throws Exception {
        KeyStore ks = KeyStore.getInstance(KEYSTORE_PROVIDER_ANDROID);
        ks.load(null);

        Key key = ks.getKey(keyAlias, null);
        if (key == null) {
            throw new Exception("No key found under alias: " + keyAlias);
        }
        if (!(key instanceof PrivateKey)) {
            throw new Exception("Not an instance of a PrivateKey");
        }
        return (PrivateKey) key;
    }

    private PublicKey getPublicKey() throws Exception {
        KeyStore ks = KeyStore.getInstance(KEYSTORE_PROVIDER_ANDROID);
        ks.load(null);

        Certificate cert = ks.getCertificate(keyAlias);
        if (cert == null && isUseless(prefs())) {
            replaceKeys(prefs());
            cert = ks.getCertificate(keyAlias);
        }
        if (cert == null) {
            throw new Exception("No certificate found under alias: " + keyAlias);
        }
        PublicKey key = cert.getPublicKey();
        if (key == null) {
            throw new Exception("No key found under alias: " + keyAlias);
        }
        return key;
    }

    private Cipher getRSACipher() throws Exception {
        return Cipher.getInstance("RSA/ECB/OAEPPadding", "AndroidKeyStoreBCWorkaround");
    }

    private AlgorithmParameterSpec getAlgorithmParameterSpec() {
        return new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA1, PSource.PSpecified.DEFAULT);
    }

    private void createRSAKeysIfNeeded() throws Exception {
        // A new key makes the stored data keys useless, so then the old one must really be gone.
        // A missing certificate doesn't mean that: unwrapping works without it.
        boolean inUse = ExistingDataKeys.areStored(context, config);
        Key privateKey = inUse ? KeystoreKeys.find(keyAlias) : KeystoreKeys.open().getKey(keyAlias, null);
        SharedPreferences prefs = prefs();
        if (privateKey == null || (prefs.contains(UNFINISHED_KEY) && isUseless(prefs))) {
            replaceKeys(prefs);
        }
    }

    private void replaceKeys(SharedPreferences prefs) throws Exception {
        commit(prefs.edit().putBoolean(UNFINISHED_KEY, true));
        createKeys(context);
        commit(prefs.edit().remove(UNFINISHED_KEY)); // Before the key protects anything.
    }

    /** Whether the key can't wrap and no stored data key needs it. False if that isn't proven. */
    private boolean isUseless(SharedPreferences prefs) throws Exception {
        return !KeystoreKeys.hasCertificate(keyAlias)
                && ExistingDataKeys.canSpareOaepKey(context, config, prefs.contains(UNFINISHED_KEY));
    }

    private SharedPreferences prefs() {
        return context.getSharedPreferences(config.getEffectiveKeyStoragePrefsName(), Context.MODE_PRIVATE);
    }

    private static void commit(SharedPreferences.Editor editor) throws Exception {
        if (!editor.commit()) {
            throw new Exception("Failed to save the state of the Keystore key to disk");
        }
    }

    private void setLocale(Locale locale) {
        Locale.setDefault(locale);
        Configuration cfg = context.getResources().getConfiguration();
        cfg.setLocale(locale);
        context.createConfigurationContext(cfg);
    }

    private void createKeys(Context context) throws Exception {
        final Locale localeBeforeFakingEnglishLocale = Locale.getDefault();
        try {
            setLocale(Locale.ENGLISH);
            Calendar start = Calendar.getInstance();
            Calendar end = Calendar.getInstance();
            end.add(Calendar.YEAR, 25);

            KeyPairGenerator kpGenerator = KeyPairGenerator.getInstance(TYPE_RSA, KEYSTORE_PROVIDER_ANDROID);
            kpGenerator.initialize(makeAlgorithmParameterSpec(context, start, end));
            kpGenerator.generateKeyPair();
        } finally {
            setLocale(localeBeforeFakingEnglishLocale);
        }
    }

    @RequiresApi(api = Build.VERSION_CODES.M)
    private AlgorithmParameterSpec makeAlgorithmParameterSpec(Context context, Calendar start, Calendar end) {
        return new KeyGenParameterSpec.Builder(keyAlias, KeyProperties.PURPOSE_DECRYPT | KeyProperties.PURPOSE_ENCRYPT)
                .setCertificateSubject(new X500Principal("CN=" + keyAlias))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setBlockModes(KeyProperties.BLOCK_MODE_ECB)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP)
                .setCertificateSerialNumber(BigInteger.valueOf(1))
                .setCertificateNotBefore(start.getTime())
                .setCertificateNotAfter(end.getTime())
                .build();
    }
}

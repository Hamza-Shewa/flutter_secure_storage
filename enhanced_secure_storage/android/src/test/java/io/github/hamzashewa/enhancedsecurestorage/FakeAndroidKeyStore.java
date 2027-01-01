package io.github.hamzashewa.enhancedsecurestorage;

import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyPermanentlyInvalidatedException;
import android.security.keystore.KeyProperties;
import android.security.keystore.UserNotAuthenticatedException;

import org.robolectric.util.ReflectionHelpers;

import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.security.AlgorithmParameters;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.Key;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyPairGeneratorSpi;
import java.security.KeyStoreSpi;
import java.security.NoSuchAlgorithmException;
import java.security.Principal;
import java.security.Provider;
import java.security.ProviderException;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.UnrecoverableKeyException;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.KeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.Date;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import javax.crypto.Cipher;
import javax.crypto.CipherSpi;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.KeyGeneratorSpi;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactorySpi;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * An in-memory AndroidKeyStore for Robolectric, registered as real JCA providers so tests run
 * the plugin's own key generation, cipher and storage code.
 *
 * <p>It models what the plugin's biometric mode depends on: a key that needs authentication can
 * be initialised but refuses doFinal until the prompt authorised that cipher, a credential does
 * not satisfy a biometric-only key, and an invalidated key fails with
 * KeyPermanentlyInvalidatedException.
 */
public final class FakeAndroidKeyStore {

    static final class Entry {
        Key key;
        Certificate certificate;
        KeyGenParameterSpec spec;
        boolean authRequired;
        boolean acceptsBiometric;
        boolean acceptsCredential;
        boolean invalidated;
        InvalidKeyException initFailure;
        int initFailuresLeft;
    }

    private static final class Operation {
        final Entry entry;
        boolean authorised;

        Operation(Entry entry) {
            this.entry = entry;
        }
    }

    private static final Map<String, Entry> ENTRIES = new HashMap<>();
    private static final Map<String, Operation> OPERATIONS = new HashMap<>();
    private static InvalidKeyException aesInitFailure;
    private static InvalidKeyException rsaFailure;
    private static boolean getKeyReportsInvalidation;
    private static int rsaFailuresLeft;
    private static boolean biometricEnrolled = true;
    private static InvalidKeyException newAesKeyFailure;
    private static boolean unlockedWithPin;
    private static boolean biometricHardwareDown;
    private static boolean strongBoxFails;
    private static int hiddenLookups;
    private static int hiddenCertificates;
    private static boolean rsaGenerationIsKilled;
    private static byte[] scriptedBlob;
    private static Object scriptedUnwrap;

    private FakeAndroidKeyStore() {}

    public static void install() {
        ENTRIES.clear();
        OPERATIONS.clear();
        aesInitFailure = null;
        rsaFailure = null;
        getKeyReportsInvalidation = false;
        rsaFailuresLeft = 0;
        biometricEnrolled = true;
        newAesKeyFailure = null;
        unlockedWithPin = false;
        biometricHardwareDown = false;
        strongBoxFails = false;
        hiddenLookups = 0;
        hiddenCertificates = 0;
        rsaGenerationIsKilled = false;
        scriptedBlob = null;
        scriptedUnwrap = null;
        Security.removeProvider("AndroidKeyStore");
        Security.removeProvider("AndroidKeyStoreBCWorkaround");
        Security.insertProviderAt(new KeyStoreProvider(), 1);
        Security.insertProviderAt(new WorkaroundProvider(), 1);
    }

    public static void uninstall() {
        Security.removeProvider("AndroidKeyStore");
        Security.removeProvider("AndroidKeyStoreBCWorkaround");
    }

    // ---- What a test can arrange or look at ----

    /** Every AES cipher init fails with this until cleared with null. */
    public static void failAesInitWith(InvalidKeyException failure) {
        aesInitFailure = failure;
    }

    /** Like {@link #failAesInitWith}, but only for the keys that exist now. New keys work. */
    public static void failExistingAesKeysWith(InvalidKeyException failure) {
        failExistingAesKeysWith(failure, Integer.MAX_VALUE);
    }

    /** Like {@link #failExistingAesKeysWith(InvalidKeyException)}, for the next {@code times} uses of each key. */
    public static void failExistingAesKeysWith(InvalidKeyException failure, int times) {
        for (Entry entry : ENTRIES.values()) {
            entry.initFailure = failure;
            entry.initFailuresLeft = times;
        }
    }

    /** KeyStore.getKey fails for invalidated keys, instead of the cipher that uses the key. */
    public static void reportInvalidatedKeysFromGetKey() {
        getKeyReportsInvalidation = true;
    }

    /** The next {@code times} RSA unwraps fail with this. */
    public static void failRsaUnwrapWith(InvalidKeyException failure, int times) {
        rsaFailure = failure;
        rsaFailuresLeft = times;
    }

    /** AES keys generated from now on fail with this when they are used. */
    public static void failNewAesKeysWith(InvalidKeyException failure) {
        newAesKeyFailure = failure;
    }

    /** Gives the AES keys the unlocked-device rule that versions up to 11.2.0 set. */
    public static void requireUnlockedDeviceForExistingKeys() {
        for (Entry entry : ENTRIES.values()) {
            if (entry.key instanceof FakeSecretKey) {
                ReflectionHelpers.setField(entry.spec, "mUnlockedDeviceRequired", true);
            }
        }
    }

    /** While true, keys with the unlocked-device rule refuse to work, as on a Samsung A55. */
    public static void setUnlockedWithPin(boolean value) {
        unlockedWithPin = value;
    }

    /** While true, good biometric-only keys look invalidated, as in AOSP without a sensor. */
    public static void setBiometricHardwareDown(boolean down) {
        biometricHardwareDown = down;
    }

    public static void failStrongBox() {
        strongBoxFails = true;
    }

    /** The next {@code times} key lookups say there is no key, as before Android 12 when the Keystore is down. */
    public static void hideKeys(int times) {
        hiddenLookups = times;
    }

    /** The next {@code times} certificate lookups say there is none, as AOSP does on any error. */
    public static void hideCertificates(int times) {
        hiddenCertificates = times;
    }

    /** While true, creating an RSA key leaves one without a certificate, as a kill does before Android 12. */
    public static void killRsaGeneration(boolean kill) {
        rsaGenerationIsKilled = kill;
    }

    /** Unwrapping {@code wrapped} ends with {@code result}: an InvalidKeyException or raw key bytes. */
    public static void answerRsaUnwrapOf(byte[] wrapped, Object result) {
        scriptedBlob = wrapped;
        scriptedUnwrap = result;
    }

    public static void setBiometricEnrolled(boolean enrolled) {
        biometricEnrolled = enrolled;
    }

    /** What removing the lock screen, or enrolling a finger for a strong-only key, does. */
    public static void invalidateAuthBoundKeys() {
        for (Entry entry : ENTRIES.values()) {
            if (entry.authRequired) {
                entry.invalidated = true;
            }
        }
    }

    /** What restoring the app's files on another device does: the hardware keys are gone. */
    public static void loseAllKeys() {
        ENTRIES.clear();
    }

    public static Set<String> aliases() {
        return Collections.unmodifiableSet(ENTRIES.keySet());
    }

    /** The spec of the only AES key, for asserting how it was protected. */
    public static KeyGenParameterSpec onlyAesSpec() {
        List<KeyGenParameterSpec> specs = new ArrayList<>();
        for (Entry entry : ENTRIES.values()) {
            if (entry.key instanceof FakeSecretKey) {
                specs.add(entry.spec);
            }
        }
        if (specs.size() != 1) {
            throw new AssertionError("Expected one AES key, found " + specs.size());
        }
        return specs.get(0);
    }

    /** The prompt authorised {@code cipher}, as BiometricPrompt does through its CryptoObject. */
    public static void authorise(Cipher cipher, boolean withCredential) {
        Operation operation = OPERATIONS.get(Base64.getEncoder().encodeToString(cipher.getIV()));
        if (operation == null) {
            throw new AssertionError("The prompt was given a cipher that is not a Keystore operation");
        }
        operation.authorised = withCredential
                ? operation.entry.acceptsCredential
                : operation.entry.acceptsBiometric;
    }

    /** True if the cipher's key needs authentication at all. */
    public static boolean needsAuthentication(Cipher cipher) {
        Operation operation = OPERATIONS.get(Base64.getEncoder().encodeToString(cipher.getIV()));
        return operation != null && operation.entry.authRequired;
    }

    // ---- Providers ----

    public static final class KeyStoreProvider extends Provider {
        public KeyStoreProvider() {
            super("AndroidKeyStore", 1.0, "In-memory AndroidKeyStore");
            put("KeyStore.AndroidKeyStore", Store.class.getName());
            put("KeyGenerator.AES", AesGenerator.class.getName());
            put("KeyPairGenerator.RSA", RsaGenerator.class.getName());
            put("SecretKeyFactory.AES", KeyInfoFactory.class.getName());
        }
    }

    public static final class WorkaroundProvider extends Provider {
        public WorkaroundProvider() {
            super("AndroidKeyStoreBCWorkaround", 1.0, "In-memory AndroidKeyStore ciphers");
            put("Cipher.AES/GCM/NoPadding", AesGcm.class.getName());
            put("Cipher.AES/GCM/NoPadding SupportedKeyClasses", FakeSecretKey.class.getName());
            put("Cipher.RSA/ECB/OAEPPadding", RsaOaep.class.getName());
            put("Cipher.RSA/ECB/PKCS1Padding", RsaPkcs1.class.getName());
        }
    }

    public static final class FakeSecretKey implements SecretKey {
        final String alias;
        final byte[] raw;

        FakeSecretKey(String alias, byte[] raw) {
            this.alias = alias;
            this.raw = raw;
        }

        @Override public String getAlgorithm() { return "AES"; }
        @Override public String getFormat() { return null; }
        @Override public byte[] getEncoded() { return null; }
    }

    public static final class Store extends KeyStoreSpi {
        @Override public Key engineGetKey(String alias, char[] password) throws UnrecoverableKeyException {
            if (hiddenLookups > 0) {
                hiddenLookups--;
                return null;
            }
            Entry entry = ENTRIES.get(alias);
            if (entry != null && entry.invalidated && getKeyReportsInvalidation) {
                throw new UnrecoverableKeyException("User changed or deleted their auth credentials");
            }
            return entry == null ? null : entry.key;
        }
        @Override public Certificate engineGetCertificate(String alias) {
            if (hiddenCertificates > 0) {
                hiddenCertificates--;
                return null;
            }
            Entry entry = ENTRIES.get(alias);
            return entry == null ? null : entry.certificate;
        }
        @Override public Certificate[] engineGetCertificateChain(String alias) {
            Certificate certificate = engineGetCertificate(alias);
            return certificate == null ? null : new Certificate[] {certificate};
        }
        @Override public Date engineGetCreationDate(String alias) { return new Date(); }
        @Override public void engineSetKeyEntry(String a, Key k, char[] p, Certificate[] c) { throw new UnsupportedOperationException(); }
        @Override public void engineSetKeyEntry(String a, byte[] k, Certificate[] c) { throw new UnsupportedOperationException(); }
        @Override public void engineSetCertificateEntry(String a, Certificate c) { throw new UnsupportedOperationException(); }
        @Override public void engineDeleteEntry(String alias) { ENTRIES.remove(alias); }
        @Override public Enumeration<String> engineAliases() { return Collections.enumeration(new ArrayList<>(ENTRIES.keySet())); }
        @Override public boolean engineContainsAlias(String alias) { return hiddenLookups == 0 && ENTRIES.containsKey(alias); }
        @Override public int engineSize() { return ENTRIES.size(); }
        @Override public boolean engineIsKeyEntry(String alias) { return hiddenLookups == 0 && ENTRIES.containsKey(alias); }
        @Override public boolean engineIsCertificateEntry(String alias) { return false; }
        @Override public String engineGetCertificateAlias(Certificate cert) { return null; }
        @Override public void engineStore(OutputStream stream, char[] password) {}
        @Override public void engineLoad(InputStream stream, char[] password) {}
    }

    public static final class AesGenerator extends KeyGeneratorSpi {
        private KeyGenParameterSpec spec;

        @Override protected void engineInit(SecureRandom random) { throw new UnsupportedOperationException(); }
        @Override protected void engineInit(int keysize, SecureRandom random) { throw new UnsupportedOperationException(); }

        @Override
        protected void engineInit(AlgorithmParameterSpec params, SecureRandom random) throws InvalidAlgorithmParameterException {
            spec = (KeyGenParameterSpec) params;
            boolean acceptsCredential = Build.VERSION.SDK_INT >= Build.VERSION_CODES.R
                    && (spec.getUserAuthenticationType() & KeyProperties.AUTH_DEVICE_CREDENTIAL) != 0;
            if (spec.isUserAuthenticationRequired() && !acceptsCredential && !biometricEnrolled) {
                throw new InvalidAlgorithmParameterException(new IllegalStateException(
                        "At least one biometric must be enrolled to create keys requiring user"
                                + " authentication for every use"));
            }
        }

        @Override
        protected SecretKey engineGenerateKey() {
            if (strongBoxFails && spec.isStrongBoxBacked()) {
                throw new ProviderException("no StrongBox");
            }
            byte[] raw = new byte[32];
            new SecureRandom().nextBytes(raw);
            Entry entry = new Entry();
            entry.key = new FakeSecretKey(spec.getKeystoreAlias(), raw);
            entry.spec = spec;
            entry.authRequired = spec.isUserAuthenticationRequired();
            entry.acceptsBiometric = true;
            entry.acceptsCredential = Build.VERSION.SDK_INT >= Build.VERSION_CODES.R
                    && (spec.getUserAuthenticationType() & KeyProperties.AUTH_DEVICE_CREDENTIAL) != 0;
            entry.initFailure = newAesKeyFailure;
            entry.initFailuresLeft = Integer.MAX_VALUE;
            ENTRIES.put(spec.getKeystoreAlias(), entry);
            return (SecretKey) entry.key;
        }
    }

    public static final class RsaGenerator extends KeyPairGeneratorSpi {
        private KeyGenParameterSpec spec;

        @Override public void initialize(int keysize, SecureRandom random) { throw new UnsupportedOperationException(); }
        @Override public void initialize(AlgorithmParameterSpec params, SecureRandom random) { spec = (KeyGenParameterSpec) params; }

        @Override
        public KeyPair generateKeyPair() {
            try {
                KeyPairGenerator generator = null;
                for (Provider provider : Security.getProviders("KeyPairGenerator.RSA")) {
                    if (!"AndroidKeyStore".equals(provider.getName())) {
                        generator = KeyPairGenerator.getInstance("RSA", provider);
                        break;
                    }
                }
                generator.initialize(2048);
                KeyPair pair = generator.generateKeyPair();
                Entry entry = new Entry();
                entry.key = pair.getPrivate();
                entry.certificate = new PublicKeyCertificate(pair.getPublic());
                entry.spec = spec;
                ENTRIES.put(spec.getKeystoreAlias(), entry);
                if (rsaGenerationIsKilled) {
                    entry.certificate = null;
                    throw new IllegalStateException("The process was killed");
                }
                return pair;
            } catch (NoSuchAlgorithmException e) {
                throw new AssertionError(e);
            }
        }
    }

    /** SecretKeyFactory that only answers getKeySpec(key, KeyInfo.class). */
    public static final class KeyInfoFactory extends SecretKeyFactorySpi {
        @Override protected SecretKey engineGenerateSecret(KeySpec keySpec) { throw new UnsupportedOperationException(); }
        @Override protected SecretKey engineTranslateKey(SecretKey key) { throw new UnsupportedOperationException(); }

        @Override
        protected KeySpec engineGetKeySpec(SecretKey key, Class<?> keySpec) {
            Entry entry = ENTRIES.get(((FakeSecretKey) key).alias);
            KeyInfo info = allocateKeyInfo();
            ReflectionHelpers.setField(info, "mUserAuthenticationRequired", entry.authRequired);
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                int type = (entry.acceptsBiometric ? KeyProperties.AUTH_BIOMETRIC_STRONG : 0)
                        | (entry.acceptsCredential ? KeyProperties.AUTH_DEVICE_CREDENTIAL : 0);
                ReflectionHelpers.setField(info, "mUserAuthenticationType", entry.authRequired ? type : 0);
            }
            return info;
        }

        // KeyInfo's constructor is hidden and differs per API level.
        private static KeyInfo allocateKeyInfo() {
            try {
                Class<?> unsafeClass = Class.forName("sun.misc.Unsafe");
                java.lang.reflect.Field field = unsafeClass.getDeclaredField("theUnsafe");
                field.setAccessible(true);
                return (KeyInfo) unsafeClass.getMethod("allocateInstance", Class.class)
                        .invoke(field.get(null), KeyInfo.class);
            } catch (ReflectiveOperationException e) {
                throw new AssertionError(e);
            }
        }
    }

    public static final class AesGcm extends CipherSpi {
        private Cipher delegate;
        private Operation operation;

        private void init(int opmode, Key key, AlgorithmParameterSpec params) throws InvalidKeyException, InvalidAlgorithmParameterException {
            Entry entry = key instanceof FakeSecretKey ? ENTRIES.get(((FakeSecretKey) key).alias) : null;
            if (entry == null) {
                throw new InvalidKeyException("Not a key of this Keystore");
            }
            if (aesInitFailure != null) {
                throw aesInitFailure;
            }
            if (entry.initFailure != null && entry.initFailuresLeft-- > 0) {
                throw entry.initFailure;
            }
            if (unlockedWithPin && entry.spec.isUnlockedDeviceRequired()) {
                throw new UserNotAuthenticatedException();
            }
            if (entry.invalidated || (biometricHardwareDown && entry.authRequired && !entry.acceptsCredential)) {
                throw new KeyPermanentlyInvalidatedException();
            }
            try {
                delegate = Cipher.getInstance("AES/GCM/NoPadding");
            } catch (Exception e) {
                throw new AssertionError(e);
            }
            SecretKeySpec raw = new SecretKeySpec(((FakeSecretKey) key).raw, "AES");
            if (params == null) {
                byte[] iv = new byte[12];
                new SecureRandom().nextBytes(iv);
                delegate.init(opmode, raw, new GCMParameterSpec(128, iv));
            } else {
                delegate.init(opmode, raw, params);
            }
            operation = new Operation(entry);
            OPERATIONS.put(Base64.getEncoder().encodeToString(delegate.getIV()), operation);
        }

        @Override protected void engineInit(int opmode, Key key, SecureRandom random) throws InvalidKeyException {
            try {
                init(opmode, key, null);
            } catch (InvalidAlgorithmParameterException e) {
                throw new InvalidKeyException(e);
            }
        }
        @Override protected void engineInit(int opmode, Key key, AlgorithmParameterSpec params, SecureRandom random) throws InvalidKeyException, InvalidAlgorithmParameterException {
            init(opmode, key, params);
        }
        @Override protected void engineInit(int opmode, Key key, AlgorithmParameters params, SecureRandom random) { throw new UnsupportedOperationException(); }

        @Override
        protected byte[] engineDoFinal(byte[] input, int offset, int length) throws IllegalBlockSizeException, javax.crypto.BadPaddingException {
            if (operation.entry.authRequired && !operation.authorised) {
                IllegalBlockSizeException e = new IllegalBlockSizeException();
                e.initCause(new Exception("Key user not authenticated"));
                throw e;
            }
            return delegate.doFinal(input, offset, length);
        }

        @Override
        protected int engineDoFinal(byte[] in, int inOff, int len, byte[] out, int outOff) throws IllegalBlockSizeException, javax.crypto.BadPaddingException {
            byte[] result = engineDoFinal(in, inOff, len);
            System.arraycopy(result, 0, out, outOff, result.length);
            return result.length;
        }
        @Override protected void engineUpdateAAD(byte[] aad, int offset, int length) { delegate.updateAAD(aad, offset, length); }
        @Override protected byte[] engineUpdate(byte[] input, int offset, int length) { throw new UnsupportedOperationException(); }
        @Override protected int engineUpdate(byte[] in, int inOff, int len, byte[] out, int outOff) { throw new UnsupportedOperationException(); }
        @Override protected void engineSetMode(String mode) {}
        @Override protected void engineSetPadding(String padding) {}
        @Override protected int engineGetBlockSize() { return 16; }
        @Override protected int engineGetOutputSize(int inputLen) { return inputLen + 16; }
        @Override protected byte[] engineGetIV() { return delegate == null ? null : delegate.getIV(); }
        @Override protected AlgorithmParameters engineGetParameters() { return delegate == null ? null : delegate.getParameters(); }
    }

    /** Wraps and unwraps with the JDK's RSA-OAEP. */
    public static class RsaOaep extends CipherSpi {
        private Cipher delegate;

        String transformation() {
            return "RSA/ECB/OAEPPadding";
        }

        private Cipher platformCipher() {
            for (Provider provider : Security.getProviders()) {
                if (provider.getName().startsWith("AndroidKeyStore")) {
                    continue;
                }
                try {
                    return Cipher.getInstance(transformation(), provider);
                } catch (Exception ignored) {
                    // Not offered by this provider.
                }
            }
            throw new AssertionError("No provider for " + transformation());
        }

        @Override protected void engineInit(int opmode, Key key, AlgorithmParameterSpec params, SecureRandom random) throws InvalidKeyException, InvalidAlgorithmParameterException {
            delegate = platformCipher();
            delegate.init(opmode, key, params);
        }
        @Override protected byte[] engineWrap(Key key) throws IllegalBlockSizeException, InvalidKeyException { return delegate.wrap(key); }
        @Override protected Key engineUnwrap(byte[] wrapped, String algorithm, int type) throws InvalidKeyException, NoSuchAlgorithmException {
            if (rsaFailuresLeft > 0) {
                rsaFailuresLeft--;
                throw rsaFailure;
            }
            if (Arrays.equals(scriptedBlob, wrapped)) {
                if (scriptedUnwrap instanceof InvalidKeyException) {
                    throw (InvalidKeyException) scriptedUnwrap;
                }
                return new SecretKeySpec((byte[]) scriptedUnwrap, algorithm);
            }
            return delegate.unwrap(wrapped, algorithm, type);
        }

        @Override protected void engineInit(int opmode, Key key, SecureRandom random) throws InvalidKeyException {
            try {
                engineInit(opmode, key, (AlgorithmParameterSpec) null, random);
            } catch (InvalidAlgorithmParameterException e) {
                throw new InvalidKeyException(e);
            }
        }
        @Override protected void engineInit(int opmode, Key key, AlgorithmParameters params, SecureRandom random) { throw new UnsupportedOperationException(); }
        @Override protected byte[] engineDoFinal(byte[] in, int off, int len) { throw new UnsupportedOperationException(); }
        @Override protected int engineDoFinal(byte[] in, int inOff, int len, byte[] out, int outOff) { throw new UnsupportedOperationException(); }
        @Override protected byte[] engineUpdate(byte[] in, int off, int len) { throw new UnsupportedOperationException(); }
        @Override protected int engineUpdate(byte[] in, int inOff, int len, byte[] out, int outOff) { throw new UnsupportedOperationException(); }
        @Override protected void engineSetMode(String mode) {}
        @Override protected void engineSetPadding(String padding) {}
        @Override protected int engineGetBlockSize() { return 0; }
        @Override protected int engineGetOutputSize(int inputLen) { return 256; }
        @Override protected byte[] engineGetIV() { return null; }
        @Override protected AlgorithmParameters engineGetParameters() { return null; }
    }

    /** The same with the PKCS1 padding of version 9. */
    public static final class RsaPkcs1 extends RsaOaep {
        @Override String transformation() {
            return "RSA/ECB/PKCS1Padding";
        }
    }

    /** The plugin only reads the public key from the certificate. */
    private static final class PublicKeyCertificate extends X509Certificate {
        private final PublicKey publicKey;

        PublicKeyCertificate(PublicKey publicKey) {
            this.publicKey = publicKey;
        }

        @Override public PublicKey getPublicKey() { return publicKey; }
        @Override public void checkValidity() {}
        @Override public void checkValidity(Date date) {}
        @Override public int getVersion() { return 3; }
        @Override public BigInteger getSerialNumber() { return BigInteger.ONE; }
        @Override public Principal getIssuerDN() { return null; }
        @Override public Principal getSubjectDN() { return null; }
        @Override public Date getNotBefore() { return new Date(); }
        @Override public Date getNotAfter() { return new Date(); }
        @Override public byte[] getTBSCertificate() { return new byte[0]; }
        @Override public byte[] getSignature() { return new byte[0]; }
        @Override public String getSigAlgName() { return ""; }
        @Override public String getSigAlgOID() { return ""; }
        @Override public byte[] getSigAlgParams() { return new byte[0]; }
        @Override public boolean[] getIssuerUniqueID() { return null; }
        @Override public boolean[] getSubjectUniqueID() { return null; }
        @Override public boolean[] getKeyUsage() { return null; }
        @Override public int getBasicConstraints() { return -1; }
        @Override public byte[] getEncoded() { return new byte[0]; }
        @Override public void verify(PublicKey key) {}
        @Override public void verify(PublicKey key, String sigProvider) {}
        @Override public String toString() { return "fake"; }
        @Override public boolean hasUnsupportedCriticalExtension() { return false; }
        @Override public Set<String> getCriticalExtensionOIDs() { return null; }
        @Override public Set<String> getNonCriticalExtensionOIDs() { return null; }
        @Override public byte[] getExtensionValue(String oid) { return null; }
    }
}

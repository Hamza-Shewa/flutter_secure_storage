package io.github.hamzashewa.enhancedsecurestorage;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;

import androidx.annotation.NonNull;

import io.github.hamzashewa.enhancedsecurestorage.ciphers.AuthPolicy;
import io.github.hamzashewa.enhancedsecurestorage.ciphers.BiometricNamespaceKeyRecovery;
import io.github.hamzashewa.enhancedsecurestorage.ciphers.BiometricUnavailableException;
import io.github.hamzashewa.enhancedsecurestorage.ciphers.ExistingDataKeys;
import io.github.hamzashewa.enhancedsecurestorage.ciphers.KeyCipherAlgorithm;
import io.github.hamzashewa.enhancedsecurestorage.ciphers.KeyCipherImplementationAES23;
import io.github.hamzashewa.enhancedsecurestorage.ciphers.KeyLostException;
import io.github.hamzashewa.enhancedsecurestorage.ciphers.LegacyNamespaceKeyRecovery;
import io.github.hamzashewa.enhancedsecurestorage.ciphers.StorageCipher;
import io.github.hamzashewa.enhancedsecurestorage.ciphers.StorageCipherFactory;
import io.github.hamzashewa.enhancedsecurestorage.ciphers.StorageCipherImplementationAES23;

import java.io.File;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import javax.crypto.Cipher;

/**
 * One store: its data file, the key that encrypts it, and the prompt that unlocks that key.
 *
 * <p>Data is only deleted when {@link FailureClassifier} proves its key is lost, or when a single
 * entry can't be decrypted with a key that works, and then only with resetOnError on. A cancelled
 * prompt or a locked device leaves everything as it was.
 *
 * <p>Not thread safe, and one operation must finish before the next starts: see
 * {@link OperationQueue}.
 */
public class FlutterSecureStorage {
    private static final String TAG = "FlutterSecureStorage";

    @NonNull
    private final Context context;
    private final BiometricAuthenticator authenticator;

    private FlutterSecureStorageConfig config;
    private SharedPreferences preferences;
    private NamespacedConfigSource configSource;
    private StorageCipherFactory storageCipherFactory;

    // The unlocked cipher, or null when every operation has to unlock its own.
    private StorageCipher storageCipher;
    // What the store looked like when it was opened, or null while it isn't open.
    private List<Object> openedState;
    // Whether opening the store has just deleted all its data.
    private boolean emptied;
    // Whether this instance already asked for the extra prompt that replaces an old key.
    private boolean triedToReplaceOldKey;
    private boolean triedOtherLocation;

    /** For native code. Prompts, and what follows them, run on the main thread. */
    public FlutterSecureStorage(Context context) {
        this(context, new SystemBiometricAuthenticator(context.getApplicationContext(),
                new Handler(Looper.getMainLooper())::post));
    }

    FlutterSecureStorage(Context context, BiometricAuthenticator authenticator) {
        this.context = context.getApplicationContext();
        this.authenticator = authenticator;
    }

    @NonNull
    public Context getContext() {
        return context;
    }

    // ------------------------------------------------------------------------
    // Operations. All of them need initialize() or initializeWithoutUnlocking() first.
    // ------------------------------------------------------------------------

    public String addPrefixToKey(String key) {
        return entryPrefix() + key;
    }

    public boolean containsKey(String key) {
        return preferences.contains(key);
    }

    public void read(String key, SecurePreferencesCallback<String> callback) {
        withStorageCipher(step(callback, cipher -> {
            String stored = preferences.getString(key, null);
            String value;
            try {
                value = stored == null ? null : StoreMigration.decode(cipher, stored);
            } catch (Exception e) {
                recoverOrDiscard(Collections.singletonList(key), e, cipher,
                        step(callback, recovered -> callback.onSuccess(recovered.get(key))));
                return;
            }
            callback.onSuccess(value);
        }));
    }

    public void readAll(SecurePreferencesCallback<Map<String, String>> callback) {
        withStorageCipher(step(callback, cipher -> {
            Map<String, String> all = new HashMap<>();
            List<String> damaged = new ArrayList<>();
            Exception firstError = null;
            for (Map.Entry<String, ?> entry : preferences.getAll().entrySet()) {
                if (!(entry.getValue() instanceof String) || !entry.getKey().startsWith(entryPrefix())) {
                    continue;
                }
                try {
                    all.put(entry.getKey().substring(entryPrefix().length()),
                            StoreMigration.decode(cipher, (String) entry.getValue()));
                } catch (Exception e) {
                    damaged.add(entry.getKey());
                    firstError = firstError == null ? e : firstError;
                }
            }
            if (damaged.isEmpty()) {
                callback.onSuccess(all);
                return;
            }
            recoverOrDiscard(damaged, firstError, cipher, step(callback, recovered -> {
                for (Map.Entry<String, String> entry : recovered.entrySet()) {
                    all.put(entry.getKey().substring(entryPrefix().length()), entry.getValue());
                }
                callback.onSuccess(all);
            }));
        }));
    }

    public void write(String key, String value, SecurePreferencesCallback<Void> callback) {
        withStorageCipher(step(callback, cipher -> {
            String encoded = StoreMigration.encode(cipher, value);
            String previous = preferences.getString(key, null);
            try {
                StoreMigration.commit(preferences.edit().putString(key, encoded));
            } catch (Exception e) {
                // A failed commit still changes the value in memory. Null removes it.
                preferences.edit().putString(key, previous).apply();
                throw e;
            }
            callback.onSuccess(null);
        }));
    }

    /** Deletes one entry, including older copies that a later migration would bring back. */
    public void delete(String key) throws Exception {
        deleteEntries(Collections.singletonList(key));
        LegacyEncryptedPrefsMigration.deleteEntries(context, config, preferences, key);
    }

    /** Deletes every entry, including older copies that a later migration would bring back. */
    public void deleteAll() throws Exception {
        deleteEntries(ownKeys());
        LegacyEncryptedPrefsMigration.deleteEntries(context, config, preferences, null);
    }

    private void deleteEntries(List<String> keys) throws Exception {
        Map<String, String> backups = migration().backups();
        SharedPreferences.Editor editor = preferences.edit();
        for (String key : keys) {
            editor.remove(key);
            if (backups.containsKey(key + MigrationBackup.BACKUP_SUFFIX)) {
                editor.remove(key + MigrationBackup.BACKUP_SUFFIX);
            }
        }
        StoreMigration.commit(editor);
    }

    // ------------------------------------------------------------------------
    // Opening the store
    // ------------------------------------------------------------------------

    /** Whether using a store with these options can show a prompt. */
    static boolean mayPrompt(Context context, FlutterSecureStorageConfig config) {
        String name = config.getEffectiveDataPrefsName();
        return isBiometric(StoreMigration.parse(config.getPrefOptionKeyCipherAlgorithm()))
                || isBiometric(StoreMigration.savedKeyAlgorithm(
                        context.getSharedPreferences(name, Context.MODE_PRIVATE),
                        new NamespacedConfigSource(context, name)));
    }

    /**
     * Makes delete, deleteAll and containsKey usable. None of them decrypts anything, so the
     * store isn't unlocked for them: logging out must work without a fingerprint.
     */
    void initializeWithoutUnlocking(FlutterSecureStorageConfig config) {
        if (openedState == null) {
            use(config);
        }
    }

    /** Whether containsKey misses entries of an older version until the store has been opened. */
    boolean mustBeOpenedToFindEntries() {
        return hasPendingLegacyData() || !migration().backups().isEmpty();
    }

    private boolean hasPendingLegacyData() {
        return LegacyEncryptedPrefsMigration.isPending(context, config, preferences, configSource);
    }

    /**
     * Opens the store, unlocking and migrating it as needed. Opening it again is free, unless the
     * options now ask for different protection: that is applied right away.
     */
    public void initialize(FlutterSecureStorageConfig config, SecurePreferencesCallback<Void> callback) {
        if (openedState != null) {
            // Another instance can share this data file or key, and migrate or reset it.
            if (openedState.equals(state(config))) {
                this.config = config; // Prompt texts and resetOnError may differ per call.
                callback.onSuccess(null);
                return;
            }
            Log.w(TAG, "The protection of this store changed, reopening it. Give stores with different "
                    + "options their own storageNamespace.");
            openedState = null;
            storageCipher = null;
        }
        use(config);
        open(callback, true);
    }

    private void use(FlutterSecureStorageConfig config) {
        this.config = config;
        emptied = false;
        preferences = context.getSharedPreferences(config.getEffectiveDataPrefsName(), Context.MODE_PRIVATE);
        configSource = new NamespacedConfigSource(context, config.getEffectiveDataPrefsName());
        LegacyEncryptedPrefsMigration.rememberUse(config, preferences, configSource);
    }

    private List<Object> state(FlutterSecureStorageConfig config) {
        KeyCipherAlgorithm saved = StoreMigration.savedKeyAlgorithm(preferences, configSource);
        return Arrays.asList(
                config.getPrefOptionKeyCipherAlgorithm(), config.getPrefOptionStorageCipherAlgorithm(),
                config.getEnforceBiometrics(), config.isStrongBiometricOnly(),
                config.getRequireBiometricsPerOperation(),
                saved,
                saved == null ? null : StorageCipherFactory.readWrappedKey(context, config, saved));
    }

    private void open(SecurePreferencesCallback<Void> callback, boolean mayReset) {
        run(callback, () -> {
            StoreMigration.finishInterrupted(preferences, configSource);
            StorageCipherFactory.adoptLegacyMarkers(configSource, preferences);
            if (mayPrompt(context, config)) {
                try {
                    ExistingDataKeys.releaseBiometricAlias(context, config);
                } catch (Exception e) {
                    if (!StoreMigration.hasEntries(preferences)
                            && !isKeyUsedByAnotherFile(KeyCipherAlgorithm.RSA_ECB_PKCS1Padding)) {
                        Log.w(TAG, "Deleting data keys of version 9 that fail and that nothing uses any more", e);
                        StorageCipherFactory.deleteKeyMaterial(context, config, KeyCipherAlgorithm.RSA_ECB_PKCS1Padding);
                    } else if (FailureClassifier.classify(e) != FailureClassifier.Verdict.KEY_LOST) {
                        throw e;
                    } else {
                        Log.w(TAG, "A data key of version 9 is lost", e);
                    }
                }
            }
            if (isBiometric(StoreMigration.savedKeyAlgorithm(preferences, configSource))) {
                recoverBiometricNamespaceKey(mayReset, step(callback, unused -> openHere(callback, mayReset)));
            } else {
                LegacyNamespaceKeyRecovery.recoverIfNeeded(context, config);
                openHere(callback, mayReset);
            }
        });
    }

    private void openHere(SecurePreferencesCallback<Void> callback, boolean mayReset) throws Exception {
        storageCipherFactory = new StorageCipherFactory(configSource,
                config.getPrefOptionKeyCipherAlgorithm(), config.getPrefOptionStorageCipherAlgorithm(), config);
        StoreMigration migration = migration();
        migration.restoreBackedUpKeys();
        if (StoreMigration.hasEntries(preferences) && (migration.needsNewKey()
                || migration.hasWrongMarkers() || !migration.backups().isEmpty())) {
            migrate(migration, callback, mayReset);
            return;
        }
        migration.forgetBackup();
        if (unlocksPerOperation() && !hasPendingLegacyData()) {
            opened(null, callback);
        } else {
            unlock(step(callback, cipher -> opened(cipher, callback)), mayReset);
        }
    }

    private void opened(StorageCipher cipher, SecurePreferencesCallback<Void> callback) throws Exception {
        saveAlgorithms();
        // Recover v9 EncryptedSharedPreferences data that v10 didn't migrate (#1293).
        LegacyEncryptedPrefsMigration.migrateIfNeeded(context, config, preferences, configSource, cipher);
        storageCipher = cipherToCache(config, cipher);
        openedState = state(config);
        callback.onSuccess(null);
    }

    /** Only called once the data matches the configured algorithms. */
    private void saveAlgorithms() throws Exception {
        boolean unsaved = StorageCipherFactory.readSavedKeyAlgorithm(configSource) == null
                || StorageCipherFactory.readSavedStorageAlgorithm(configSource) == null;
        if (unsaved || storageCipherFactory.requiresReEncryption()) {
            SharedPreferences.Editor markers = configSource.edit();
            storageCipherFactory.storeCurrentAlgorithms(markers);
            configSource.commit(markers, "Failed to save the algorithm markers to disk");
        }
    }

    /**
     * With requireBiometricsPerOperation the store opens without a prompt, but still fails right
     * away if biometrics are enforced and unavailable.
     */
    private boolean unlocksPerOperation() throws Exception {
        return config.getRequireBiometricsPerOperation()
                && isBiometric(storageCipherFactory.getCurrentKeyAlgorithm())
                && AuthPolicy.current(context, config).needsPrompt();
    }

    /**
     * The cipher to keep in {@link #storageCipher} once it has been authenticated or migrated.
     * With requireBiometricsPerOperation nothing is kept: a cached cipher would serve every later
     * read and write without a prompt, so each operation must authenticate its own (#1303).
     */
    static StorageCipher cipherToCache(FlutterSecureStorageConfig config, StorageCipher cipher) {
        return config.getRequireBiometricsPerOperation() ? null : cipher;
    }

    private void withStorageCipher(SecurePreferencesCallback<StorageCipher> callback) {
        if (storageCipher != null) {
            callback.onSuccess(storageCipher);
        } else {
            emptied = false;
            unlock(callback, true);
        }
    }

    // ------------------------------------------------------------------------
    // Unlocking
    // ------------------------------------------------------------------------

    /** Unlocks the current key. If it is proven lost and that's allowed, starts over empty. */
    private void unlock(SecurePreferencesCallback<StorageCipher> callback, boolean mayReset) {
        unlockCurrent(orElse(callback, e -> {
            KeyCipherAlgorithm algorithm = storageCipherFactory.getCurrentKeyAlgorithm();
            if (!mayReset || !canStartOver(e)) {
                throw emptied ? resetFailed(e) : e;
            }
            if (canUseKeyAtOtherLocation(algorithm)) {
                triedOtherLocation = true;
                Log.w(TAG, "The key of this store is lost, trying the one at its other location", e);
                StorageCipherFactory.deleteKeyMaterial(context, config, algorithm);
                open(step(callback, unused -> withStorageCipher(callback)), true);
                return;
            }
            startOver(algorithm, e);
            unlock(callback, false);
        }));
    }

    /**
     * Whether a biometric store may still be readable with a key at the location it would have
     * with, or without, a storageNamespace. {@link #open} moves that key once this one is gone.
     */
    private boolean canUseKeyAtOtherLocation(KeyCipherAlgorithm lostAlgorithm) {
        return isBiometric(lostAlgorithm)
                && !triedOtherLocation
                && !ownKeys().isEmpty()
                && new KeyCipherImplementationAES23(context, config).hasAppKey()
                && BiometricNamespaceKeyRecovery.sourceKeyCipher(context, config).hasAppKey();
    }

    /** Tells that the data is gone, unless the user only has to answer the prompt or set it up. */
    private static Exception resetFailed(Exception e) {
        return e instanceof BiometricAuthException || e instanceof BiometricUnavailableException ? e
                : new Exception("STORAGE_RESET_FAILED: All data was deleted, but the new key can't be used either ("
                        + e + ").", e);
    }

    private void unlockCurrent(SecurePreferencesCallback<StorageCipher> callback) {
        run(callback, () -> {
            if (isBiometric(storageCipherFactory.getCurrentKeyAlgorithm())) {
                unlockBiometric(AuthPolicy.current(context, config), callback);
            } else {
                callback.onSuccess(StorageCipherFactory.unwrapPatiently(context, config,
                        () -> storageCipherFactory.getCurrentStorageCipher(context, null)));
            }
        });
    }

    private void unlockSaved(StoreMigration migration, SecurePreferencesCallback<StorageCipher> callback) {
        run(callback, () -> {
            boolean isBiometric = isBiometric(storageCipherFactory.getSavedKeyAlgorithm());
            if (migration.hasWrongMarkers()) {
                if (isBiometric || isBiometric(storageCipherFactory.getCurrentKeyAlgorithm())) {
                    // Data under the current biometric key is read when that one is unlocked.
                    callback.onSuccess(migration.existingKeys());
                } else {
                    unlockBiometric(null, callback);
                }
            } else if (storageCipherFactory.savedByVersion9()) {
                ExistingDataKeys keys = migration.existingKeys();
                if (keys.isEmpty()) {
                    throw keys.failure() != null ? keys.failure()
                            : new KeyLostException("The data key of version 9 is missing");
                }
                callback.onSuccess(keys);
            } else if (!isBiometric) {
                callback.onSuccess(StorageCipherFactory.unwrapPatiently(context, config,
                        () -> storageCipherFactory.getSavedStorageCipher(context, null)));
            } else if (new KeyCipherImplementationAES23(context, config).hasAppKey()) {
                unlockBiometric(null, callback);
            } else {
                throw new KeyLostException("The app key of the biometric store is missing");
            }
        });
    }

    /** Unlocks the existing biometric key of {@code config}, and leaves it as it is. */
    private void unlockExisting(FlutterSecureStorageConfig config, SecurePreferencesCallback<StorageCipher> callback)
            throws Exception {
        KeyCipherImplementationAES23 key = new KeyCipherImplementationAES23(context, config);
        Cipher keyCipher = key.getCipher(context);
        prompt(keyCipher, key.policy(), step(callback, unused ->
                callback.onSuccess(new StorageCipherImplementationAES23(context, key, keyCipher, config))));
    }

    /** @param wanted how the key should be unlocked from now on, or null to leave it as it is */
    private void unlockBiometric(AuthPolicy wanted, SecurePreferencesCallback<StorageCipher> callback) throws Exception {
        KeyCipherImplementationAES23 key = new KeyCipherImplementationAES23(context, config);
        boolean isNew = !key.hasAppKey();
        Cipher keyCipher = isNew ? key.createCipher(wanted) : key.getCipher(context);
        AuthPolicy actual = key.policy();

        prompt(keyCipher, actual, step(callback, unused -> {
            StorageCipherImplementationAES23 cipher =
                    new StorageCipherImplementationAES23(context, key, keyCipher, config);
            if (!isNew && actual != null && wanted != null && wanted.needsPrompt() && wanted != actual) {
                changeKeyPolicy(key, cipher, wanted, callback);
            } else if (!isNew && wanted != null && !key.hasRecordedPolicy() && !triedToReplaceOldKey) {
                replaceOldKey(key, cipher, actual != null ? actual : wanted, callback);
            } else {
                callback.onSuccess(cipher);
            }
        }));
    }

    /**
     * Keys from versions up to 11.2.0 can refuse to work after a PIN unlock, so they are replaced
     * once they do work. That takes a second prompt. Without it the store is used as it is.
     */
    private void replaceOldKey(KeyCipherImplementationAES23 key, StorageCipherImplementationAES23 cipher,
                               AuthPolicy policy, SecurePreferencesCallback<StorageCipher> callback) {
        triedToReplaceOldKey = true;
        SecurePreferencesCallback<StorageCipher> optional = orElse(callback, e -> {
            Log.w(TAG, "Could not replace the key of an older version, trying again another time", e);
            callback.onSuccess(cipher);
        });
        run(optional, () -> changeKeyPolicy(key, cipher, policy, optional));
    }

    /** Moves the app key under a Keystore key that is unlocked as {@code wanted}. */
    private void changeKeyPolicy(KeyCipherImplementationAES23 key, StorageCipherImplementationAES23 cipher,
                                 AuthPolicy wanted, SecurePreferencesCallback<StorageCipher> callback) throws Exception {
        Log.i(TAG, "Changing how the biometric key is unlocked to " + wanted);
        Cipher newKeyCipher;
        try {
            newKeyCipher = key.beginReplacement(wanted);
        } catch (BiometricUnavailableException e) {
            if (config.getEnforceBiometrics()) {
                throw e;
            }
            callback.onSuccess(cipher);
            return;
        }
        prompt(newKeyCipher, wanted, step(callback, unused -> {
            key.commitReplacement(newKeyCipher, cipher.appKey(), wanted);
            callback.onSuccess(cipher);
        }));
    }

    /** @param policy how the cipher's key is unlocked, or null if that is unknown */
    private void prompt(Cipher cipher, AuthPolicy policy, SecurePreferencesCallback<Cipher> callback) throws Exception {
        AuthPolicy effective = policy != null ? policy : AuthPolicy.requested(config);
        // Never fall back to going without: this key can't be used unless it is authenticated.
        String unavailable = effective.unavailableReason(context);
        if (unavailable != null) {
            throw new BiometricUnavailableException(unavailable);
        }
        if (effective.needsPrompt()) {
            authenticator.authenticate(cipher, effective, config, callback);
        } else {
            callback.onSuccess(cipher);
        }
    }

    // ------------------------------------------------------------------------
    // Discarding data
    // ------------------------------------------------------------------------

    private boolean canStartOver(Exception failure) {
        FailureClassifier.Verdict verdict = FailureClassifier.classify(failure);
        if (verdict == FailureClassifier.Verdict.KEY_LOST) {
            return config.shouldDeleteOnFailure() || ownKeys().isEmpty();
        }
        // With nothing stored there is nothing to lose. That is how an app recovers from a key
        // that keeps failing for any reason: it calls deleteAll(). Stores with another key prefix
        // are in the same file and use the same key, so they must be empty too. A prompt that was
        // refused says that the key works.
        return !(failure instanceof BiometricAuthException)
                && !StoreMigration.hasEntries(preferences)
                && !isKeyUsedByAnotherFile(storageCipherFactory.getCurrentKeyAlgorithm());
    }

    /** Whether replacing the key would lose another store's data. Without a storageNamespace they share one. */
    private boolean isKeyUsedByAnotherFile(KeyCipherAlgorithm algorithm) {
        boolean isRsa = !isBiometric(algorithm);
        boolean isStored = isRsa ? ExistingDataKeys.areStored(context, config)
                : StorageCipherFactory.readWrappedKey(context, config, algorithm) != null;
        if (config.hasStorageNamespace() || !isStored) {
            return false;
        }
        // The RSA key of version 9 counts as the same key: its data keys move under the current one.
        KeyCipherAlgorithm current = isRsa ? KeyCipherAlgorithm.RSA_ECB_OAEPwithSHA_256andMGF1Padding : algorithm;
        String[] files = new File(context.getDataDir(), "shared_prefs").list();
        if (files == null) {
            return true;
        }
        for (String file : files) {
            String name = file.replaceFirst("\\.xml(\\.bak)?$", "");
            if (name.equals(config.getEffectiveDataPrefsName())
                    || name.split(":")[0].equals(config.getEffectiveKeyStoragePrefsName())) {
                continue; // This store, or a file with wrapped keys.
            }
            SharedPreferences data = context.getSharedPreferences(name, Context.MODE_PRIVATE);
            NamespacedConfigSource markers = new NamespacedConfigSource(context, name);
            // Older versions had no config file per store.
            boolean isStore = markers.getAll().isEmpty()
                    ? !entriesOf(data).isEmpty() || StoreMigration.looksLikeOldStore(data)
                    : StoreMigration.hasEntries(data);
            KeyCipherAlgorithm saved = StoreMigration.savedKeyAlgorithm(data, markers);
            boolean hasOwnKey = StorageCipherFactory.readWrappedKey(
                    context, config.withStorageNamespace(name), current) != null;
            if (isStore && !hasOwnKey && (saved == null || isRsa != isBiometric(saved))) {
                return true;
            }
        }
        return false;
    }

    /** Deletes the lost key and this store's data, which nothing can decrypt any more. */
    private void startOver(KeyCipherAlgorithm lostAlgorithm, Exception reason) throws Exception {
        if (!ownKeys().isEmpty() && worksAgain(lostAlgorithm)) {
            throw new Exception("The key of this store could not be used for a moment, nothing was changed", reason);
        }
        Log.w(TAG, "The key of this store is lost, so its data can't be decrypted. Starting over empty.", reason);
        discardEntries(ownKeys());
        if (!isBiometric(lostAlgorithm) && !StoreMigration.hasEntries(preferences)
                && !isKeyUsedByAnotherFile(lostAlgorithm)) {
            // Otherwise the RSA key stays, to protect data keys that nothing uses.
            StorageCipherFactory.deleteKeyMaterial(context, config, KeyCipherAlgorithm.RSA_ECB_PKCS1Padding);
        }
        StorageCipherFactory.deleteKeyMaterial(context, config, lostAlgorithm);
    }

    /** Whether a key that was taken for lost can be used after all. A biometric one can't be tried without a prompt. */
    private boolean worksAgain(KeyCipherAlgorithm algorithm) {
        if (isBiometric(algorithm)) {
            return false;
        }
        ExistingDataKeys keys = algorithm == KeyCipherAlgorithm.RSA_ECB_PKCS1Padding
                ? ExistingDataKeys.load(context, config) : ExistingDataKeys.loadCurrent(context, config);
        return !keys.isEmpty();
    }

    /** Deletes entries that a working key can't decrypt, or throws {@code reason} if resetOnError is off. */
    private void discardDamagedEntries(List<String> keys, Exception reason) throws Exception {
        if (!config.shouldDeleteOnFailure()) {
            Log.e(TAG, keys.size() + " stored entries can't be decrypted. Set resetOnError=true to delete "
                    + "damaged entries automatically.");
            throw reason;
        }
        Log.w(TAG, "Deleting " + keys.size() + " damaged entries (resetOnError=true)", reason);
        discardEntries(keys);
    }

    /** Leaves out entries that another key of this store still decrypts: reading them recovers them. */
    private void discardEntries(List<String> keys) throws Exception {
        if (keys.isEmpty()) {
            return;
        }
        ExistingDataKeys existingKeys = migration().existingKeys();
        StoreMigration.throwIfLossIsUnproven(existingKeys);
        List<String> lost = new ArrayList<>();
        for (String key : keys) {
            if (!StoreMigration.decrypts(existingKeys, preferences.getAll().get(key))) {
                lost.add(key);
            }
        }
        if (!lost.isEmpty()) {
            UpgradeInspector.markDiscarded(configSource);
            deleteEntries(lost);
            emptied = ownKeys().isEmpty();
        }
    }

    /**
     * Tries the other keys of this store on entries that {@code cipher} can't decrypt, because an
     * older version could leave some behind in a migration, and a biometric store can still have
     * its key at the other location. Only what none decrypts is damaged.
     */
    private void recoverOrDiscard(List<String> keys, Exception reason, StorageCipher cipher,
                                  SecurePreferencesCallback<Map<String, String>> callback) throws Exception {
        StoreMigration migration = migration();
        Map<String, String> recovered = new HashMap<>();
        List<String> rest = migration.recover(keys, migration.existingKeys(), cipher, recovered);
        if (!rest.isEmpty()) {
            StoreMigration.throwIfLossIsUnproven(migration.existingKeys());
            FlutterSecureStorageConfig other = isBiometric(storageCipherFactory.getCurrentKeyAlgorithm())
                    ? BiometricNamespaceKeyRecovery.sourceConfig(config) : config;
            if (new KeyCipherImplementationAES23(context, other).hasAppKey()) {
                SecurePreferencesCallback<StorageCipher> onUnlocked = step(callback, otherCipher -> {
                    List<String> damaged = migration.recover(rest, otherCipher, cipher, recovered);
                    if (!damaged.isEmpty()) {
                        discardDamagedEntries(damaged, reason);
                    }
                    callback.onSuccess(recovered);
                });
                run(orElse(onUnlocked, e -> {
                    if (FailureClassifier.classify(e) != FailureClassifier.Verdict.KEY_LOST) {
                        throw e;
                    }
                    discardDamagedEntries(rest, reason);
                    callback.onSuccess(recovered);
                }), next -> unlockExisting(other, next));
                return;
            }
            discardDamagedEntries(rest, reason);
        }
        callback.onSuccess(recovered);
    }

    // ------------------------------------------------------------------------
    // Migration
    // ------------------------------------------------------------------------

    private StoreMigration migration() {
        return new StoreMigration(context, config, preferences, configSource, storageCipherFactory);
    }

    /**
     * Re-encrypts the store for the configured algorithm. Both keys are unlocked before anything
     * is written, so a prompt that isn't answered leaves the store readable with the old key.
     */
    private void migrate(StoreMigration migration, SecurePreferencesCallback<Void> callback,
                         boolean mayReset) throws Exception {
        KeyCipherAlgorithm from = storageCipherFactory.getSavedKeyAlgorithm();
        // Then the data is under the key that the markers don't name.
        boolean hasWrongMarkers = migration.hasWrongMarkers();
        KeyCipherAlgorithm unlocked = hasWrongMarkers ? KeyCipherAlgorithm.AES_GCM_NoPadding : from;
        // Otherwise an older version already changed the markers, or left only a backup.
        boolean isRequested = storageCipherFactory.requiresReEncryption();
        boolean needsNewKey = migration.needsNewKey();
        if (needsNewKey && !config.shouldMigrateOnAlgorithmChange()) {
            if (!config.shouldDeleteOnFailure()) {
                throw new Exception("The algorithm of this store changed. Enable migrateOnAlgorithmChange=true "
                        + "to keep its data, or resetOnError=true to delete it.");
            }
            if (migration.hasForeignEntries()) {
                throw new Exception("The algorithm of this store changed, but stores with another "
                        + "preferencesKeyPrefix use the same file and would lose their data too. Enable "
                        + "migrateOnAlgorithmChange=true, or give each store its own storageNamespace.");
            }
            Log.w(TAG, "Algorithm changed with migrateOnAlgorithmChange=false. Deleting the old data.");
            // Not the old key: other stores can still be using it.
            UpgradeInspector.markDiscarded(configSource);
            deleteEntries(ownKeys());
            saveAlgorithms();
            open(callback, false);
            return;
        }

        Log.i(TAG, "Migrating stored data from " + from + " to " + storageCipherFactory.getCurrentKeyAlgorithm());
        boolean keepsKey = !isRequested && !hasWrongMarkers;
        SecurePreferencesCallback<StorageCipher> onUnlocked = step(callback, savedCipher -> {
            StoreMigration.Contents contents = migration.decrypt(savedCipher);
            SecurePreferencesCallback<StorageCipher> onTarget = step(callback, cipher -> {
                migration.complete(contents, cipher);
                if (!contents.damagedKeys.isEmpty() && !config.shouldDeleteOnFailure()) {
                    if (!needsNewKey) {
                        opened(cipher, callback); // The rest is readable. Keep the backup for later.
                        return;
                    }
                    throw new Exception("Migration stopped, nothing was changed: " + contents.damagedKeys.size()
                            + " stored entries can't be decrypted", contents.firstError);
                }
                migration.write(contents, cipher);
                if (!contents.damagedKeys.isEmpty()) {
                    Log.w(TAG, "Dropped " + contents.damagedKeys.size() + " damaged entries", contents.firstError);
                    UpgradeInspector.markDiscarded(configSource);
                }
                migration.finish();
                storageCipherFactory = new StorageCipherFactory(configSource,
                        config.getPrefOptionKeyCipherAlgorithm(), config.getPrefOptionStorageCipherAlgorithm(), config);
                opened(cipher, callback);
            });
            if (keepsKey) {
                onTarget.onSuccess(savedCipher);
            } else {
                unlockMigrationTarget(onTarget, true);
            }
        });
        unlockSaved(migration, orElse(onUnlocked, e -> {
            if (!mayReset || !canStartOver(e)) {
                throw e;
            }
            startOver(unlocked, e);
            saveAlgorithms();
            open(callback, false);
        }));
    }

    /**
     * Unlocks the key that the data moves to. A lost one, left from an earlier use of this
     * algorithm, is replaced: the data is still readable with the old key.
     */
    private void unlockMigrationTarget(SecurePreferencesCallback<StorageCipher> callback, boolean mayReplace) {
        unlockCurrent(orElse(callback, e -> {
            KeyCipherAlgorithm to = storageCipherFactory.getCurrentKeyAlgorithm();
            if (!mayReplace || FailureClassifier.classify(e) != FailureClassifier.Verdict.KEY_LOST) {
                throw e;
            }
            StorageCipherFactory.deleteKeyMaterial(context, config, to);
            unlockMigrationTarget(callback, false);
        }));
    }

    /**
     * Moves the biometric app key when the app switched between sharedPreferencesName and
     * storageNamespace. It is unlocked at the old location and wrapped again at the new one,
     * which takes a prompt each.
     */
    private void recoverBiometricNamespaceKey(boolean mayReset, SecurePreferencesCallback<Void> callback) {
        run(orElse(callback, e -> {
            if (!mayReset || !canStartOver(e)) {
                throw e;
            }
            startOver(KeyCipherAlgorithm.AES_GCM_NoPadding, e);
            callback.onSuccess(null);
        }), callbackOrReset -> {
            if (!BiometricNamespaceKeyRecovery.isRecoveryNeeded(context, config)) {
                callback.onSuccess(null);
                return;
            }
            Log.i(TAG, "Namespace change detected for biometric-protected data; authenticating to relocate the key...");
            KeyCipherImplementationAES23 source = BiometricNamespaceKeyRecovery.sourceKeyCipher(context, config);
            KeyCipherImplementationAES23 target = BiometricNamespaceKeyRecovery.targetKeyCipher(context, config);
            Cipher sourceCipher = source.getCipher(context);
            prompt(sourceCipher, source.policy(), step(callbackOrReset, unused -> {
                byte[] appKey = BiometricNamespaceKeyRecovery.decryptSourceAppKey(context, config, sourceCipher);
                if (!BiometricNamespaceKeyRecovery.decryptsOwnData(context, config, appKey)) {
                    Log.w(TAG, "The biometric key at the old location belongs to another store, leaving it there");
                    if (triedOtherLocation && config.shouldDeleteOnFailure()) {
                        discardEntries(ownKeys()); // The key at the new location was lost as well.
                    }
                    callback.onSuccess(null);
                    return;
                }
                Cipher targetCipher = target.createCipher(AuthPolicy.current(context, config));
                prompt(targetCipher, target.policy(), step(callback, unused2 -> {
                    BiometricNamespaceKeyRecovery.storeTargetAppKey(context, config, targetCipher, appKey);
                    Log.i(TAG, "Biometric app key relocated for the new storage namespace.");
                    callback.onSuccess(null);
                }));
            }));
        });
    }

    // ------------------------------------------------------------------------
    // Device state
    // ------------------------------------------------------------------------

    /** Whether the authentication these options ask for can be done on this device now. */
    static boolean isBiometricAvailable(Context context, FlutterSecureStorageConfig config) throws Exception {
        return AuthPolicy.requested(config).unavailableReason(context) == null;
    }

    static boolean isDeviceSecure(Context context) {
        return AuthPolicy.isDeviceSecure(context);
    }

    // ------------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------------

    private static boolean isBiometric(KeyCipherAlgorithm algorithm) {
        return algorithm == KeyCipherAlgorithm.AES_GCM_NoPadding;
    }

    private String entryPrefix() {
        return config.getSharedPreferencesKeyPrefix() + "_";
    }

    private List<String> ownKeys() {
        return entriesOf(preferences);
    }

    private List<String> entriesOf(SharedPreferences data) {
        List<String> keys = new ArrayList<>();
        for (String key : data.getAll().keySet()) {
            if (key.startsWith(entryPrefix())) {
                keys.add(key);
            }
        }
        return keys;
    }

    private interface Step<T> {
        void run(T value) throws Exception;
    }

    private interface Action {
        void run() throws Exception;
    }

    /** Continues with {@code next}. Anything that goes wrong is the outcome of {@code outer}. */
    private static <T> SecurePreferencesCallback<T> step(SecurePreferencesCallback<?> outer, Step<T> next) {
        return new SecurePreferencesCallback<>() {
            @Override
            public void onSuccess(T value) {
                try {
                    next.run(value);
                } catch (Throwable e) {
                    outer.onError(asException(e));
                }
            }

            @Override
            public void onError(Exception e) {
                outer.onError(e);
            }
        };
    }

    /** Like {@code callback}, but an error goes to {@code recover}, which may throw it again. */
    private static <T> SecurePreferencesCallback<T> orElse(SecurePreferencesCallback<T> callback, Step<Exception> recover) {
        return new SecurePreferencesCallback<>() {
            @Override
            public void onSuccess(T value) {
                callback.onSuccess(value);
            }

            @Override
            public void onError(Exception e) {
                step(callback, recover).onSuccess(e);
            }
        };
    }

    private static void run(SecurePreferencesCallback<?> callback, Action action) {
        step(callback, unused -> action.run()).onSuccess(null);
    }

    private static <T> void run(SecurePreferencesCallback<T> callback, Step<SecurePreferencesCallback<T>> action) {
        step(callback, action).onSuccess(callback);
    }

    // Some OEM Keystores throw Errors such as NoSuchFieldError. Real VM errors go through.
    private static Exception asException(Throwable e) {
        if (e instanceof VirtualMachineError) {
            throw (VirtualMachineError) e;
        }
        return e instanceof Exception ? (Exception) e : new Exception(e);
    }
}

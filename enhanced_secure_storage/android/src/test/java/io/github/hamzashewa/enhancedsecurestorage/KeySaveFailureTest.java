package io.github.hamzashewa.enhancedsecurestorage;

import static io.github.hamzashewa.enhancedsecurestorage.StoreHarness.biometric;
import static io.github.hamzashewa.enhancedsecurestorage.StoreHarness.options;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import android.content.Context;
import android.content.ContextWrapper;
import android.content.SharedPreferences;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import java.lang.reflect.Proxy;
import java.util.HashMap;
import java.util.Map;

/** A save that fails once, as on a full disk, must not cost data that was reported as stored. */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 34)
public class KeySaveFailureTest {

    private static final int MORE_THAN_ANY_CALL_SAVES = 25;

    private StoreHarness store;
    private Disk disk;

    @Before
    public void setUp() {
        store = new StoreHarness();
        disk = new Disk(store.context);
    }

    @After
    public void tearDown() {
        store.close();
    }

    @Test
    public void newStore() {
        for (Map<String, Object> options : new Map[] {options(), biometric()}) {
            survivesAnyFailedSave(options, () -> { });
        }
    }

    @Test
    public void migrationOfVersion9() {
        for (Map<String, Object> options : new Map[] {options(), biometric()}) {
            survivesAnyFailedSave(options, () -> Version9.defaults(store).write("old", "kept"));
        }
    }

    @Test
    public void changeOfTheKeyCipher() {
        survivesAnyFailedSave(biometric(), () -> store.write(options(), "old", "kept"));
        survivesAnyFailedSave(options(), () -> store.write(biometric(), "old", "kept"));
    }

    @Test
    public void biometricKeyOfAnOlderVersion_isReplaced() {
        survivesAnyFailedSave(biometric(), () -> {
            store.write(biometric(), "old", "kept");
            store.keys().edit().remove("KeyStoreAuthPolicy1").remove("KeyStoreKeySlot1").commit();
        });
    }

    @Test
    public void biometricKeyMovesToItsNamespace() {
        survivesAnyFailedSave(biometric("storageNamespace", "N"),
                () -> store.write(biometric("sharedPreferencesName", "N"), "old", "kept"));
    }

    private interface Setup {
        void run() throws Exception;
    }

    /** Fails the first save, then in a new run the second, and so on. */
    private void survivesAnyFailedSave(Map<String, Object> options, Setup setup) {
        boolean failed = true;
        for (int save = 1; failed; save++) {
            assertTrue("Never ran without a failed save", save < MORE_THAN_ANY_CALL_SAVES);
            String run = options + ", failed save " + save;
            disk.erase();
            FakeAndroidKeyStore.loseAllKeys();
            store.restart();
            try {
                setup.run();
            } catch (Exception e) {
                throw new AssertionError(e);
            }
            boolean hasOldValue = !store.data().getAll().isEmpty()
                    || !store.context.getSharedPreferences("N", Context.MODE_PRIVATE).getAll().isEmpty();
            disk.saveAll();

            disk.failSave(save);
            store.storage = new FlutterSecureStorage(disk, store.prompt);
            boolean stored = tryToWrite(options, "new") || tryToWrite(options, "new");
            failed = disk.hasFailed();

            disk.restart();
            store.storage = new FlutterSecureStorage(disk, store.prompt);
            try {
                if (hasOldValue) {
                    assertEquals(run, "kept", store.read(options, "old"));
                }
                if (stored) {
                    assertEquals(run, "value", store.read(options, "new"));
                }
            } catch (AssertionError e) {
                throw new AssertionError(run, e);
            }
        }
    }

    private boolean tryToWrite(Map<String, Object> options, String key) {
        if (store.open(options).error != null) {
            return false;
        }
        StoreHarness.Outcome<Void> outcome = new StoreHarness.Outcome<>();
        store.storage.write(store.storage.addPrefixToKey(key), "value", outcome);
        return outcome.error == null;
    }

    /**
     * Preferences whose failed commit() changes them in memory only, as Android's does. The next
     * save that works also writes what the failed one left out.
     */
    private static final class Disk extends ContextWrapper {
        private final Map<String, SharedPreferences> files = new HashMap<>();
        private final Map<String, Map<String, ?>> saved = new HashMap<>();
        private int savesUntilFailure;

        Disk(Context base) {
            super(base);
        }

        @Override
        public Context getApplicationContext() {
            return this;
        }

        @Override
        public SharedPreferences getSharedPreferences(String name, int mode) {
            SharedPreferences file = getBaseContext().getSharedPreferences(name, mode);
            if (files.put(name, file) == null) {
                saved.put(name, new HashMap<>(file.getAll()));
            }
            return (SharedPreferences) Proxy.newProxyInstance(getClass().getClassLoader(),
                    new Class<?>[] {SharedPreferences.class}, (proxy, method, args) -> {
                        Object result = method.invoke(file, args);
                        return "edit".equals(method.getName())
                                ? editor(name, file, (SharedPreferences.Editor) result) : result;
                    });
        }

        private SharedPreferences.Editor editor(String name, SharedPreferences file, SharedPreferences.Editor editor) {
            return (SharedPreferences.Editor) Proxy.newProxyInstance(getClass().getClassLoader(),
                    new Class<?>[] {SharedPreferences.Editor.class}, (proxy, method, args) -> {
                        Object result = method.invoke(editor, args);
                        boolean isCommit = "commit".equals(method.getName());
                        if (isCommit && --savesUntilFailure == 0) {
                            return false;
                        }
                        if (isCommit || "apply".equals(method.getName())) {
                            saved.put(name, new HashMap<>(file.getAll()));
                        }
                        return result == editor ? proxy : result;
                    });
        }

        void failSave(int number) {
            savesUntilFailure = number;
        }

        boolean hasFailed() {
            return savesUntilFailure <= 0;
        }

        /** What is there now is on disk. */
        void saveAll() {
            files.clear();
            saved.clear();
        }

        /** A new process sees only what reached the disk. */
        void restart() {
            savesUntilFailure = Integer.MAX_VALUE;
            files.forEach((name, file) -> {
                SharedPreferences.Editor editor = file.edit().clear();
                saved.get(name).forEach((key, value) -> {
                    if (value instanceof String) {
                        editor.putString(key, (String) value);
                    } else if (value instanceof Boolean) {
                        editor.putBoolean(key, (Boolean) value);
                    } else {
                        throw new AssertionError(name + " has a " + value.getClass() + " in " + key);
                    }
                });
                editor.commit();
            });
        }

        void erase() {
            files.values().forEach(file -> file.edit().clear().commit());
            for (String name : new String[] {StoreHarness.DATA_PREFS, StoreHarness.KEY_PREFS,
                    "FlutterSecureStorageConfiguration"}) {
                getBaseContext().getSharedPreferences(name, MODE_PRIVATE).edit().clear().commit();
            }
        }
    }
}

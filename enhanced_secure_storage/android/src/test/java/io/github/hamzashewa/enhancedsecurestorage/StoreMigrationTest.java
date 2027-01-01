package io.github.hamzashewa.enhancedsecurestorage;

import static io.github.hamzashewa.enhancedsecurestorage.StoreHarness.BIOMETRIC;
import static io.github.hamzashewa.enhancedsecurestorage.StoreHarness.PREFIX;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;

import android.content.Context;
import android.content.SharedPreferences;

import io.github.hamzashewa.enhancedsecurestorage.ciphers.StorageCipher;
import io.github.hamzashewa.enhancedsecurestorage.ciphers.StorageCipherFactory;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.annotation.Config;

import java.lang.reflect.Proxy;
import java.util.HashMap;
import java.util.Map;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 34)
public class StoreMigrationTest {

    private static final StorageCipher PLAIN = new StorageCipher() {
        @Override public byte[] encrypt(byte[] input) { return input; }
        @Override public byte[] decrypt(byte[] input) { return input; }
        @Override public void deleteKey(Context context) {}
    };

    /** Like a full disk: commit() changes the values in memory and reports that it failed. */
    static SharedPreferences withFailingCommit(SharedPreferences prefs) {
        return (SharedPreferences) Proxy.newProxyInstance(StoreMigrationTest.class.getClassLoader(),
                new Class<?>[] {SharedPreferences.class}, (proxy, method, args) -> {
                    Object result = method.invoke(prefs, args);
                    return "edit".equals(method.getName()) ? withFailingCommit((SharedPreferences.Editor) result) : result;
                });
    }

    private static SharedPreferences.Editor withFailingCommit(SharedPreferences.Editor editor) {
        return (SharedPreferences.Editor) Proxy.newProxyInstance(StoreMigrationTest.class.getClassLoader(),
                new Class<?>[] {SharedPreferences.Editor.class}, (proxy, method, args) -> {
                    Object result = method.invoke(editor, args);
                    return "commit".equals(method.getName()) ? (Object) false : result == editor ? proxy : result;
                });
    }

    @Test
    public void failedCommit_leavesTheValuesAsTheyWere() {
        Context context = RuntimeEnvironment.getApplication();
        SharedPreferences data = context.getSharedPreferences("FullDisk", Context.MODE_PRIVATE);
        data.edit().putString(PREFIX + "_a", "old").putString(PREFIX + "_damaged", "?").commit();
        Map<String, ?> before = new HashMap<>(data.getAll());
        FlutterSecureStorageConfig config = new FlutterSecureStorageConfig(new HashMap<>());
        NamespacedConfigSource configSource = new NamespacedConfigSource(context, "FullDisk");
        StoreMigration migration = new StoreMigration(context, config, withFailingCommit(data), configSource,
                new StorageCipherFactory(configSource, BIOMETRIC, "AES_GCM_NoPadding", config));
        StoreMigration.Contents contents = new StoreMigration.Contents();
        contents.values.put(PREFIX + "_a", "value");
        contents.damagedKeys.add(PREFIX + "_damaged");

        assertThrows(Exception.class, () -> migration.write(contents, PLAIN));

        assertEquals(before, data.getAll());
    }
}

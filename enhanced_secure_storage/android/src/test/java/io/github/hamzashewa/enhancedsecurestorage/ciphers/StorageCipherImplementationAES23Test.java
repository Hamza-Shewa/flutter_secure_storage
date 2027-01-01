package io.github.hamzashewa.enhancedsecurestorage.ciphers;

import static org.junit.Assert.assertThrows;

import android.content.Context;
import android.content.SharedPreferences;

import io.github.hamzashewa.enhancedsecurestorage.FakeAndroidKeyStore;
import io.github.hamzashewa.enhancedsecurestorage.FlutterSecureStorageConfig;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.annotation.Config;

import java.util.HashMap;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 34)
public class StorageCipherImplementationAES23Test {

    @Before
    public void setUp() {
        FakeAndroidKeyStore.install();
    }

    @After
    public void tearDown() {
        FakeAndroidKeyStore.uninstall();
    }

    @Test
    public void truncatedAppKey_isNotUsed() throws Exception {
        Context context = RuntimeEnvironment.getApplication();
        FlutterSecureStorageConfig config = new FlutterSecureStorageConfig(new HashMap<>());
        KeyCipherImplementationAES23 key = new KeyCipherImplementationAES23(context, config);
        SharedPreferences.Editor editor = context
                .getSharedPreferences(config.getEffectiveKeyStoragePrefsName(), Context.MODE_PRIVATE).edit();
        // 16 bytes would still be a valid, but weaker, AES key.
        StorageCipherImplementationAES23.putWrappedAppKey(editor, key.createCipher(AuthPolicy.NONE), new byte[16]);
        editor.commit();

        assertThrows(KeyLostException.class, () -> new StorageCipherImplementationAES23(
                context, key, key.getCipher(context), config));
    }
}

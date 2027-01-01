package io.github.hamzashewa.enhancedsecurestorage;

import static io.github.hamzashewa.enhancedsecurestorage.StoreHarness.options;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.robolectric.Shadows.shadowOf;

import android.os.Looper;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import java.lang.reflect.Proxy;
import java.util.HashMap;
import java.util.Map;

import io.flutter.plugin.common.BinaryMessenger;
import io.flutter.plugin.common.MethodCall;
import io.flutter.plugin.common.MethodChannel;

/** Several Flutter engines in one process, for example the app and a background message handler. */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 34)
public class EnhancedSecureStoragePluginTest {

    private static final class Answer implements MethodChannel.Result {
        boolean replied;
        Object value;
        String error;

        @Override public void success(Object result) { replied = true; value = result; }
        @Override public void error(String code, String message, Object details) { replied = true; error = message; }
        @Override public void notImplemented() { replied = true; error = "notImplemented"; }

        Object get() throws InterruptedException {
            for (int i = 0; i < 1000 && !replied; i++) {
                shadowOf(Looper.getMainLooper()).idle();
                Thread.sleep(10);
            }
            assertTrue("No reply", replied);
            assertNull(error, error);
            return value;
        }
    }

    private StoreHarness store;

    @Before
    public void setUp() {
        store = new StoreHarness();
    }

    @After
    public void tearDown() {
        store.close();
    }

    private EnhancedSecureStoragePlugin attach() {
        EnhancedSecureStoragePlugin plugin = new EnhancedSecureStoragePlugin();
        BinaryMessenger messenger = (BinaryMessenger) Proxy.newProxyInstance(getClass().getClassLoader(),
                new Class<?>[] {BinaryMessenger.class}, (proxy, method, args) -> null);
        plugin.initInstance(messenger, store.context);
        return plugin;
    }

    private static Answer call(EnhancedSecureStoragePlugin plugin, String method, String key, String value) {
        Map<String, Object> arguments = new HashMap<>();
        arguments.put("options", options());
        arguments.put("key", key);
        arguments.put("value", value);
        Answer answer = new Answer();
        plugin.onMethodCall(new MethodCall(method, arguments), answer);
        return answer;
    }

    @Test
    public void enginesThatStartTogether_useOneKey() throws Exception {
        EnhancedSecureStoragePlugin main = attach();
        EnhancedSecureStoragePlugin background = attach();
        Answer first = call(main, "write", "a", "1");
        Answer second = call(background, "write", "b", "2");
        first.get();
        second.get();

        assertEquals(1, FakeAndroidKeyStore.aliases().size());
        assertEquals("2", call(main, "read", "b", null).get());
        assertEquals("1", call(background, "read", "a", null).get());
        assertEquals(Map.of("a", "1", "b", "2"), store.readAll(options()).get());
        main.onDetachedFromEngine(null);
        background.onDetachedFromEngine(null);
    }

    @Test
    public void engineThatAttachesWhileAnotherDetaches_works() throws Exception {
        EnhancedSecureStoragePlugin old = attach();
        call(old, "write", "a", "1").get();
        Answer accepted = call(old, "write", "b", "2");
        old.onDetachedFromEngine(null);
        EnhancedSecureStoragePlugin next = attach();

        assertEquals("2", call(next, "read", "b", null).get());
        accepted.get();
        call(next, "write", "a", "3").get();
        assertEquals("3", call(next, "read", "a", null).get());
        next.onDetachedFromEngine(null);
    }
}

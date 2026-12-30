package com.it_nomads.fluttersecurestorage;

import static com.it_nomads.fluttersecurestorage.StoreHarness.PREFIX;
import static com.it_nomads.fluttersecurestorage.StoreHarness.biometric;
import static com.it_nomads.fluttersecurestorage.StoreHarness.options;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import java.io.File;
import java.security.InvalidKeyException;
import java.security.KeyStoreException;
import java.util.HashMap;
import java.util.Map;

import io.flutter.plugin.common.MethodCall;
import io.flutter.plugin.common.MethodChannel;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 34)
public class StorageCallHandlerTest {

    private static final class Answer implements MethodChannel.Result {
        int replies;
        Object value;
        String error;

        @Override public void success(Object result) { replies++; value = result; }
        @Override public void error(String code, String message, Object details) { replies++; error = message; }
        @Override public void notImplemented() { replies++; error = "notImplemented"; }

        Object get() {
            assertEquals(1, replies);
            assertNull(error, error);
            return value;
        }
    }

    private StoreHarness store;
    private StorageCallHandler handler;

    @Before
    public void setUp() {
        store = new StoreHarness();
        restart();
    }

    @After
    public void tearDown() {
        store.close();
    }

    private void restart() {
        handler = new StorageCallHandler(store.context, store.prompt);
    }

    private Answer call(String method, Map<String, Object> options, String key, String value) {
        Map<String, Object> arguments = new HashMap<>();
        arguments.put("options", options);
        arguments.put("key", key);
        arguments.put("value", value);
        Answer answer = new Answer();
        handler.handle(new MethodCall(method, arguments), answer);
        return answer;
    }

    private Answer call(String method, Map<String, Object> options) {
        return call(method, options, null, null);
    }

    @Test
    public void callsThatDecryptNothing_neverPrompt() {
        call("write", biometric(), "a", "1").get();
        call("write", biometric(), "b", "2").get();
        int prompts = store.prompt.shown.size();
        restart();

        assertEquals(true, call("containsKey", biometric(), "a", null).get());
        call("delete", biometric(), "a", null).get();
        assertEquals(false, call("containsKey", biometric(), "a", null).get());
        call("deleteAll", biometric()).get();
        assertEquals(true, call("isBiometricAvailable", biometric()).get());
        assertEquals(true, call("isDeviceSecure", biometric()).get());

        assertEquals(prompts, store.prompt.shown.size());
        assertFalse(store.data().contains(PREFIX + "_b"));
    }

    @Test
    public void logout_worksWithoutUsableBiometrics() {
        Map<String, Object> options = biometric("enforceBiometrics", "true", "resetOnError", "false");
        call("write", options, "token", "secret").get();
        restart();
        store.setBiometricUsable(false);
        store.setDeviceSecure(false);

        assertNotNull(call("read", options, "token", null).error);
        call("deleteAll", options).get();
        assertFalse(store.data().contains(PREFIX + "_token"));
    }

    @Test
    public void callsAtTheSameTime_shareOnePrompt() {
        call("write", options(), "token", "secret").get();
        restart();

        store.prompt.holdNext();
        Answer first = call("read", biometric(), "token", null);
        Answer second = call("read", biometric(), "token", null);
        Answer third = call("write", biometric(), "other", "x");
        assertEquals(0, first.replies + second.replies + third.replies);
        store.prompt.finishHeld();

        assertEquals("secret", first.get());
        assertEquals("secret", second.get());
        third.get();
        assertEquals(1, store.prompt.shown.size());
    }

    @Test
    public void promptsOfDifferentStores_areShownOneAtATime() {
        store.prompt.holdNext();
        Answer first = call("write", biometric("storageNamespace", "one"), "k", "1");
        Answer second = call("write", biometric("storageNamespace", "two"), "k", "2");
        assertEquals(1, store.prompt.shown.size());
        store.prompt.finishHeld();

        first.get();
        second.get();
        assertEquals(1, store.prompt.mostOpenPrompts);
    }

    @Test
    public void openPrompt_doesNotBlockDefaultStoresOrDeviceQuestions() {
        store.prompt.holdNext();
        Answer waiting = call("write", biometric("storageNamespace", "locked"), "k", "1");

        call("write", options(), "token", "secret").get();
        assertEquals("secret", call("read", options(), "token", null).get());
        assertEquals(true, call("isDeviceSecure", biometric("storageNamespace", "locked")).get());
        assertEquals(0, waiting.replies);
    }

    @Test
    public void cancelledPrompt_answersWithItsCodeAndLetsTheNextCallTry() {
        store.prompt.failNextWith(FakePrompt.USER_CANCELED);

        assertTrue(call("write", biometric(), "k", "1").error.startsWith("Biometric authentication error [10]: "));
        call("write", biometric(), "k", "1").get();
    }

    @Test
    public void close_dismissesThePromptAndDropsWaitingCalls() {
        store.prompt.holdNext();
        Answer open = call("write", biometric(), "k", "1");
        Answer waiting = call("write", biometric(), "k", "2");
        handler.close();

        assertNotNull(open.error);
        assertEquals(0, waiting.replies);
        assertEquals(1, store.prompt.shown.size());
    }

    @Test
    public void unexpectedError_isReportedAndDeletesNothing() {
        call("write", options(), "token", "secret").get();

        Map<String, Object> arguments = new HashMap<>();
        arguments.put("options", options());
        arguments.put("key", "token");
        arguments.put("value", 42);
        Answer answer = new Answer();
        handler.handle(new MethodCall("write", arguments), answer);

        assertNotNull(answer.error);
        assertNull(answer.value);
        assertEquals("secret", call("read", options(), "token", null).get());
    }

    @Test
    public void keystoreErrorWithoutAMessage_reportsItsCause() {
        call("write", biometric(), "token", "secret").get();
        restart();
        InvalidKeyException failure = new InvalidKeyException((String) null);
        failure.initCause(new KeyStoreException("Key user not authenticated"));
        FakeAndroidKeyStore.failAesInitWith(failure);

        assertEquals("Key user not authenticated", call("read", biometric(), "token", null).error);
        assertTrue(store.data().contains(PREFIX + "_token"));
    }

    @Test
    public void invalidCalls_areAnswered() {
        Answer noArguments = new Answer();
        handler.handle(new MethodCall("read", null), noArguments);
        assertEquals("Method call arguments are null", noArguments.error);
        assertEquals("notImplemented", call("nope", options()).error);
    }

    @Test
    public void callsOfTheSameStore_waitForItsPrompt() {
        call("write", biometric(), "token", "secret").get();
        restart();
        store.prompt.holdNext();
        Answer read = call("read", biometric(), "token", null);
        Answer delete = call("delete", biometric(), "token", null);
        assertEquals(0, delete.replies);
        store.prompt.finishHeld();

        assertEquals("secret", read.get());
        delete.get();
    }

    @Test
    public void logout_doesNotWaitForThePromptOfAnotherStore() {
        Map<String, Object> other = biometric("storageNamespace", "other");
        call("write", other, "token", "secret").get();
        store.prompt.holdNext();
        Answer waiting = call("write", biometric(), "k", "1");

        call("deleteAll", other).get();
        assertEquals(0, waiting.replies);
    }

    // A shared preferences name with a path separator is refused by Android.
    private static final Map<String, Object> UNUSABLE = options("storageNamespace", "user" + File.separator + "123");

    @Test
    public void storeThatCannotBeOpened_failsOnlyItsOwnCalls() {
        for (String method : new String[] {"write", "read", "delete"}) {
            Answer failed = call(method, UNUSABLE, "k", "1");
            assertEquals(1, failed.replies);
            assertTrue(failed.error, failed.error.contains("path separator"));

            call("write", options(), "token", method).get();
            assertEquals(method, call("read", options(), "token", null).get());
            assertEquals(1, failed.replies);
        }
    }

    @Test
    public void storeThatCannotBeOpened_doesNotDisturbTheOperationBeforeIt() {
        store.prompt.holdNext();
        Answer open = call("write", biometric(), "k", "1");
        Answer failed = call("write", UNUSABLE, "k", "1");
        Answer after = call("read", biometric(), "k", null);
        store.prompt.finishHeld();

        open.get();
        assertEquals(1, failed.replies);
        assertTrue(failed.error, failed.error.contains("path separator"));
        assertEquals("1", after.get());
    }

    @Test
    public void delete_doesNotOvertakeAWriteThatIsWaiting() {
        Map<String, Object> other = biometric("storageNamespace", "other");
        store.prompt.holdNext();
        call("write", biometric(), "k", "1");
        Answer write = call("write", other, "token", "secret");
        Answer delete = call("delete", other, "token", null);
        assertEquals(0, write.replies + delete.replies);
        store.prompt.finishHeld();

        write.get();
        delete.get();
        assertNull(call("read", other, "token", null).get());
    }
}

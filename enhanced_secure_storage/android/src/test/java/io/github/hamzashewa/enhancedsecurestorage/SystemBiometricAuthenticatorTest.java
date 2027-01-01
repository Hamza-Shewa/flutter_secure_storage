package io.github.hamzashewa.enhancedsecurestorage;

import static io.github.hamzashewa.enhancedsecurestorage.StoreHarness.biometric;
import static io.github.hamzashewa.enhancedsecurestorage.StoreHarness.options;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;

import android.app.ActivityManager;
import android.content.DialogInterface;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.os.Build;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.os.Process;

import io.github.hamzashewa.enhancedsecurestorage.ciphers.AuthPolicy;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.Shadows;
import org.robolectric.annotation.Config;
import org.robolectric.annotation.Implementation;
import org.robolectric.annotation.Implements;
import org.robolectric.annotation.RealObject;
import org.robolectric.util.ReflectionHelpers;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.List;
import java.util.Queue;
import java.util.concurrent.Executor;

import javax.crypto.Cipher;

/** Runs the real BiometricPrompt.Builder of each API level where the code differs. */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = {28, 29, 30, 34}, shadows = SystemBiometricAuthenticatorTest.ShadowPrompt.class)
public class SystemBiometricAuthenticatorTest {

    /** The prompts that reached the system. It doesn't answer by itself. */
    @Implements(BiometricPrompt.class)
    public static class ShadowPrompt {
        static final List<ShadowPrompt> shown = new ArrayList<>();

        @RealObject private BiometricPrompt prompt;
        CancellationSignal cancellation;
        BiometricPrompt.CryptoObject crypto;
        BiometricPrompt.AuthenticationCallback callback;

        @Implementation
        protected void authenticate(BiometricPrompt.CryptoObject crypto, CancellationSignal cancellation,
                                    Executor executor, BiometricPrompt.AuthenticationCallback callback) {
            this.crypto = crypto;
            this.cancellation = cancellation;
            this.callback = callback;
            shown.add(this);
        }

        CharSequence negativeText() {
            return Build.VERSION.SDK_INT >= Build.VERSION_CODES.R
                    ? prompt.getNegativeButtonText()
                    : bundle().getCharSequence("negative_text");
        }

        Bundle bundle() {
            return ReflectionHelpers.getField(prompt, "mBundle");
        }

        /** What the framework does when the button is tapped: it only tells the listener. */
        void tapNegativeButton() {
            Object button = ReflectionHelpers.getField(prompt, "mNegativeButtonInfo");
            Executor executor = ReflectionHelpers.getField(button, "executor");
            DialogInterface.OnClickListener listener = ReflectionHelpers.getField(button, "listener");
            executor.execute(() -> listener.onClick(null, DialogInterface.BUTTON_NEGATIVE));
        }
    }

    private final Queue<Runnable> worker = new ArrayDeque<>();
    private StoreHarness store;
    private SystemBiometricAuthenticator authenticator;
    private Cipher cipher;

    @Before
    public void setUp() throws Exception {
        ShadowPrompt.shown.clear();
        store = new StoreHarness();
        authenticator = new SystemBiometricAuthenticator(store.context, worker::add);
        cipher = Cipher.getInstance("AES/GCM/NoPadding");
    }

    @After
    public void tearDown() {
        store.close();
    }

    private void runWorker() {
        for (Runnable task = worker.poll(); task != null; task = worker.poll()) {
            task.run();
        }
    }

    private void setImportance(int importance) {
        ActivityManager.RunningAppProcessInfo process = new ActivityManager.RunningAppProcessInfo();
        process.pid = Process.myPid();
        process.importance = importance;
        Shadows.shadowOf(store.context.getSystemService(ActivityManager.class)).setProcesses(List.of(process));
    }

    private StoreHarness.Outcome<Cipher> authenticate(AuthPolicy policy, String... options) throws Exception {
        StoreHarness.Outcome<Cipher> outcome = new StoreHarness.Outcome<>();
        authenticator.authenticate(cipher, policy, new FlutterSecureStorageConfig(biometric(options)), outcome);
        return outcome;
    }

    private static ShadowPrompt onlyPrompt() {
        assertEquals(1, ShadowPrompt.shown.size());
        return ShadowPrompt.shown.get(0);
    }

    @Test
    public void biometricOnly_hasANegativeButton() throws Exception {
        authenticate(AuthPolicy.BIOMETRIC, "biometricPromptNegativeButton", "Not now");

        ShadowPrompt prompt = onlyPrompt();
        assertEquals("Not now", prompt.negativeText().toString());
        assertSame(cipher, prompt.crypto.getCipher());
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            assertEquals(BiometricManager.Authenticators.BIOMETRIC_STRONG, prompt.prompt.getAllowedAuthenticators());
        }
    }

    @Test
    @Config(sdk = {30, 34})
    public void biometricOrCredential_hasNoNegativeButton() throws Exception {
        authenticate(AuthPolicy.BIOMETRIC_OR_CREDENTIAL);

        ShadowPrompt prompt = onlyPrompt();
        assertNull(prompt.negativeText());
        assertEquals(BiometricManager.Authenticators.BIOMETRIC_STRONG
                | BiometricManager.Authenticators.DEVICE_CREDENTIAL, prompt.prompt.getAllowedAuthenticators());
    }

    @Test
    public void success_returnsTheCipherOnce() throws Exception {
        StoreHarness.Outcome<Cipher> outcome = authenticate(AuthPolicy.BIOMETRIC);
        assertEquals(0, outcome.replies);

        onlyPrompt().callback.onAuthenticationSucceeded(null);
        onlyPrompt().callback.onAuthenticationError(5, "late");
        assertSame(cipher, outcome.get());
    }

    @Test
    public void error_isReportedWithItsCode() throws Exception {
        StoreHarness.Outcome<Cipher> outcome = authenticate(AuthPolicy.BIOMETRIC);

        onlyPrompt().callback.onAuthenticationError(7, "Too many attempts");
        assertEquals("Biometric authentication error [7]: Too many attempts", outcome.failure().getMessage());
    }

    @Test
    public void negativeButton_completesTheCallOnTheWorker() throws Exception {
        StoreHarness.Outcome<Cipher> outcome =
                authenticate(AuthPolicy.BIOMETRIC, "biometricPromptNegativeButton", "Not now");

        onlyPrompt().tapNegativeButton();
        assertEquals(0, outcome.replies);
        runWorker();
        assertEquals("Biometric authentication error [13]: Not now", outcome.failure().getMessage());
    }

    @Test
    public void cancel_dismissesThePromptAndCompletesTheCall() throws Exception {
        StoreHarness.Outcome<Cipher> outcome = authenticate(AuthPolicy.BIOMETRIC);
        assertFalse(onlyPrompt().cancellation.isCanceled());

        authenticator.cancel();
        assertTrue(onlyPrompt().cancellation.isCanceled());
        assertTrue(outcome.failure() instanceof BiometricAuthException);
        onlyPrompt().callback.onAuthenticationError(5, "late"); // The system's own report.
        assertEquals(1, outcome.replies);
    }

    @Test
    public void cancel_leavesAFinishedPromptAlone() throws Exception {
        authenticator.cancel();
        StoreHarness.Outcome<Cipher> outcome = authenticate(AuthPolicy.BIOMETRIC);
        onlyPrompt().callback.onAuthenticationSucceeded(null);

        // Android 9 and 10 would cancel the prompt of another engine that is open by now.
        authenticator.cancel();
        assertFalse(onlyPrompt().cancellation.isCanceled());
        assertSame(cipher, outcome.get());
    }

    @Test
    @Config(sdk = {28, 29, 30})
    public void background_failsInsteadOfWaitingForever() throws Exception {
        store.write(options(), "token", "secret");
        store.storage = new FlutterSecureStorage(store.context, authenticator);
        setImportance(ActivityManager.RunningAppProcessInfo.IMPORTANCE_CACHED);

        Exception error = store.open(biometric()).failure();
        assertTrue(error.getMessage(), error.getMessage().startsWith("Biometric authentication error [5]: "));
        assertEquals(0, ShadowPrompt.shown.size());
        assertEquals("secret", store.read(options(), "token"));

        for (int importance : new int[] {ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND,
                ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND_SERVICE}) {
            setImportance(importance);
            authenticate(AuthPolicy.BIOMETRIC);
        }
        assertEquals(2, ShadowPrompt.shown.size());
    }

    @Test
    @Config(sdk = 34)
    public void background_isLeftToTheSystemWhereItAnswers() throws Exception {
        setImportance(ActivityManager.RunningAppProcessInfo.IMPORTANCE_CACHED);
        authenticate(AuthPolicy.BIOMETRIC);
        assertNotNull(onlyPrompt());
    }
}

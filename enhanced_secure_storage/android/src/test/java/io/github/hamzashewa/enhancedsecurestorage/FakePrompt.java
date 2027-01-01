package io.github.hamzashewa.enhancedsecurestorage;

import io.github.hamzashewa.enhancedsecurestorage.ciphers.AuthPolicy;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;

import javax.crypto.Cipher;

/** A scripted BiometricPrompt. Succeeds with a biometric unless told otherwise. */
final class FakePrompt implements BiometricAuthenticator {

    // android.hardware.biometrics.BiometricPrompt error codes.
    static final int TIMEOUT = 3;
    static final int LOCKOUT = 7;
    static final int USER_CANCELED = 10;
    static final int NEGATIVE_BUTTON = 13;

    private static final int SUCCEED = 0;
    private static final int HOLD = -1;

    private final Deque<Integer> script = new ArrayDeque<>();
    private Runnable held;
    private BiometricPromptOutcome<Cipher> heldOutcome;

    /** The policy of every prompt shown, in order. */
    final List<AuthPolicy> shown = new ArrayList<>();
    int openPrompts;
    int mostOpenPrompts;

    /** The next prompt ends with this error. */
    FakePrompt failNextWith(int errorCode) {
        script.add(errorCode);
        return this;
    }

    FakePrompt succeedNext() {
        script.add(SUCCEED);
        return this;
    }

    /** The next prompt stays on screen until {@link #finishHeld()}. */
    FakePrompt holdNext() {
        script.add(HOLD);
        return this;
    }

    void finishHeld() {
        Runnable finish = held;
        held = null;
        finish.run();
    }

    @Override
    public void authenticate(Cipher cipher, AuthPolicy policy, FlutterSecureStorageConfig config,
                             SecurePreferencesCallback<Cipher> callback) {
        shown.add(policy);
        openPrompts++;
        mostOpenPrompts = Math.max(mostOpenPrompts, openPrompts);
        BiometricPromptOutcome<Cipher> outcome = new BiometricPromptOutcome<>(callback);
        int next = script.isEmpty() ? SUCCEED : script.poll();
        Runnable succeed = () -> {
            openPrompts--;
            FakeAndroidKeyStore.authorise(cipher, false);
            outcome.succeeded(cipher);
        };
        if (next == HOLD) {
            held = succeed;
            heldOutcome = outcome;
        } else if (next == SUCCEED) {
            succeed.run();
        } else {
            openPrompts--;
            outcome.failed(next, "scripted");
        }
    }

    @Override
    public void cancel() {
        if (held != null) {
            held = null;
            openPrompts--;
            heldOutcome.failed(5, "cancelled");
        }
    }
}

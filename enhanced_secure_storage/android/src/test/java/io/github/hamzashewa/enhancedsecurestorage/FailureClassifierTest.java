package io.github.hamzashewa.enhancedsecurestorage;

import static io.github.hamzashewa.enhancedsecurestorage.FailureClassifier.Verdict.KEY_LOST;
import static io.github.hamzashewa.enhancedsecurestorage.FailureClassifier.Verdict.TEMPORARY;
import static io.github.hamzashewa.enhancedsecurestorage.FailureClassifier.Verdict.UNKNOWN;

import static org.junit.Assert.assertEquals;

import android.security.keystore.KeyPermanentlyInvalidatedException;
import android.security.keystore.UserNotAuthenticatedException;

import io.github.hamzashewa.enhancedsecurestorage.ciphers.BiometricUnavailableException;
import io.github.hamzashewa.enhancedsecurestorage.ciphers.KeyLostException;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;
import org.robolectric.util.ReflectionHelpers;
import org.robolectric.util.ReflectionHelpers.ClassParameter;

import java.security.InvalidKeyException;
import java.security.KeyStoreException;
import java.security.UnrecoverableKeyException;

import javax.crypto.AEADBadTagException;
import javax.crypto.IllegalBlockSizeException;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = {28, 34})
public class FailureClassifierTest {

    private static void assertVerdict(FailureClassifier.Verdict expected, Exception failure) {
        assertEquals(failure.toString(), expected, FailureClassifier.classify(failure));
        assertEquals("wrapped " + failure, expected, FailureClassifier.classify(new Exception("wrapper", failure)));
    }

    @Test
    public void temporaryFailures_areNeverALostKey() {
        assertVerdict(TEMPORARY, new BiometricAuthException(7, "locked out"));
        assertVerdict(TEMPORARY, new BiometricUnavailableException("none enrolled"));
        assertVerdict(TEMPORARY, new UserNotAuthenticatedException());
        assertVerdict(TEMPORARY, new InvalidKeyException(new UserNotAuthenticatedException()));
    }

    @Test
    public void provenLosses() {
        assertVerdict(KEY_LOST, new KeyPermanentlyInvalidatedException());
        assertVerdict(KEY_LOST, new KeyLostException("gone"));
        assertVerdict(KEY_LOST, new AEADBadTagException());
        assertVerdict(KEY_LOST, new UnrecoverableKeyException("User changed or deleted their auth credentials"));
    }

    @Test
    @Config(sdk = {28, 32})
    public void corruptedKeyBeforeAndroid13_isLost() {
        assertVerdict(KEY_LOST, new InvalidKeyException(ReflectionHelpers.callConstructor(
                android.security.KeyStoreException.class, ClassParameter.from(int.class, -33),
                ClassParameter.from(String.class, "Invalid key blob"))));
    }

    @Test
    public void otherFailures_proveNothing() {
        assertVerdict(UNKNOWN, new InvalidKeyException("Keystore operation failed"));
        assertVerdict(UNKNOWN, new IllegalBlockSizeException());
        assertVerdict(UNKNOWN, new KeyStoreException("busy"));
        assertVerdict(UNKNOWN, new Exception(new NoSuchFieldError("OEM")));
        assertVerdict(UNKNOWN, new UnrecoverableKeyException("Key algorithm unknown"));
        UnrecoverableKeyException failedLookup = new UnrecoverableKeyException("Failed to obtain information about key");
        failedLookup.initCause(new KeyStoreException("busy"));
        assertVerdict(UNKNOWN, failedLookup);
    }
}

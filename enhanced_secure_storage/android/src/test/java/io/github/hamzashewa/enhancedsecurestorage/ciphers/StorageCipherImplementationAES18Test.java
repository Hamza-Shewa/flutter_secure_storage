package io.github.hamzashewa.enhancedsecurestorage.ciphers;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertThrows;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import java.nio.charset.StandardCharsets;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 34)
public class StorageCipherImplementationAES18Test {

    private final SecretKeySpec key = new SecretKeySpec(new byte[16], "AES");
    private final StorageCipher cipher = new StorageCipherImplementationAES18(key);

    private byte[] stored(byte[] value) throws Exception {
        Cipher aes = Cipher.getInstance("AES/CBC/PKCS7Padding");
        aes.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(new byte[16]));
        byte[] encrypted = aes.doFinal(value);
        byte[] stored = new byte[16 + encrypted.length];
        System.arraycopy(encrypted, 0, stored, 16, encrypted.length);
        return stored;
    }

    @Test
    public void text_isDecrypted() throws Exception {
        byte[] text = "sécret".getBytes(StandardCharsets.UTF_8);

        assertArrayEquals(text, cipher.decrypt(stored(text)));
    }

    /** What a wrong key gives when its padding happens to be valid. */
    @Test
    public void garbage_isNotTakenForAValue() throws Exception {
        byte[] garbage = {(byte) 0xC3, 0x28};

        assertThrows(Exception.class, () -> cipher.decrypt(stored(garbage)));
    }
}

package io.github.hamzashewa.enhancedsecurestorage.ciphers;

import android.content.Context;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.security.spec.AlgorithmParameterSpec;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;

/** Decrypts values that version 9 wrote with AES-CBC. Nothing is encrypted with it any more. */
class StorageCipherImplementationAES18 implements StorageCipher {
    static final String WRAPPED_KEY_PREF = "VGhpcyBpcyB0aGUga2V5IGZvciBhIHNlY3VyZSBzdG9yYWdlIEFFUyBLZXkK";

    private final Key secretKey;

    StorageCipherImplementationAES18(Key secretKey) {
        this.secretKey = secretKey;
    }

    protected Cipher getCipher() throws Exception {
        return Cipher.getInstance("AES/CBC/PKCS7Padding");
    }

    protected int getIvSize() {
        return 16;
    }

    protected AlgorithmParameterSpec getParameterSpec(byte[] input) {
        return new IvParameterSpec(input, 0, getIvSize());
    }

    @Override
    public byte[] decrypt(byte[] input) throws Exception {
        if (input.length <= getIvSize()) {
            throw new IllegalArgumentException("Too short to be an encrypted value");
        }
        Cipher cipher = getCipher();
        cipher.init(Cipher.DECRYPT_MODE, secretKey, getParameterSpec(input));
        byte[] value = cipher.doFinal(input, getIvSize(), input.length - getIvSize());
        // CBC can't tell a wrong key: one in 256 gives valid padding around garbage. Every value
        // was text, which garbage is not.
        StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(value));
        return value;
    }

    @Override
    public byte[] encrypt(byte[] input) {
        throw new UnsupportedOperationException("This cipher is only used to read old data");
    }

    @Override
    public void deleteKey(Context context) {
        throw new UnsupportedOperationException("See StorageCipherFactory.deleteKeyMaterial");
    }

    /** The same for AES-GCM. */
    static final class Gcm extends StorageCipherImplementationAES18 {
        Gcm(Key secretKey) {
            super(secretKey);
        }

        @Override
        protected Cipher getCipher() throws Exception {
            return Cipher.getInstance("AES/GCM/NoPadding");
        }

        @Override
        protected int getIvSize() {
            return 12;
        }

        @Override
        protected AlgorithmParameterSpec getParameterSpec(byte[] input) {
            return new GCMParameterSpec(128, input, 0, getIvSize());
        }
    }
}

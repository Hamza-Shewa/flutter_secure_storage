package io.github.hamzashewa.enhancedsecurestorage.ciphers;

import android.content.Context;

public interface StorageCipher {
    byte[] encrypt(byte[] input) throws Exception;

    byte[] decrypt(byte[] input) throws Exception;

    void deleteKey(Context context) throws Exception;
}

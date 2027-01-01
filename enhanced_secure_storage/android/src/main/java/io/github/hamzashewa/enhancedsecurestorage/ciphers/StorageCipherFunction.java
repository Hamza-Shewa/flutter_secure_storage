package io.github.hamzashewa.enhancedsecurestorage.ciphers;

import android.content.Context;

import io.github.hamzashewa.enhancedsecurestorage.FlutterSecureStorageConfig;

import javax.crypto.Cipher;

@FunctionalInterface
interface StorageCipherFunction {
    StorageCipher apply(Context context, KeyCipher keyCipher, Cipher cipher, FlutterSecureStorageConfig config) throws Exception;
}

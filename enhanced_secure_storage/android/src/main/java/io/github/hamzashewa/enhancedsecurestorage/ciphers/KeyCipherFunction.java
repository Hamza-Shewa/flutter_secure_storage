package io.github.hamzashewa.enhancedsecurestorage.ciphers;

import android.content.Context;
import io.github.hamzashewa.enhancedsecurestorage.FlutterSecureStorageConfig;

@FunctionalInterface
interface KeyCipherFunction {
    KeyCipher apply(Context context, FlutterSecureStorageConfig config) throws Exception;
}

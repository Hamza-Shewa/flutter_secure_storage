package io.github.hamzashewa.enhancedsecurestorage.ciphers;

import android.os.Build;

public enum StorageCipherAlgorithm {
    /** Version 9's default. Only a saved algorithm: it is read, but never written with. */
    AES_CBC_PKCS7Padding(null, 1),
    AES_GCM_NoPadding(null, Build.VERSION_CODES.M); // Implementation selected dynamically by factory

    final StorageCipherFunction storageCipher;
    final int minVersionCode;

    StorageCipherAlgorithm(StorageCipherFunction storageCipher, int minVersionCode) {
        this.storageCipher = storageCipher;
        this.minVersionCode = minVersionCode;
    }

    // Migration support: Map legacy names to current values
    public static StorageCipherAlgorithm fromString(String name) {
        if ("AES_GCM_NoPadding_BIOMETRIC".equals(name)) {
            return AES_GCM_NoPadding; // Renamed in v10.1
        }
        return valueOf(name);
    }
}

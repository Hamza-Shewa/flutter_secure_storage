package io.github.hamzashewa.enhancedsecurestorage;

public interface SecurePreferencesCallback<T> {
    void onSuccess(T result);
    void onError(Exception e);
}

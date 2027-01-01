package io.github.hamzashewa.enhancedsecurestorage;

import android.content.Context;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.Looper;
import android.util.Log;

import java.util.concurrent.atomic.AtomicBoolean;

import androidx.annotation.NonNull;

import io.flutter.embedding.engine.plugins.FlutterPlugin;
import io.flutter.plugin.common.BinaryMessenger;
import io.flutter.plugin.common.MethodCall;
import io.flutter.plugin.common.MethodChannel;
import io.flutter.plugin.common.MethodChannel.MethodCallHandler;
import io.flutter.plugin.common.MethodChannel.Result;

public class EnhancedSecureStoragePlugin implements MethodCallHandler, FlutterPlugin {

    private static final String TAG = "EnhancedSecureStoragePlugin";
    private MethodChannel channel;
    private StorageCallHandler callHandler;

    /**
     * One thread and queue for the whole process. The app and a background message handler, for
     * example, each have an engine with its own plugin instance, but share the files and keys.
     */
    private static final class Worker {
        static final OperationQueue QUEUE = new OperationQueue();
        static final Handler HANDLER = start();

        private static Handler start() {
            HandlerThread thread = new HandlerThread("io.github.hamzashewa.enhancedsecurestorage.worker");
            thread.start();
            return new Handler(thread.getLooper());
        }
    }

    public void initInstance(BinaryMessenger messenger, Context context) {
        try {
            Context applicationContext = context.getApplicationContext();
            // Prompt results continue on the worker thread, like everything else in a store.
            callHandler = new StorageCallHandler(applicationContext,
                    new SystemBiometricAuthenticator(applicationContext, Worker.HANDLER::post), Worker.QUEUE);

            channel = new MethodChannel(messenger, "io.github.hamzashewa/enhanced_secure_storage");
            channel.setMethodCallHandler(this);
        } catch (Exception e) {
            Log.e(TAG, "Registration failed", e);
        }
    }

    @Override
    public void onAttachedToEngine(FlutterPluginBinding binding) {
        initInstance(binding.getBinaryMessenger(), binding.getApplicationContext());
    }

    @Override
    public void onDetachedFromEngine(@NonNull FlutterPluginBinding binding) {
        if (channel != null) {
            Worker.HANDLER.post(callHandler::close);
            callHandler = null;

            channel.setMethodCallHandler(null);
            channel = null;
        }
    }

    @Override
    public void onMethodCall(@NonNull MethodCall call, @NonNull Result rawResult) {
        StorageCallHandler handler = callHandler;
        if (handler == null) {
            return; // The engine was detached while this call was on its way.
        }
        MethodResultWrapper result = new MethodResultWrapper(rawResult);
        // Run all method calls inside the worker thread instead of the platform thread.
        Worker.HANDLER.post(() -> handler.handle(call, result));
    }

    /**
     * MethodChannel.Result wrapper that responds on the platform thread, once.
     *
     * <p>A second reply (for example a late prompt callback after the operation already
     * completed) would throw "Reply already submitted" on the main thread and crash the app, so
     * it is logged and dropped instead.
     */
    static class MethodResultWrapper implements Result {

        private final Result methodResult;
        private final Handler handler = new Handler(Looper.getMainLooper());
        private final AtomicBoolean replied = new AtomicBoolean(false);

        MethodResultWrapper(Result methodResult) {
            this.methodResult = methodResult;
        }

        private boolean firstReply(String kind) {
            if (replied.compareAndSet(false, true)) return true;
            Log.w(TAG, "Ignoring a second reply (" + kind + ") to an already answered call");
            return false;
        }

        @Override
        public void success(final Object result) {
            if (firstReply("success")) handler.post(() -> methodResult.success(result));
        }

        @Override
        public void error(@NonNull final String errorCode, final String errorMessage, final Object errorDetails) {
            if (firstReply("error")) handler.post(() -> methodResult.error(errorCode, errorMessage, errorDetails));
        }

        @Override
        public void notImplemented() {
            if (firstReply("notImplemented")) handler.post(methodResult::notImplemented);
        }
    }
}

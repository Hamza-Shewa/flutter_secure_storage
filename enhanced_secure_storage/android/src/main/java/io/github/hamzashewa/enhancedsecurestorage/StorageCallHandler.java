package io.github.hamzashewa.enhancedsecurestorage;

import android.content.Context;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.util.HashMap;
import java.util.Map;

import io.flutter.plugin.common.MethodCall;
import io.flutter.plugin.common.MethodChannel.Result;

/**
 * Runs the method calls of one Flutter engine against the stores they name. Use it from the
 * worker thread only.
 *
 * <p>Every engine has its own store objects, because they hold its unlocked ciphers and show its
 * prompts. They notice what another engine changed when they are opened for the next call, which is
 * safe because the shared queue never runs two operations on one store at a time.
 */
final class StorageCallHandler {

    private final Context context;
    private final BiometricAuthenticator authenticator;
    private final OperationQueue queue;
    private final Map<String, FlutterSecureStorage> stores = new HashMap<>();

    /** @param queue shared by all handlers in the process */
    StorageCallHandler(Context context, BiometricAuthenticator authenticator, OperationQueue queue) {
        this.context = context;
        this.authenticator = authenticator;
        this.queue = queue;
    }

    /** Dismisses this engine's open prompt and drops its calls that would show another one. */
    void close() {
        queue.abandon(this);
        authenticator.cancel();
    }

    @SuppressWarnings("unchecked")
    void handle(MethodCall call, Result result) {
        Reply reply = new Reply(result);
        attempt(reply, () -> {
            if (call.arguments == null) {
                throw new IllegalArgumentException("Method call arguments are null");
            }
            if (!(call.arguments instanceof Map)) {
                throw new IllegalArgumentException("Method call arguments must be a Map");
            }
            Map<String, Object> arguments = (Map<String, Object>) call.arguments;
            Map<String, Object> options = arguments.get("options") instanceof Map
                    ? (Map<String, Object>) arguments.get("options")
                    : new HashMap<>();
            FlutterSecureStorageConfig config = new FlutterSecureStorageConfig(options);

            switch (call.method) {
                // About the device, not a store: these work while a prompt is open.
                case "isBiometricAvailable" ->
                        reply.success(FlutterSecureStorage.isBiometricAvailable(context, config));
                case "isDeviceSecure" -> reply.success(FlutterSecureStorage.isDeviceSecure(context));
                case "read", "readAll", "write", "containsKey" ->
                        enqueue(config, true, reply, () -> openAndRun(call.method, arguments, config, reply));
                case "delete", "deleteAll" ->
                        enqueue(config, false, reply, () -> delete(call.method, arguments, config, reply));
                case "checkUpgradeStatus" ->
                        enqueue(config, false, reply, () -> reply.success(UpgradeInspector.inspect(context, config)));
                default -> reply.notImplemented();
            }
        });
    }

    private void enqueue(FlutterSecureStorageConfig config, boolean unlocks, Reply reply, Action action) {
        // Per data file: stores that differ only in key prefix migrate the same file.
        queue.submit(this, config.getEffectiveDataPrefsName(),
                () -> unlocks && FlutterSecureStorage.mayPrompt(context, config),
                new OperationQueue.Operation() {
                    @Override
                    public void start(Runnable done) {
                        reply.done = done;
                        attempt(reply, action);
                    }

                    @Override
                    public void fail(Throwable e) {
                        StorageCallHandler.fail(reply, e);
                    }

                    @Override
                    public void abandon() {
                        reply.take();
                    }
                });
    }

    private void delete(String method, Map<String, Object> arguments, FlutterSecureStorageConfig config,
                        Reply reply) throws Exception {
        FlutterSecureStorage store = store(config);
        store.initializeWithoutUnlocking(config);
        if ("deleteAll".equals(method)) {
            store.deleteAll();
        } else {
            store.delete(storedKey(store, arguments));
        }
        reply.success(null);
    }

    private void openAndRun(String method, Map<String, Object> arguments, FlutterSecureStorageConfig config, Reply reply) {
        FlutterSecureStorage store = store(config);
        if ("containsKey".equals(method) && FlutterSecureStorage.mayPrompt(context, config)) {
            store.initializeWithoutUnlocking(config);
            if (!store.mustBeOpenedToFindEntries()) {
                reply.success(store.containsKey(storedKey(store, arguments)));
                return;
            }
        }
        store.initialize(config, new Continuation<>(reply) {
            @Override
            void run(Void unused) {
                switch (method) {
                    case "containsKey" -> reply.success(store.containsKey(storedKey(store, arguments)));
                    case "readAll" -> store.readAll(new Answer<>(reply));
                    case "read" -> {
                        String key = storedKey(store, arguments);
                        if (store.containsKey(key)) {
                            store.read(key, new Answer<>(reply));
                        } else {
                            reply.success(null);
                        }
                    }
                    case "write" -> {
                        String value = (String) arguments.get("value");
                        if (value == null) {
                            reply.error("null", null, null);
                        } else {
                            store.write(storedKey(store, arguments), value, new Answer<>(reply));
                        }
                    }
                    default -> throw new IllegalArgumentException(method);
                }
            }
        });
    }

    private static String storedKey(FlutterSecureStorage store, Map<String, Object> arguments) {
        return store.addPrefixToKey((String) arguments.get("key"));
    }

    private FlutterSecureStorage store(FlutterSecureStorageConfig config) {
        // "ns:" keeps a storageNamespace apart from a sharedPreferencesName, and the key prefix is
        // included so configs that share a file but not a prefix don't share an instance.
        String namespace = config.hasStorageNamespace()
                ? "ns:" + config.getStorageNamespace()
                : config.getSharedPreferencesName();
        String name = namespace + "|" + config.getSharedPreferencesKeyPrefix();
        FlutterSecureStorage store = stores.get(name);
        if (store == null) {
            store = new FlutterSecureStorage(context, authenticator);
            stores.put(name, store);
        }
        return store;
    }

    /** Answers a call and then lets the next one start. */
    private static final class Reply {
        private Result result;
        private Runnable done = () -> {};

        Reply(Result result) {
            this.result = result;
        }

        /**
         * The result, once. The system and the shared queue can keep this object for longer than
         * the engine lives, and the result references the engine.
         */
        private Result take() {
            Result taken = result;
            result = null;
            return taken;
        }

        void success(Object value) {
            Result answered = take();
            if (answered != null) {
                answered.success(value);
            }
            done.run();
        }

        void error(String code, String message, Object details) {
            Result answered = take();
            if (answered != null) {
                answered.error(code, message, details);
            }
            done.run();
        }

        void notImplemented() {
            take().notImplemented();
        }

        void failure(Throwable e) {
            StringWriter stackTrace = new StringWriter();
            e.printStackTrace(new PrintWriter(stackTrace));
            // Send exception message as the message field so Flutter can parse it
            error("Exception encountered", describe(e), stackTrace.toString());
        }

        /** Keystore errors often have no message of their own, only their cause does. */
        private static String describe(Throwable e) {
            Throwable cause = e;
            for (int depth = 0; cause != null && depth < 20; depth++, cause = cause.getCause()) {
                if (cause.getMessage() != null) {
                    return cause.getMessage();
                }
            }
            return "Unknown error (" + e.getClass().getSimpleName() + ")";
        }
    }

    private interface Action {
        void run() throws Exception;
    }

    /**
     * Catches Throwable, not just Exception: some OEM builds throw java.lang.Error subclasses
     * (e.g. NoSuchFieldError) from Android Keystore framework code, which would crash the app.
     * Genuine VM errors (OOM, StackOverflow) go through.
     */
    private static void attempt(Reply reply, Action action) {
        try {
            action.run();
        } catch (Throwable e) {
            fail(reply, e);
        }
    }

    private static void fail(Reply reply, Throwable e) {
        if (e instanceof VirtualMachineError) {
            throw (VirtualMachineError) e;
        }
        reply.failure(e);
    }

    private abstract static class Continuation<T> implements SecurePreferencesCallback<T> {
        private final Reply reply;

        Continuation(Reply reply) {
            this.reply = reply;
        }

        abstract void run(T value);

        @Override
        public final void onSuccess(T value) {
            attempt(reply, () -> run(value));
        }

        @Override
        public final void onError(Exception e) {
            reply.failure(e);
        }
    }

    private static final class Answer<T> extends Continuation<T> {
        private final Reply reply;

        Answer(Reply reply) {
            super(reply);
            this.reply = reply;
        }

        @Override
        void run(T value) {
            reply.success(value);
        }
    }
}

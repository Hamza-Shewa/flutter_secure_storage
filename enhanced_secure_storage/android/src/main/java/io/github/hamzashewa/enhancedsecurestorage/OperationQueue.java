package io.github.hamzashewa.enhancedsecurestorage;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BooleanSupplier;

/**
 * Runs storage operations in order. An operation that shows a prompt finishes long after it was
 * started, so without this a second call would start its own prompt or migration in between.
 *
 * <p>One operation runs per store at a time, and one prompting operation in the whole app: only
 * one prompt can be on screen, and stores without a storageNamespace share their key. Other
 * stores keep working while a prompt is open. Flutter engines in one process share the files and
 * keys, so they must share the queue as well. Not thread safe; use it from the worker thread.
 */
final class OperationQueue {

    interface Operation {
        /** Starts the operation. {@code done} must run when it has finished. */
        void start(Runnable done);

        /** Called instead of {@link #start} when {@code mayPrompt} threw. */
        void fail(Throwable e);

        /** Nobody waits for the answer any more. The operation can still start. */
        void abandon();
    }

    private static final class Entry {
        final Object owner;
        final Object store;
        final BooleanSupplier mayPrompt;
        final Operation operation;
        boolean started;
        boolean prompting;
        boolean abandoned;
        Throwable failure;

        Entry(Object owner, Object store, BooleanSupplier mayPrompt, Operation operation) {
            this.owner = owner;
            this.store = store;
            this.mayPrompt = mayPrompt;
            this.operation = operation;
        }
    }

    // Unfinished operations, oldest first.
    private final List<Entry> entries = new ArrayList<>();
    private boolean draining;

    /** @param mayPrompt asked when the operation could start, since earlier ones can change it */
    void submit(Object owner, Object store, BooleanSupplier mayPrompt, Operation operation) {
        entries.add(new Entry(owner, store, mayPrompt, operation));
        drain();
    }

    /**
     * Nobody is left to answer the owner's prompts, so operations that need one are dropped when
     * it is their turn. The others, such as a delete, were accepted and still run.
     */
    void abandon(Object owner) {
        for (Entry entry : entries) {
            if (entry.owner == owner && !entry.started) {
                entry.abandoned = true;
                entry.operation.abandon();
            }
        }
        drain();
    }

    private void drain() {
        if (draining) {
            return; // The loop below picks up whatever changed.
        }
        draining = true;
        try {
            for (Entry next = nextStartable(); next != null; next = nextStartable()) {
                start(next);
            }
        } finally {
            draining = false;
        }
    }

    private void start(Entry entry) {
        entry.started = true;
        if (entry.failure != null) {
            entries.remove(entry);
            entry.operation.fail(entry.failure);
            return;
        }
        if (entry.abandoned && entry.prompting) {
            entries.remove(entry);
            return;
        }
        AtomicBoolean finished = new AtomicBoolean(false);
        entry.operation.start(() -> {
            if (finished.compareAndSet(false, true)) {
                entries.remove(entry);
                drain();
            }
        });
    }

    private Entry nextStartable() {
        Set<Object> busyStores = new HashSet<>();
        boolean promptTaken = false;
        for (Entry entry : entries) {
            if (!entry.started && !busyStores.contains(entry.store)) {
                try {
                    entry.prompting = entry.mayPrompt.getAsBoolean();
                } catch (Throwable e) {
                    // The store can't even be looked at. That is this operation's outcome only.
                    entry.failure = e;
                    return entry;
                }
                if (!(entry.prompting && promptTaken) || entry.abandoned) {
                    return entry;
                }
            }
            busyStores.add(entry.store);
            promptTaken |= entry.prompting;
        }
        return null;
    }
}

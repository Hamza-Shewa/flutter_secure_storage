package com.it_nomads.fluttersecurestorage;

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
 * stores keep working while a prompt is open. Not thread safe; use it from the worker thread.
 */
final class OperationQueue {

    interface Operation {
        /** Starts the operation. {@code done} must run when it has finished. */
        void start(Runnable done);
    }

    private static final class Entry {
        final Object store;
        final BooleanSupplier mayPrompt;
        final Operation operation;
        boolean started;
        boolean prompting;

        Entry(Object store, BooleanSupplier mayPrompt, Operation operation) {
            this.store = store;
            this.mayPrompt = mayPrompt;
            this.operation = operation;
        }
    }

    // Unfinished operations, oldest first.
    private final List<Entry> entries = new ArrayList<>();
    private boolean draining;

    /** @param mayPrompt asked when the operation could start, since earlier ones can change it */
    void submit(Object store, BooleanSupplier mayPrompt, Operation operation) {
        entries.add(new Entry(store, mayPrompt, operation));
        drain();
    }

    /** Drops everything that hasn't started. */
    void clear() {
        entries.removeIf(entry -> !entry.started);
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
            if (!entry.started) {
                entry.prompting = entry.mayPrompt.getAsBoolean();
                if (!busyStores.contains(entry.store) && !(entry.prompting && promptTaken)) {
                    return entry;
                }
            }
            busyStores.add(entry.store);
            promptTaken |= entry.prompting;
        }
        return null;
    }
}

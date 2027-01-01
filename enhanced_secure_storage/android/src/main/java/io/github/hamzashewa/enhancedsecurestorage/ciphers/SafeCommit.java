package io.github.hamzashewa.enhancedsecurestorage.ciphers;

import android.content.SharedPreferences;

import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/** Saves wrapped keys, and the markers that tell which key the data needs. */
public final class SafeCommit {

    private SafeCommit() {}

    /**
     * Commits {@code editor}, which edits {@code prefs}, or throws and leaves the values as they
     * were. A failed commit() still changes them in memory. A new key would then be found and used
     * until the app restarts, and be gone after that.
     */
    public static void commit(SharedPreferences prefs, SharedPreferences.Editor editor, String error) throws Exception {
        Map<String, ?> before = prefs.getAll();
        if (editor.commit()) {
            return;
        }
        SharedPreferences.Editor undo = prefs.edit();
        Set<String> added = new HashSet<>(prefs.getAll().keySet());
        added.removeAll(before.keySet());
        for (String name : added) {
            undo.remove(name);
        }
        for (Map.Entry<String, ?> entry : before.entrySet()) {
            if (entry.getValue() instanceof String) {
                undo.putString(entry.getKey(), (String) entry.getValue());
            } else if (entry.getValue() instanceof Boolean) {
                undo.putBoolean(entry.getKey(), (Boolean) entry.getValue());
            }
        }
        undo.apply();
        throw new Exception(error);
    }
}

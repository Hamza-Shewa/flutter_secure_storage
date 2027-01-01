#include "FHashTable.hpp"
#include "json.hpp"
#include <gio/gio.h>
#include <libsecret/secret.h>
#include <memory>
#include <stdexcept>
#include <string>

#define secret_autofree _GLIB_CLEANUP(secret_cleanup_free)
static inline void secret_cleanup_free(gchar **p) { secret_password_free(*p); }

// True when the process runs inside a Flatpak or Snap sandbox, where libsecret's
// Simple API (secret_password_*) can route to the portal file backend instead of
// org.freedesktop.secrets.
inline bool isSandboxedContainer(const char *flatpakInfoPath,
                                 const char *snapName) {
  if (snapName != nullptr && snapName[0] != '\0') {
    return true;
  }
  return flatpakInfoPath != nullptr &&
         g_file_test(flatpakInfoPath, G_FILE_TEST_EXISTS);
}

// Whether org.freedesktop.secrets currently has an owner on the session bus.
// A single NameHasOwner call to the bus daemon, far cheaper than
// secret_service_get_sync (no session negotiation, no collection load).
inline bool secretServiceOnSessionBus() {
  g_autoptr(GError) err = nullptr;
  g_autoptr(GDBusConnection) bus =
      g_bus_get_sync(G_BUS_TYPE_SESSION, nullptr, &err);
  if (bus == nullptr) {
    return false;
  }

  g_autoptr(GVariant) reply = g_dbus_connection_call_sync(
      bus, "org.freedesktop.DBus", "/org/freedesktop/DBus",
      "org.freedesktop.DBus", "NameHasOwner",
      g_variant_new("(s)", "org.freedesktop.secrets"), G_VARIANT_TYPE("(b)"),
      G_DBUS_CALL_FLAGS_NONE, /*timeout_msec=*/1000, nullptr, &err);
  if (reply == nullptr) {
    return false;
  }

  gboolean has_owner = FALSE;
  g_variant_get(reply, "(b)", &has_owner);
  return has_owner;
}

// True when libsecret's Simple API is NOT backed by org.freedesktop.secrets for
// this process, so warmupKeyring (which talks to the Secret Service directly)
// must be skipped.
//
// SECRET_BACKEND is libsecret's own explicit override. Otherwise only a sandbox
// can redirect the Simple API to the portal file backend, and even then only
// when the Secret Service is genuinely unreachable: a snap with the
// password-manager-service interface connected, or a flatpak granted
// --talk-name=org.freedesktop.secrets, still uses the real service, and
// warmupKeyring's missing-alias and lock guards are meaningful there.
inline bool shouldSkipKeyringWarmup(const char *flatpakInfoPath,
                                    const char *snapName,
                                    const char *secretBackendEnv,
                                    bool serviceOnBus) {
  if (secretBackendEnv != nullptr) {
    const std::string preference(secretBackendEnv);
    if (preference == "file") {
      return true;
    }
    if (preference == "service") {
      return false;
    }
  }

  return isSandboxedContainer(flatpakInfoPath, snapName) && !serviceOnBus;
}

inline bool shouldSkipKeyringWarmup() {
  // Neither the sandbox status nor the bus name changes meaningfully over the
  // process lifetime for this purpose, so decide once.
  static const bool skip = shouldSkipKeyringWarmup(
      "/.flatpak-info", g_getenv("SNAP_NAME"), g_getenv("SECRET_BACKEND"),
      secretServiceOnSessionBus());
  return skip;
}

class LibsecretError : public std::runtime_error {
  std::string error_code;

  static const char *codeFromGError(const GError *error) {
    if (error == nullptr) {
      return "Libsecret error";
    }

    if (g_error_matches(error, SECRET_ERROR, SECRET_ERROR_IS_LOCKED)) {
      return "KeyringLocked";
    }

    if (g_error_matches(error, SECRET_ERROR, SECRET_ERROR_NO_SUCH_OBJECT)) {
      return "SecretNotFound";
    }

    return "Libsecret error";
  }

  static std::string messageWithContext(const char *context,
                                        const char *message) {
    if (message == nullptr) {
      return context == nullptr ? "Libsecret error" : context;
    }

    if (context == nullptr || context[0] == '\0') {
      return message;
    }

    std::string result(context);
    result += ": ";
    result += message;
    return result;
  }

public:
  explicit LibsecretError(const char *message)
      : LibsecretError("Libsecret error", message) {}

  LibsecretError(const char *code, const char *message)
      : std::runtime_error(
            message == nullptr
                ? (code == nullptr ? "Libsecret error" : code)
                : message),
        error_code(code == nullptr ? "Libsecret error" : code) {}

  LibsecretError(const char *context, const GError *error)
      : std::runtime_error(messageWithContext(
            context, error == nullptr ? nullptr : error->message)),
        error_code(codeFromGError(error)) {}

  const char *code() const { return error_code.c_str(); }
};

class SecretStorage {
  FHashTable m_attributes;
  std::string label;
  SecretSchema the_schema;

public:
  const char *getLabel() { return label.c_str(); }
  const char *getSchemaName() { return the_schema.name; }

  // Reassigning label can move its buffer, which would leave the_schema.name
  // (captured once in the constructor) dangling. Re-point it at the live one.
  void setLabel(const char *label) {
    this->label = label;
    the_schema.name = this->label.c_str();
  }

  SecretStorage(const char *_label = "default") : label(_label) {
    the_schema = {label.c_str(),
                  SECRET_SCHEMA_NONE,
                  {
                      {"account", SECRET_SCHEMA_ATTRIBUTE_STRING},
                  }};
  }

  void addAttribute(const char *key, const char *value) {
    m_attributes.insert(key, value);
  }

  bool addItem(const char *key, const char *value) {
    nlohmann::json root = readFromKeyring();
    root[key] = value;
    return storeToKeyring(root);
  }

  std::string getItem(const char *key) {
    std::string result;
    nlohmann::json root = readFromKeyring();
    nlohmann::json value = root[key];
    if(value.is_string()){
      result = value.get<std::string>();
      return result;
    }
    return "";
  }

  void deleteItem(const char *key) {
    nlohmann::json root = readFromKeyring();
    if (!root.is_object() || !root.contains(key)) {
      return;
    }
    root.erase(key);
    storeToKeyring(root);
  }

  // Also removes the items older versions left under another schema: they hold
  // copies of what the caller asked to delete. Reads no secret, so that an
  // unreadable item can be deleted too. Throws when anything is left.
  bool deleteKeyring() {
    const bool hasDefaultCollection = warmupKeyring();
    clearItemsOfAnySchema();
    if (hasLockedItem(&the_schema)) {
      // Storing would create a second item that only hides this one.
      throw LibsecretError("KeyringLocked", "KeyringLocked");
    }
    if (hasDefaultCollection) {
      // Keeps old items that could not be removed from being migrated again.
      storeToKeyring(nlohmann::json::object());
    }

    const guint expected = hasDefaultCollection ? 1 : 0;
    const ItemList left = searchItems(/*schema=*/nullptr, SECRET_SEARCH_ALL);
    if (g_list_length(left.get()) > expected) {
      if (hasLockedItem(/*schema=*/nullptr)) {
        throw LibsecretError("KeyringLocked", "KeyringLocked");
      }
      throw LibsecretError("Libsecret error", "Could not delete all items");
    }
    return true;
  }

  bool storeToKeyring(nlohmann::json value) {
    const std::string output = value.dump();
    g_autoptr(GError) err = nullptr;
    bool result = secret_password_storev_sync(
        &the_schema, m_attributes.getGHashTable(), nullptr, label.c_str(),
        output.c_str(), nullptr, &err);

    if (err || !result) {
      throw LibsecretError("secret_password_storev_sync", err);
    }

    return result;
  }

  nlohmann::json readFromKeyring() {
    std::string text;
    if (!warmupKeyring()) {
      // With no default collection and no matching item this is a fresh
      // profile. If data exists elsewhere, fail closed before a write can
      // create a second default collection and orphan the original item.
      throwIfItemExists();
    } else if (lookupItem(text)) {
      return parseStoredData(text);
    }

    // Only when there is no item at all. An item that is merely empty means
    // everything was deleted, and migrating again would bring it all back.
    return migrateLegacySchemaData();
  }

private:
  using ItemList = std::unique_ptr<GList, void (*)(GList *)>;

  // Throws on anything that isn't ours to interpret, so that no write replaces
  // it. The parser's own message quotes the text, which holds secrets.
  static nlohmann::json parseStoredData(const std::string &text) {
    if (text.empty()) {
      return nlohmann::json::object();
    }
    nlohmann::json value =
        nlohmann::json::parse(text, nullptr, /*allow_exceptions=*/false);
    // Versions before 3.0.1 stored "null" for deleteAll.
    if (value.is_null()) {
      return nlohmann::json::object();
    }
    if (!value.is_object()) {
      throw LibsecretError("StorageError",
                           "The stored data is not a JSON object");
    }
    return value;
  }

  static void freeItems(GList *items) {
    g_list_free_full(items, g_object_unref);
  }

  // Reads our item into `text`. Returns false when there is none.
  bool lookupItem(std::string &text) {
    g_autoptr(GError) err = nullptr;
    secret_autofree gchar *result = secret_password_lookupv_sync(
        &the_schema, m_attributes.getGHashTable(), nullptr, &err);

    if (err) {
      throw LibsecretError("secret_password_lookupv_sync", err);
    }
    if (result == nullptr) {
      // Also what a dismissed unlock prompt gives for an item in a locked
      // collection other than the default one.
      throwIfItemExists();
      return false;
    }
    text = result;
    return true;
  }

  // Call when our item could not be read. Treating an existing one as absent
  // would let the next write create a second item that hides it.
  void throwIfItemExists() {
    if (searchItems(&the_schema, SECRET_SEARCH_NONE)) {
      throw LibsecretError("KeyringLocked", "KeyringLocked");
    }
  }

  // Without a Secret Service there is nothing to search, and without
  // attributes every item of every application would match.
  bool canSearchItems() {
    return !shouldSkipKeyringWarmup() &&
           g_hash_table_size(m_attributes.getGHashTable()) > 0;
  }

  // Items with our attributes, locked ones included. A null `schema` matches
  // any schema. This does not load all collections, see warmupKeyring().
  ItemList searchItems(const SecretSchema *schema, int flags) {
    if (!canSearchItems()) {
      return ItemList(nullptr, freeItems);
    }

    g_autoptr(GError) err = nullptr;
    SecretService *service =
        secret_service_get_sync(SECRET_SERVICE_OPEN_SESSION, nullptr, &err);
    if (!service) {
      throw LibsecretError("secret_service_get_sync", err);
    }

    ItemList items(secret_service_search_sync(
                       service, schema, m_attributes.getGHashTable(),
                       static_cast<SecretSearchFlags>(flags), nullptr, &err),
                   freeItems);
    g_object_unref(service);
    if (err) {
      throw LibsecretError("secret_service_search_sync", err);
    }
    return items;
  }

  bool hasLockedItem(const SecretSchema *schema) {
    const ItemList items = searchItems(schema, SECRET_SEARCH_ALL);
    for (GList *l = items.get(); l != nullptr; l = l->next) {
      if (secret_item_get_locked(SECRET_ITEM(l->data))) {
        return true;
      }
    }
    return false;
  }

  // Removes every item with our attributes, after asking to unlock the locked
  // ones. Failing here is not fatal: the caller checks what is left.
  void clearItemsOfAnySchema() {
    if (!canSearchItems()) {
      return;
    }

    try {
      searchItems(/*schema=*/nullptr, SECRET_SEARCH_ALL | SECRET_SEARCH_UNLOCK);
    } catch (const LibsecretError &e) {
      g_warning("libsecret_error: could not unlock old items: %s", e.what());
    }

    g_autoptr(GError) err = nullptr;
    secret_service_clear_sync(/*service=*/nullptr, /*schema=*/nullptr,
                              m_attributes.getGHashTable(), nullptr, &err);
    if (err) {
      g_warning("libsecret_error: could not remove old items: %s",
                err->message);
    }
  }

  // Older builds could end up storing items under a bogus xdg:schema value
  // instead of the intended "<application id>/FlutterSecureStorage". That
  // value depended on std::string's internal layout, so there's no safe way
  // to reconstruct it; instead this searches by the "account" attribute
  // alone (schema = nullptr skips libsecret's xdg:schema matching entirely,
  // see secret_service_search_sync) and pulls forward any match whose
  // xdg:schema isn't already the current one.
  //
  // Throws when legacy items exist but can't be read or parsed. Reporting them
  // as missing would let the next write create the current item, after which
  // this never runs again and the old data is lost to the app.
  nlohmann::json migrateLegacySchemaData() {
    nlohmann::json current = nlohmann::json::object();
    const ItemList items = searchItems(
        /*schema=*/nullptr, SECRET_SEARCH_ALL | SECRET_SEARCH_UNLOCK |
                                SECRET_SEARCH_LOAD_SECRETS);

    for (GList *l = items.get(); l != nullptr; l = l->next) {
      SecretItem *item = SECRET_ITEM(l->data);

      g_autoptr(GHashTable) item_attributes = secret_item_get_attributes(item);
      const char *item_schema = item_attributes == nullptr
          ? nullptr
          : static_cast<const char *>(
                g_hash_table_lookup(item_attributes, "xdg:schema"));
      if (item_schema != nullptr && strcmp(item_schema, the_schema.name) == 0) {
        continue;  // already under the current schema
      }

      SecretValue *secret_value = secret_item_get_secret(item);
      if (secret_value == nullptr) {
        if (secret_item_get_locked(item)) {
          throw LibsecretError("KeyringLocked", "KeyringLocked");
        }
        throw LibsecretError(
            "Libsecret error",
            "Could not load the data stored by an older version");
      }
      const gchar *raw = secret_value_get_text(secret_value);
      const bool has_text = raw != nullptr;
      const std::string text = has_text ? raw : "";
      secret_value_unref(secret_value);
      if (!has_text) {
        throw LibsecretError("StorageError",
                             "The data stored by an older version is not text");
      }
      const nlohmann::json legacy = parseStoredData(text);
      for (const auto &entry : legacy.items()) {
        if (!current.contains(entry.key())) {
          current[entry.key()] = entry.value();
        }
      }
    }

    // Legacy items are left in place: this only copies data forward. Only
    // deleteKeyring() removes them.
    if (!current.empty()) {
      try {
        storeToKeyring(current);
      } catch (const LibsecretError &) {
        // The data was read, so don't fail the read. Nothing was stored, so
        // the next call migrates again, and a write reports its own failure.
      }
    }
    return current;
  }

  // Ensures the default keyring is accessible and distinguishes a locked
  // collection from other storage errors. A missing default collection is
  // the normal state of a fresh profile, not a locked keyring. Do not load
  // all collections here: some Secret Service backends fail when an
  // unrelated stale item exists in another collection.
  //
  // Skipped when libsecret's Simple API is on the portal file backend (see
  // shouldSkipKeyringWarmup): that backend has no collections to alias or lock,
  // so the guards below don't apply, and secret_password_lookupv_sync /
  // storev_sync still surface a locked backing store as KeyringLocked.
  bool warmupKeyring() {
    if (shouldSkipKeyringWarmup()) {
      return true;
    }

    g_autoptr(GError) err = nullptr;

    SecretService *service = secret_service_get_sync(
        SECRET_SERVICE_OPEN_SESSION, nullptr, &err);

    if (!service) {
      throw LibsecretError("secret_service_get_sync", err);
    }

    SecretCollection *collection = secret_collection_for_alias_sync(
        service, SECRET_COLLECTION_DEFAULT, SECRET_COLLECTION_NONE, nullptr, &err);

    if (!collection) {
      const bool missingDefaultCollection = err == nullptr;
      if (missingDefaultCollection) {
        g_object_unref(service);
        return false;
      }
      g_object_unref(service);
      throw LibsecretError("secret_collection_for_alias_sync", err);
    }

    if (!secret_collection_get_locked(collection)) {
      g_object_unref(collection);
      g_object_unref(service);
      return true;
    }

    GList *to_unlock = g_list_append(nullptr, collection);
    GList *unlocked_out = nullptr;
    gint n = secret_service_unlock_sync(service, to_unlock, nullptr, &unlocked_out, nullptr);
    g_list_free(to_unlock);
    if (unlocked_out) {
      g_list_free_full(unlocked_out, g_object_unref);
    }
    g_object_unref(collection);
    g_object_unref(service);

    // -1 is an error, which must not pass as unlocked either.
    if (n <= 0) {
      throw LibsecretError("KeyringLocked", "KeyringLocked");
    }

    return true;
  }
};

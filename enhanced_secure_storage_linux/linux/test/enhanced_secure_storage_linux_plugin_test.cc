#include <gtest/gtest.h>
#include <unistd.h>

#include <cstdlib>
#include <memory>
#include <string>

#include "include/Secret.hpp"

namespace enhanced_secure_storage_linux {
namespace test {

class SecretStorageTest : public ::testing::Test {
 protected:
  void SetUp() override {
    storage_ = std::make_unique<SecretStorage>("fss_native_test");
    storage_->addAttribute("account", "fss_native_test.secureStorage");
    storage_->deleteKeyring();
  }

  void TearDown() override { storage_->deleteKeyring(); }

  std::unique_ptr<SecretStorage> storage_;
};

// Validates that a string contains only valid UTF-8 sequences.
static bool isValidUtf8(const std::string& s) {
  const unsigned char* bytes = reinterpret_cast<const unsigned char*>(s.data());
  size_t i = 0;
  while (i < s.size()) {
    unsigned char c = bytes[i];
    int trailing = 0;
    if (c <= 0x7F) {
      ++i;
      continue;
    } else if ((c & 0xE0) == 0xC0) {
      trailing = 1;
    } else if ((c & 0xF0) == 0xE0) {
      trailing = 2;
    } else if ((c & 0xF8) == 0xF0) {
      trailing = 3;
    } else {
      return false;
    }
    ++i;
    for (int t = 0; t < trailing; ++t, ++i) {
      if (i >= s.size() || (bytes[i] & 0xC0) != 0x80) return false;
    }
  }
  return true;
}

TEST_F(SecretStorageTest, WriteAndReadRoundTrip) {
  ASSERT_TRUE(storage_->addItem("key1", "value1"));
  EXPECT_EQ(storage_->getItem("key1"), "value1");
}

TEST_F(SecretStorageTest, ReadMissingKeyReturnsEmpty) {
  EXPECT_EQ(storage_->getItem("nonexistent"), "");
}

TEST_F(SecretStorageTest, OverwriteReturnsNewValue) {
  storage_->addItem("k", "first");
  storage_->addItem("k", "second");
  EXPECT_EQ(storage_->getItem("k"), "second");
}

TEST_F(SecretStorageTest, ContainsKeyTrueAfterWrite) {
  storage_->addItem("k", "v");
  nlohmann::json data = storage_->readFromKeyring();
  EXPECT_TRUE(data.contains("k"));
}

TEST_F(SecretStorageTest, ContainsKeyFalseForMissing) {
  nlohmann::json data = storage_->readFromKeyring();
  EXPECT_FALSE(data.contains("nonexistent"));
}

TEST_F(SecretStorageTest, DeleteRemovesKey) {
  storage_->addItem("k", "v");
  storage_->deleteItem("k");
  EXPECT_EQ(storage_->getItem("k"), "");
  nlohmann::json data = storage_->readFromKeyring();
  EXPECT_FALSE(data.contains("k"));
}

TEST_F(SecretStorageTest, DeleteNonexistentIsNoOp) {
  EXPECT_NO_THROW(storage_->deleteItem("never_written"));
}

TEST_F(SecretStorageTest, DeleteAllClearsStorage) {
  storage_->addItem("a", "1");
  storage_->addItem("b", "2");
  storage_->deleteKeyring();
  EXPECT_EQ(storage_->getItem("a"), "");
  EXPECT_EQ(storage_->getItem("b"), "");
}

TEST_F(SecretStorageTest, ReadAllReturnsAllEntries) {
  storage_->addItem("k1", "v1");
  storage_->addItem("k2", "v2");
  nlohmann::json data = storage_->readFromKeyring();
  EXPECT_EQ(data["k1"], "v1");
  EXPECT_EQ(data["k2"], "v2");
}

// deleteKeyring() must persist "{}" not "null". Storing "null" causes
// readFromKeyring() to return a null JSON value, which is undefined to
// iterate and inconsistent across nlohmann versions.
TEST_F(SecretStorageTest, DeleteKeyringStoresEmptyObjectNotNull) {
  storage_->addItem("k", "v");
  storage_->deleteKeyring();

  nlohmann::json data = storage_->readFromKeyring();
  EXPECT_FALSE(data.is_null()) << "got: " << data.dump();
  EXPECT_TRUE(data.is_object());
  EXPECT_EQ(data.size(), 0u);
}

TEST_F(SecretStorageTest, IteratingItemsAfterDeleteKeyringIsEmptyAndSafe) {
  storage_->addItem("k", "v");
  storage_->deleteKeyring();

  nlohmann::json data = storage_->readFromKeyring();
  int count = 0;
  ASSERT_NO_THROW({
    for (const auto& item : data.items()) {
      (void)item;
      ++count;
    }
  });
  EXPECT_EQ(count, 0);
}

TEST_F(SecretStorageTest, WriteAndReadAfterDeleteKeyringIsCorrect) {
  storage_->addItem("before", "old");
  storage_->deleteKeyring();

  ASSERT_TRUE(storage_->addItem("after", "new"));
  EXPECT_EQ(storage_->getItem("after"), "new");
  EXPECT_EQ(storage_->getItem("before"), "");

  nlohmann::json data = storage_->readFromKeyring();
  EXPECT_TRUE(data.is_object());
  EXPECT_EQ(data.size(), 1u) << "got: " << data.dump();
}

TEST_F(SecretStorageTest, StoredValuesAreValidUtf8) {
  const std::string key = "utf8_key";
  const std::string value = "valid-utf8-\xC3\xA9-value";
  storage_->addItem(key.c_str(), value.c_str());

  const std::string result = storage_->getItem(key.c_str());
  EXPECT_EQ(result, value);
  EXPECT_TRUE(isValidUtf8(result));
  EXPECT_TRUE(isValidUtf8(key));
}

// Provides a path that exists (stand-in for /.flatpak-info) and one that does
// not, without depending on platform-specific files.
class ShouldSkipKeyringWarmupTest : public ::testing::Test {
 protected:
  void SetUp() override {
    char tmpl[] = "/tmp/fss_flatpak_info_XXXXXX";
    int fd = mkstemp(tmpl);
    ASSERT_NE(fd, -1);
    close(fd);
    existing_path_ = tmpl;
  }

  void TearDown() override { unlink(existing_path_.c_str()); }

  std::string existing_path_;
  static constexpr const char* kMissingPath = "/nonexistent/.flatpak-info";
};

TEST_F(ShouldSkipKeyringWarmupTest, NotSandboxedRunsWarmup) {
  EXPECT_FALSE(shouldSkipKeyringWarmup(kMissingPath, nullptr, nullptr, false));
  EXPECT_FALSE(shouldSkipKeyringWarmup(kMissingPath, nullptr, nullptr, true));
}

TEST_F(ShouldSkipKeyringWarmupTest, SandboxedWithoutServiceSkips) {
  EXPECT_TRUE(shouldSkipKeyringWarmup(existing_path_.c_str(), nullptr, nullptr,
                                      false));
  EXPECT_TRUE(shouldSkipKeyringWarmup(kMissingPath, "my-snap", nullptr, false));
}

TEST_F(ShouldSkipKeyringWarmupTest, SandboxedWithServiceRunsWarmup) {
  EXPECT_FALSE(shouldSkipKeyringWarmup(existing_path_.c_str(), nullptr, nullptr,
                                       true));
  EXPECT_FALSE(shouldSkipKeyringWarmup(kMissingPath, "my-snap", nullptr, true));
}

TEST_F(ShouldSkipKeyringWarmupTest, EmptySnapNameIsNotSandboxed) {
  EXPECT_FALSE(shouldSkipKeyringWarmup(kMissingPath, "", nullptr, false));
}

TEST_F(ShouldSkipKeyringWarmupTest, SecretBackendFileForcesSkip) {
  EXPECT_TRUE(shouldSkipKeyringWarmup(kMissingPath, nullptr, "file", true));
}

TEST_F(ShouldSkipKeyringWarmupTest, SecretBackendServiceForcesWarmup) {
  EXPECT_FALSE(
      shouldSkipKeyringWarmup(existing_path_.c_str(), "my-snap", "service",
                              false));
}

TEST_F(ShouldSkipKeyringWarmupTest, UnrecognizedSecretBackendFallsBackToDetection) {
  EXPECT_TRUE(shouldSkipKeyringWarmup(existing_path_.c_str(), nullptr,
                                      "something-else", false));
  EXPECT_FALSE(shouldSkipKeyringWarmup(kMissingPath, nullptr, "something-else",
                                       false));
}

// Exercises the real D-Bus call against whatever session bus this process is
// connected to. Skipped unless CI points FSS_EXPECT_SECRET_SERVICE_REACHABLE
// at a specific bus policy (see the "Verify Secret Service Reachability"
// steps in ci.yml), since the answer otherwise depends on the environment.
TEST(SecretServiceOnSessionBusTest, MatchesConfiguredBusPolicy) {
  const char *expected = g_getenv("FSS_EXPECT_SECRET_SERVICE_REACHABLE");
  if (expected == nullptr) {
    GTEST_SKIP() << "set FSS_EXPECT_SECRET_SERVICE_REACHABLE=0|1 to run this "
                    "against a specific D-Bus policy";
  }
  const bool want = std::string(expected) == "1";
  EXPECT_EQ(secretServiceOnSessionBus(), want);
}

// setLabel() used to leave the_schema.name pointing at label's old buffer.
// A short initial label fits small-string optimization; relabeling to
// something long enough to force a heap allocation used to leave the
// schema name dangling/stale instead of tracking the new value.
TEST(SecretStorageSchemaNameTest, SchemaNameTracksLabelAfterRelabel) {
  SecretStorage storage("x");
  const std::string long_label(
      "com.example.somewhat_long_application_id/FlutterSecureStorage");

  storage.setLabel(long_label.c_str());

  EXPECT_STREQ(storage.getSchemaName(), long_label.c_str());
  EXPECT_STREQ(storage.getSchemaName(), storage.getLabel());
}

// The helpers below reach the keyring without going through SecretStorage.
static SecretSchema schemaNamed(const char* name, SecretSchemaFlags flags) {
  return {name, flags, {{"account", SECRET_SCHEMA_ATTRIBUTE_STRING}}};
}

// Removes every item of `account`, whatever its schema.
static void clearAccount(const char* account) {
  const SecretSchema schema =
      schemaNamed("fss_test", SECRET_SCHEMA_DONT_MATCH_NAME);
  g_autoptr(GError) error = nullptr;
  secret_password_clear_sync(&schema, nullptr, &error, "account", account,
                             nullptr);
  ASSERT_EQ(error, nullptr) << error->message;
}

static void storeRaw(const char* schema_name, const char* account,
                     const char* text) {
  const SecretSchema schema = schemaNamed(schema_name, SECRET_SCHEMA_NONE);
  g_autoptr(GError) error = nullptr;
  ASSERT_TRUE(secret_password_store_sync(&schema, nullptr, "fss test", text,
                                         nullptr, &error, "account", account,
                                         nullptr));
}

static std::string lookupRaw(const char* schema_name, const char* account) {
  const SecretSchema schema = schemaNamed(schema_name, SECRET_SCHEMA_NONE);
  secret_autofree gchar* text = secret_password_lookup_sync(
      &schema, nullptr, nullptr, "account", account, nullptr);
  return text == nullptr ? "<no item>" : text;
}

// Number of items of `account` under any schema, locked ones included.
static guint countItems(const char* account) {
  FHashTable attributes;
  attributes.insert("account", account);
  GList* items = secret_service_search_sync(
      nullptr, nullptr, attributes.getGHashTable(), SECRET_SEARCH_ALL, nullptr,
      nullptr);
  const guint count = g_list_length(items);
  g_list_free_full(items, g_object_unref);
  return count;
}

template <typename Operation>
static std::string errorCodeOf(Operation operation) {
  try {
    operation();
  } catch (const LibsecretError& e) {
    return e.code();
  } catch (const std::exception& e) {
    return std::string("unexpected exception: ") + e.what();
  }
  return "no error";
}

// `legacy_` and `current_` share the same "account" attribute but use
// different schema names/labels, standing in for an old item stored under
// a stale schema value versus the current, correct one.
class SchemaMigrationTest : public ::testing::Test {
 protected:
  void SetUp() override {
    legacy_ = std::make_unique<SecretStorage>("fss_migration_test.legacy_schema");
    legacy_->addAttribute("account", kAccount);

    current_ = std::make_unique<SecretStorage>("fss_migration_test.current_schema");
    current_->addAttribute("account", kAccount);

    // Not deleteKeyring(): the "{}" it leaves means "already migrated".
    clearAccount(kAccount);
  }

  void TearDown() override { clearAccount(kAccount); }

  static constexpr const char* kAccount = "fss_migration_test.secureStorage";
  std::unique_ptr<SecretStorage> legacy_;
  std::unique_ptr<SecretStorage> current_;
};

TEST_F(SchemaMigrationTest, LegacyDataUnderDifferentSchemaIsPulledForward) {
  ASSERT_TRUE(legacy_->addItem("legacy_key", "legacy_value"));

  EXPECT_EQ(current_->getItem("legacy_key"), "legacy_value");

  // Copied forward, not moved: the legacy item is left in place.
  EXPECT_EQ(legacy_->getItem("legacy_key"), "legacy_value");
}

TEST_F(SchemaMigrationTest, SkipsMigrationOnceCurrentSchemaHasAnyData) {
  ASSERT_TRUE(current_->addItem("unrelated", "value"));
  ASSERT_TRUE(legacy_->addItem("legacy_only_key", "legacy_value"));

  // Migration only runs while the current schema is still completely empty;
  // once it holds anything, later legacy writes must not appear in it.
  EXPECT_EQ(current_->getItem("legacy_only_key"), "");
}

TEST_F(SchemaMigrationTest, NoLegacyDataIsNoOp) {
  EXPECT_EQ(current_->getItem("missing"), "");
}

TEST_F(SchemaMigrationTest, DeletingTheLastKeyDoesNotBringLegacyDataBack) {
  ASSERT_TRUE(legacy_->addItem("token", "secret"));

  current_->deleteItem("token");

  EXPECT_TRUE(current_->readFromKeyring().empty());
}

TEST_F(SchemaMigrationTest, DeleteKeyringRemovesLegacyDataForGood) {
  ASSERT_TRUE(legacy_->addItem("token", "secret"));
  ASSERT_EQ(current_->getItem("token"), "secret");
  ASSERT_EQ(countItems(kAccount), 2u);

  current_->deleteKeyring();

  EXPECT_TRUE(current_->readFromKeyring().empty());
  EXPECT_EQ(lookupRaw(legacy_->getSchemaName(), kAccount), "<no item>");
  EXPECT_EQ(lookupRaw(current_->getSchemaName(), kAccount), "{}");
}

// An item that exists but holds nothing was emptied on purpose. Old versions
// stored "null" for deleteAll.
TEST_F(SchemaMigrationTest, EmptyCurrentItemIsNotRefilledFromLegacyData) {
  ASSERT_TRUE(legacy_->addItem("token", "secret"));

  for (const char* emptied : {"", "null", "{}"}) {
    storeRaw(current_->getSchemaName(), kAccount, emptied);
    const nlohmann::json data = current_->readFromKeyring();
    EXPECT_TRUE(data.is_object()) << "stored: '" << emptied << "'";
    EXPECT_TRUE(data.empty()) << "stored: '" << emptied << "'";
  }
}

TEST_F(SchemaMigrationTest, WriteKeepsLegacyDataItWasMergedWith) {
  ASSERT_TRUE(legacy_->addItem("old", "1"));

  ASSERT_TRUE(current_->addItem("new", "2"));

  EXPECT_EQ(lookupRaw(current_->getSchemaName(), kAccount),
            "{\"new\":\"2\",\"old\":\"1\"}");
}

TEST_F(SchemaMigrationTest, MalformedDataIsReportedAndNeverOverwritten) {
  for (const char* malformed : {"{\"token\":\"s3cret", "[\"s3cret\"]"}) {
    storeRaw(current_->getSchemaName(), kAccount, malformed);

    EXPECT_EQ(errorCodeOf([&] { current_->readFromKeyring(); }),
              "StorageError");
    EXPECT_EQ(errorCodeOf([&] { current_->addItem("k", "v"); }),
              "StorageError");
    EXPECT_EQ(errorCodeOf([&] { current_->deleteItem("token"); }),
              "StorageError");
    EXPECT_EQ(lookupRaw(current_->getSchemaName(), kAccount), malformed);

    // The message reaches logs and Dart, so it must not quote the data.
    try {
      current_->readFromKeyring();
    } catch (const std::exception& e) {
      EXPECT_EQ(std::string(e.what()).find("s3cret"), std::string::npos);
    }
  }

  // An explicit deleteAll is the way out.
  current_->deleteKeyring();
  EXPECT_TRUE(current_->readFromKeyring().empty());
}

TEST_F(SchemaMigrationTest, MalformedLegacyDataIsReportedAndNeverHidden) {
  for (const char* malformed : {"{\"token\":\"s3cret", "[\"s3cret\"]"}) {
    storeRaw(legacy_->getSchemaName(), kAccount, malformed);

    EXPECT_EQ(errorCodeOf([&] { current_->readFromKeyring(); }),
              "StorageError");
    EXPECT_EQ(errorCodeOf([&] { current_->addItem("k", "v"); }),
              "StorageError");
    EXPECT_EQ(errorCodeOf([&] { current_->deleteItem("token"); }),
              "StorageError");
    EXPECT_EQ(lookupRaw(current_->getSchemaName(), kAccount), "<no item>");
    EXPECT_EQ(lookupRaw(legacy_->getSchemaName(), kAccount), malformed);
  }

  current_->deleteKeyring();
  EXPECT_TRUE(current_->readFromKeyring().empty());
  EXPECT_EQ(lookupRaw(legacy_->getSchemaName(), kAccount), "<no item>");
}

TEST_F(SchemaMigrationTest, DeleteKeyringRemovesAnItemThatCannotBeRead) {
  FHashTable attributes;
  attributes.insert("account", kAccount);
  const SecretSchema schema =
      schemaNamed(current_->getSchemaName(), SECRET_SCHEMA_NONE);
  // libsecret doesn't return a text for this content type.
  SecretValue* value = secret_value_new("s3cret", -1, "application/x-fss-test");
  g_autoptr(GError) error = nullptr;
  ASSERT_TRUE(secret_service_store_sync(nullptr, &schema,
                                        attributes.getGHashTable(), nullptr,
                                        "fss test", value, nullptr, &error));
  secret_value_unref(value);

  EXPECT_EQ(errorCodeOf([&] { current_->deleteKeyring(); }), "no error");

  EXPECT_EQ(lookupRaw(current_->getSchemaName(), kAccount), "{}");
  EXPECT_EQ(countItems(kAccount), 1u);
}

// Items in a locked collection that is not the default one. Locks the default
// collection and leaves it locked, so it only runs when asked to, on an
// isolated keyring where no unlock prompt can be answered.
TEST(LockedCollectionTest, LockedItemsAreReportedAndNeverHidden) {
  if (g_getenv("FSS_LOCK_DEFAULT_COLLECTION") == nullptr) {
    GTEST_SKIP() << "set FSS_LOCK_DEFAULT_COLLECTION=1 to run this against an "
                    "isolated keyring";
  }
  const char* kCurrentAccount = "fss_locked_test.current";
  const char* kLegacyAccount = "fss_locked_test.legacy";
  clearAccount(kCurrentAccount);
  clearAccount(kLegacyAccount);

  SecretStorage current("fss_locked_test.schema");
  current.addAttribute("account", kCurrentAccount);
  ASSERT_TRUE(current.addItem("token", "secret"));

  SecretStorage upgraded("fss_locked_test.schema");
  upgraded.addAttribute("account", kLegacyAccount);
  storeRaw("fss_locked_test.old_schema", kLegacyAccount,
           "{\"token\":\"secret\"}");

  g_autoptr(GError) error = nullptr;
  SecretService* service =
      secret_service_get_sync(SECRET_SERVICE_OPEN_SESSION, nullptr, &error);
  ASSERT_NE(service, nullptr);
  SecretCollection* original = secret_collection_for_alias_sync(
      service, SECRET_COLLECTION_DEFAULT, SECRET_COLLECTION_NONE, nullptr,
      &error);
  ASSERT_NE(original, nullptr);
  SecretCollection* session = secret_collection_for_alias_sync(
      service, SECRET_COLLECTION_SESSION, SECRET_COLLECTION_NONE, nullptr,
      &error);
  ASSERT_NE(session, nullptr);
  ASSERT_TRUE(secret_service_set_alias_sync(service, SECRET_COLLECTION_DEFAULT,
                                            session, nullptr, &error));
  GList* to_lock = g_list_append(nullptr, original);
  EXPECT_EQ(secret_service_lock_sync(service, to_lock, nullptr, nullptr, &error),
            1);
  g_list_free(to_lock);

  for (SecretStorage* storage : {&current, &upgraded}) {
    EXPECT_EQ(errorCodeOf([&] { storage->readFromKeyring(); }),
              "KeyringLocked");
    EXPECT_EQ(errorCodeOf([&] { storage->addItem("k", "v"); }),
              "KeyringLocked");
    EXPECT_EQ(errorCodeOf([&] { storage->deleteItem("token"); }),
              "KeyringLocked");
  }
  // Still only the locked item: nothing was created that would hide it.
  EXPECT_EQ(countItems(kCurrentAccount), 1u);
  EXPECT_EQ(countItems(kLegacyAccount), 1u);

  EXPECT_EQ(errorCodeOf([&] { current.deleteKeyring(); }), "KeyringLocked");
  EXPECT_EQ(countItems(kCurrentAccount), 1u);

  // Locked legacy data can't be removed, but it must stay deleted.
  EXPECT_EQ(errorCodeOf([&] { upgraded.deleteKeyring(); }), "KeyringLocked");
  EXPECT_TRUE(upgraded.readFromKeyring().empty());

  EXPECT_TRUE(secret_service_set_alias_sync(service, SECRET_COLLECTION_DEFAULT,
                                            original, nullptr, &error));
  g_object_unref(session);
  g_object_unref(original);
  g_object_unref(service);
}

}  // namespace test
}  // namespace enhanced_secure_storage_linux

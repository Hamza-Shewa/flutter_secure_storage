#include <flutter/method_result_functions.h>
#include <flutter/standard_method_codec.h>
#include <gtest/gtest.h>
#include <windows.h>
#include <ShlObj_core.h>
#include <atlstr.h>
#include <wincred.h>

#include <fstream>
#include <memory>
#include <string>
#include <variant>

#include "enhanced_secure_storage_windows_plugin.h"

namespace enhanced_secure_storage_windows {
namespace test {

using flutter::EncodableMap;
using flutter::EncodableValue;
using flutter::MethodCall;
using flutter::MethodResultFunctions;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// Invoke HandleMethodCall and return true on success, false on error / not-
// implemented.  Optionally captures the success value via |out|.
static bool Invoke(
    EnhancedSecureStorageWindowsPlugin& plugin,
    const std::string& method,
    EncodableMap args,
    EncodableValue* out = nullptr) {
  bool succeeded = false;
  plugin.HandleMethodCall(
      MethodCall(method, std::make_unique<EncodableValue>(std::move(args))),
      std::make_unique<MethodResultFunctions<>>(
          [&succeeded, out](const EncodableValue* result) {
            succeeded = true;
            if (out && result) *out = *result;
          },
          /*on_error=*/nullptr,
          /*on_not_implemented=*/nullptr));
  return succeeded;
}

static bool Write(EnhancedSecureStorageWindowsPlugin& plugin,
                  const std::string& key, const std::string& value) {
  return Invoke(plugin, "write",
                {{EncodableValue("key"), EncodableValue(key)},
                 {EncodableValue("value"), EncodableValue(value)}});
}

static std::optional<std::string> Read(EnhancedSecureStorageWindowsPlugin& plugin,
                                       const std::string& key) {
  EncodableValue out;
  if (!Invoke(plugin, "read", {{EncodableValue("key"), EncodableValue(key)}},
              &out))
    return std::nullopt;
  if (std::holds_alternative<std::string>(out))
    return std::get<std::string>(out);
  return std::nullopt;  // null result == key not present
}

static bool ContainsKey(EnhancedSecureStorageWindowsPlugin& plugin,
                        const std::string& key) {
  EncodableValue out;
  Invoke(plugin, "containsKey",
         {{EncodableValue("key"), EncodableValue(key)}}, &out);
  return std::holds_alternative<bool>(out) && std::get<bool>(out);
}

static bool Delete(EnhancedSecureStorageWindowsPlugin& plugin,
                   const std::string& key) {
  return Invoke(plugin, "delete",
                {{EncodableValue("key"), EncodableValue(key)}});
}

static bool DeleteAll(EnhancedSecureStorageWindowsPlugin& plugin) {
  return Invoke(plugin, "deleteAll", {});
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

class EnhancedSecureStorageWindowsPluginTest : public ::testing::Test {
 protected:
  void SetUp() override { DeleteAll(plugin_); }
  void TearDown() override { DeleteAll(plugin_); }

  EnhancedSecureStorageWindowsPlugin plugin_;
};

TEST_F(EnhancedSecureStorageWindowsPluginTest, WriteAndReadRoundTrip) {
  ASSERT_TRUE(Write(plugin_, "key1", "value1"));
  EXPECT_EQ(Read(plugin_, "key1"), "value1");
}

TEST_F(EnhancedSecureStorageWindowsPluginTest, ReadMissingKeyReturnsNullopt) {
  EXPECT_EQ(Read(plugin_, "nonexistent"), std::nullopt);
}

TEST_F(EnhancedSecureStorageWindowsPluginTest, OverwriteReturnsNewValue) {
  Write(plugin_, "k", "first");
  Write(plugin_, "k", "second");
  EXPECT_EQ(Read(plugin_, "k"), "second");
}

TEST_F(EnhancedSecureStorageWindowsPluginTest, ContainsKeyTrueAfterWrite) {
  Write(plugin_, "k", "v");
  EXPECT_TRUE(ContainsKey(plugin_, "k"));
}

TEST_F(EnhancedSecureStorageWindowsPluginTest, ContainsKeyFalseForMissing) {
  EXPECT_FALSE(ContainsKey(plugin_, "nonexistent"));
}

TEST_F(EnhancedSecureStorageWindowsPluginTest, DeleteRemovesKey) {
  Write(plugin_, "k", "v");
  ASSERT_TRUE(ContainsKey(plugin_, "k"));
  Delete(plugin_, "k");
  EXPECT_FALSE(ContainsKey(plugin_, "k"));
}

TEST_F(EnhancedSecureStorageWindowsPluginTest, DeleteNonexistentIsNoOp) {
  EXPECT_TRUE(Delete(plugin_, "never_written"));
}

TEST_F(EnhancedSecureStorageWindowsPluginTest, DeleteAllClearsAllKeys) {
  Write(plugin_, "a", "1");
  Write(plugin_, "b", "2");
  DeleteAll(plugin_);
  EXPECT_FALSE(ContainsKey(plugin_, "a"));
  EXPECT_FALSE(ContainsKey(plugin_, "b"));
}

TEST_F(EnhancedSecureStorageWindowsPluginTest, UnknownMethodReturnsNotImplemented) {
  bool not_implemented_called = false;
  plugin_.HandleMethodCall(
      MethodCall("unknownMethod",
                 std::make_unique<EncodableValue>(EncodableMap{})),
      std::make_unique<MethodResultFunctions<>>(
          /*on_success=*/nullptr,
          /*on_error=*/nullptr,
          [&not_implemented_called]() { not_implemented_called = true; }));
  EXPECT_TRUE(not_implemented_called);
}

// ---------------------------------------------------------------------------
// Legacy data that is unreadable, or that only older versions wrote
// ---------------------------------------------------------------------------

static const std::string kPrefix = SECURE_STORAGE_KEY_PREFIX;
static const std::wstring kWidePrefix(kPrefix.begin(), kPrefix.end());

// The test executable has no version info, so placeholder names are used.
static std::wstring FilePath(const std::wstring& name) {
  PWSTR roaming = nullptr;
  SHGetKnownFolderPath(FOLDERID_RoamingAppData, 0, nullptr, &roaming);
  std::wstring path = std::wstring(roaming) +
                      L"\\placeholder_company\\placeholder_product\\" + name;
  CoTaskMemFree(roaming);
  return path;
}

static bool Exists(const std::wstring& path) {
  return GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES;
}

// Stores a value like version 1 did: only in the Credential Manager.
static void WriteCredential(const std::string& key, const std::string& value) {
  CA2W target((kPrefix + key).c_str());
  CREDENTIALW cred = {0};
  cred.Type = CRED_TYPE_GENERIC;
  cred.TargetName = target.m_psz;
  cred.CredentialBlobSize = static_cast<DWORD>(value.size() + 1);
  cred.CredentialBlob = (LPBYTE)value.c_str();
  cred.Persist = CRED_PERSIST_LOCAL_MACHINE;
  ASSERT_TRUE(CredWriteW(&cred, 0));
}

static std::optional<EncodableMap> ReadAll(
    EnhancedSecureStorageWindowsPlugin& plugin) {
  EncodableValue out;
  if (!Invoke(plugin, "readAll", {}, &out)) return std::nullopt;
  return std::get<EncodableMap>(out);
}

static bool ReadFails(EnhancedSecureStorageWindowsPlugin& plugin,
                      const std::string& key) {
  return !Invoke(plugin, "read", {{EncodableValue("key"), EncodableValue(key)}});
}

TEST_F(EnhancedSecureStorageWindowsPluginTest, DamagedFileIsAnError) {
  const std::wstring path = FilePath(kWidePrefix + L"k.secure");
  for (const std::string& content :
       {std::string(), std::string("short"), std::string(64, 'x')}) {
    ASSERT_TRUE(Write(plugin_, "k", "v"));
    std::ofstream(path, std::ios::binary | std::ios::trunc) << content;
    EXPECT_TRUE(ReadFails(plugin_, "k"));
    EXPECT_EQ(ReadAll(plugin_), std::nullopt);
    EXPECT_TRUE(Exists(path));
  }
}

// Returns "<code>|<message>", or "no error".
static std::string ErrorOf(EnhancedSecureStorageWindowsPlugin& plugin,
                           const std::string& method, EncodableMap args) {
  std::string error = "no error";
  plugin.HandleMethodCall(
      MethodCall(method, std::make_unique<EncodableValue>(std::move(args))),
      std::make_unique<MethodResultFunctions<>>(
          /*on_success=*/nullptr,
          [&error](const std::string& code, const std::string& message,
                   const EncodableValue*) { error = code + "|" + message; },
          /*on_not_implemented=*/nullptr));
  return error;
}

TEST_F(EnhancedSecureStorageWindowsPluginTest, ErrorsHaveTheirMessage) {
  ASSERT_TRUE(Write(plugin_, "k", "v"));
  std::ofstream(FilePath(kWidePrefix + L"k.secure"),
                std::ios::binary | std::ios::trunc) << "short";
  EXPECT_EQ(ErrorOf(plugin_, "read", {{EncodableValue("key"), EncodableValue("k")}}),
            "Exception encountered|read: File is too small");
  EXPECT_EQ(ErrorOf(plugin_, "readAll", {}),
            "Exception encountered|readAll: File is too small");
  EXPECT_EQ(ErrorOf(plugin_, "write", {{EncodableValue("key"), EncodableValue("a?b")},
                                       {EncodableValue("value"), EncodableValue("v")}}),
            "Exception encountered|write: Failed to open output stream");
}

TEST_F(EnhancedSecureStorageWindowsPluginTest, LostEncryptionKeyIsAnError) {
  ASSERT_TRUE(Write(plugin_, "k", "v"));
  ASSERT_TRUE(CredDeleteW((L"key_" + kWidePrefix).c_str(), CRED_TYPE_GENERIC, 0));
  EXPECT_TRUE(ReadFails(plugin_, "k"));
  EXPECT_EQ(ReadAll(plugin_), std::nullopt);
}

TEST_F(EnhancedSecureStorageWindowsPluginTest, FileInUseIsAnError) {
  ASSERT_TRUE(Write(plugin_, "k", "v"));
  const std::wstring path = FilePath(kWidePrefix + L"k.secure");
  HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, 0, nullptr,
                            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
  ASSERT_NE(file, INVALID_HANDLE_VALUE);
  EXPECT_TRUE(ReadFails(plugin_, "k"));
  EXPECT_EQ(ReadAll(plugin_), std::nullopt);
  WriteCredential("old", "1");
  EXPECT_FALSE(DeleteAll(plugin_));
  EXPECT_FALSE(ContainsKey(plugin_, "old"));
  CloseHandle(file);
  EXPECT_EQ(Read(plugin_, "k"), "v");
}

TEST_F(EnhancedSecureStorageWindowsPluginTest, ReadAllReturnsUnusualKeys) {
  const std::string arabic = "\xD9\x85\xD9\x81\xD8\xAA\xD8\xA7\xD8\xAD";
  ASSERT_TRUE(Write(plugin_, arabic, "1"));
  ASSERT_TRUE(Write(plugin_, "a.secure.b", "2"));
  ASSERT_TRUE(Write(plugin_, "", "3"));
  EXPECT_EQ(Read(plugin_, arabic), "1");
  const EncodableMap expected = {
      {EncodableValue(arabic), EncodableValue("1")},
      {EncodableValue("a.secure.b"), EncodableValue("2")},
      {EncodableValue(""), EncodableValue("3")}};
  EXPECT_EQ(ReadAll(plugin_), expected);
}

TEST_F(EnhancedSecureStorageWindowsPluginTest, ReadAllSkipsOtherFiles) {
  ASSERT_TRUE(Write(plugin_, "k", "v"));
  for (const std::wstring& name :
       {std::wstring(L"x.secure"),
        std::wstring(L"a_long_name_that_belongs_to_the_application.secure"),
        kWidePrefix + L"\x0645.secure"}) {
    std::ofstream(FilePath(name)) << "x";
  }
  const EncodableMap expected = {{EncodableValue("k"), EncodableValue("v")}};
  EXPECT_EQ(ReadAll(plugin_), expected);
}

TEST_F(EnhancedSecureStorageWindowsPluginTest, CredentialsWithoutAnyFile) {
  const std::string key = "schl\xC3\xBCssel";
  WriteCredential("k", "1");
  WriteCredential(key, "2");
  EXPECT_EQ(Read(plugin_, "k"), "1");
  const EncodableMap expected = {{EncodableValue("k"), EncodableValue("1")},
                                 {EncodableValue(key), EncodableValue("2")}};
  EXPECT_EQ(ReadAll(plugin_), expected);

  EXPECT_TRUE(Delete(plugin_, key));
  EXPECT_FALSE(ContainsKey(plugin_, key));

  EXPECT_TRUE(DeleteAll(plugin_));
  EXPECT_FALSE(ContainsKey(plugin_, "k"));
}

// Dart asks for every key, also for one that can't be a file name.
TEST_F(EnhancedSecureStorageWindowsPluginTest, KeysThatCannotBeAFileName) {
  for (const std::string& key :
       {std::string("http://example.com?a=b"), std::string("a?b"),
        std::string("<|>"), std::string("a/b"), std::string(300, 'A')}) {
    EXPECT_FALSE(ReadFails(plugin_, key)) << key;
    EXPECT_EQ(Read(plugin_, key), std::nullopt) << key;
    EXPECT_FALSE(ContainsKey(plugin_, key)) << key;
    EXPECT_TRUE(Delete(plugin_, key)) << key;

    WriteCredential(key, "1");
    EXPECT_EQ(Read(plugin_, key), "1") << key;
    EXPECT_TRUE(Delete(plugin_, key)) << key;
    EXPECT_FALSE(ContainsKey(plugin_, key)) << key;
  }
}

TEST_F(EnhancedSecureStorageWindowsPluginTest, WrongArgumentTypeIsAnError) {
  EXPECT_FALSE(
      Invoke(plugin_, "read", {{EncodableValue("key"), EncodableValue(1)}}));
}

}  // namespace test
}  // namespace enhanced_secure_storage_windows

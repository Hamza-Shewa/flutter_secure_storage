#include "enhanced_secure_storage_windows_plugin.h"

// This must be included before many other Windows headers.
#include <windows.h>
#include <wincred.h>
#include <atlstr.h>
#include <ShlObj_core.h>
#include <sys/stat.h>
#include <errno.h>
#include <direct.h>
#include <bcrypt.h>

// For getPlatformVersion; remove unless needed for your plugin implementation.
#include <VersionHelpers.h>

#include <flutter/method_channel.h>
#include <flutter/plugin_registrar_windows.h>
#include <flutter/standard_method_codec.h>

#include <map>
#include <memory>
#include <sstream>
#include <iostream>
#include <fstream>
#include <string>
#include <vector>
#include <regex>
#include <exception>

#pragma comment(lib, "version.lib")
#pragma comment(lib, "bcrypt.lib")

namespace enhanced_secure_storage_windows
{

  // With _HAS_EXCEPTIONS=0, as Flutter sets it, std::runtime_error only points to its message and doesn't copy it.
  class StorageError : public std::exception
  {
   public:
    explicit StorageError(std::string message) : message_(std::move(message)) {}
    const char* what() const noexcept override { return message_.c_str(); }

   private:
    std::string message_;
  };

  const std::string ELEMENT_PREFERENCES_KEY_PREFIX = SECURE_STORAGE_KEY_PREFIX;
  const int ELEMENT_PREFERENCES_KEY_PREFIX_LENGTH = (sizeof SECURE_STORAGE_KEY_PREFIX) - 1;

  // this string is used to filter the credential storage so that only the values written
  // by this plugin shows up.
  const CA2W CREDENTIAL_FILTER((ELEMENT_PREFERENCES_KEY_PREFIX + '*').c_str());

  static inline void rtrim(std::wstring& s) {
      s.erase(std::find_if(s.rbegin(), s.rend(), [](wchar_t ch) {
          return !std::isspace(ch);
          }).base(), s.end());
  }

  static const std::wstring FILE_SUFFIX = L".secure";

  // Keys are UTF-8. Every byte becomes one character of the file name.
  static std::wstring KeyToFileName(const std::string& key) {
      return std::wstring(key.begin(), key.end()) + FILE_SUFFIX;
  }

  // Reverses KeyToFileName. Returns nothing for a file that isn't ours.
  static std::optional<std::string> FileNameToKey(const std::wstring& fileName) {
      if (fileName.length() < FILE_SUFFIX.length()) {
          return std::nullopt;
      }
      std::string key;
      for (size_t i = 0; i < fileName.length() - FILE_SUFFIX.length(); i++) {
          char c = static_cast<char>(fileName[i]);
          key.push_back(c);
      }
      if (KeyToFileName(key) != fileName || key.rfind(ELEMENT_PREFERENCES_KEY_PREFIX, 0) != 0) {
          return std::nullopt;
      }
      return key;
  }

  // Also true for a key that can't be a file name, such as a URL or a very long one.
  static bool IsFileNotFound(DWORD error) {
      return error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND || error == ERROR_INVALID_NAME ||
          error == ERROR_BAD_PATHNAME || error == ERROR_FILENAME_EXCED_RANGE;
  }

  static std::string CredentialValue(const CREDENTIALW* pcred) {
      const char* blob = (const char*)pcred->CredentialBlob;
      return blob == NULL ? std::string() : std::string(blob, strnlen(blob, pcred->CredentialBlobSize));
  }

  // static
  void EnhancedSecureStorageWindowsPlugin::RegisterWithRegistrar(
      flutter::PluginRegistrarWindows *registrar)
  {
    auto channel =
        std::make_unique<flutter::MethodChannel<flutter::EncodableValue>>(
            registrar->messenger(), "io.github.hamzashewa/enhanced_secure_storage",
            &flutter::StandardMethodCodec::GetInstance());

    auto plugin = std::make_unique<EnhancedSecureStorageWindowsPlugin>();

    channel->SetMethodCallHandler(
        [plugin_pointer = plugin.get()](const auto &call, auto result)
        {
          plugin_pointer->HandleMethodCall(call, std::move(result));
        });

    registrar->AddPlugin(std::move(plugin));
  }

  EnhancedSecureStorageWindowsPlugin::EnhancedSecureStorageWindowsPlugin() {}

  EnhancedSecureStorageWindowsPlugin::~EnhancedSecureStorageWindowsPlugin() {}

  std::optional<std::string> EnhancedSecureStorageWindowsPlugin::GetValueKey(const flutter::EncodableMap *args)
  {
    auto key = this->GetStringArg("key", args);
    if (key.has_value())
      return ELEMENT_PREFERENCES_KEY_PREFIX + key.value();
    return std::nullopt;
  }

  std::string EnhancedSecureStorageWindowsPlugin::RemoveKeyPrefix(const std::string& key)
  {
    return key.substr(ELEMENT_PREFERENCES_KEY_PREFIX_LENGTH);
  }

  std::optional<std::string> EnhancedSecureStorageWindowsPlugin::GetStringArg(
      const std::string &param,
      const flutter::EncodableMap *args)
  {
    auto p = args->find(param);
    if (p == args->end())
      return std::nullopt;
    auto value = std::get_if<std::string>(&p->second);
    if (value == nullptr)
      return std::nullopt;
    return *value;
  }

  std::string EnhancedSecureStorageWindowsPlugin::GetErrorString(const DWORD &error_code)
  {
    switch (error_code)
    {
    case ERROR_NO_SUCH_LOGON_SESSION:
      return "ERROR_NO_SUCH_LOGIN_SESSION";
    case ERROR_INVALID_FLAGS:
      return "ERROR_INVALID_FLAGS";
    case ERROR_BAD_USERNAME:
      return "ERROR_BAD_USERNAME";
    case SCARD_E_NO_READERS_AVAILABLE:
      return "SCARD_E_NO_READERS_AVAILABLE";
    case SCARD_E_NO_SMARTCARD:
      return "SCARD_E_NO_SMARTCARD";
    case SCARD_W_REMOVED_CARD:
      return "SCARD_W_REMOVED_CARD";
    case SCARD_W_WRONG_CHV:
      return "SCARD_W_WRONG_CHV";
    case ERROR_INVALID_PARAMETER:
      return "ERROR_INVALID_PARAMETER";
    default:
      return "UNKNOWN_ERROR";
    }
  }

  std::string EnhancedSecureStorageWindowsPlugin::NtStatusToString(const CHAR* operation, NTSTATUS status)
  {
      std::ostringstream oss;
      oss << operation << ", 0x" << std::hex << status;

      switch (status)
      {
      case 0xc0000000:
          oss << " (STATUS_SUCCESS)";
          break;
      case 0xC0000008:
          oss << " (STATUS_INVALID_HANDLE)";
          break;
      case 0xc000000d:
          oss << " (STATUS_INVALID_PARAMETER)";
          break;
      case 0xc00000bb:
          oss << " (STATUS_NOT_SUPPORTED)";
          break;
      case 0xC0000225:
          oss << " (STATUS_NOT_FOUND)";
          break;
      }
      return oss.str();
  }

  DWORD EnhancedSecureStorageWindowsPlugin::GetApplicationSupportPath(std::wstring &path)
  {
      std::wstring companyName;
      std::wstring productName;
      TCHAR nameBuffer[MAX_PATH + 1]{};
      char* infoBuffer = NULL;
      DWORD versionInfoSize;
      DWORD resVal;
      UINT queryLen = 0;
      LPVOID queryVal;
      LPWSTR knownFolder = NULL;
      std::wstring appdataPath;
      std::wostringstream stream;

      HRESULT hr = SHGetKnownFolderPath(FOLDERID_RoamingAppData,KF_FLAG_DEFAULT,NULL,&knownFolder);
      if (SUCCEEDED(hr)) {
          appdataPath = knownFolder;
      }
      CoTaskMemFree(knownFolder);
      if (FAILED(hr)) {
          return ERROR_PATH_NOT_FOUND;
      }

      resVal = GetModuleFileName(NULL,nameBuffer,MAX_PATH);
      if (resVal == 0) {
          return GetLastError();
      }

      versionInfoSize = GetFileVersionInfoSize(nameBuffer, NULL);
      if (versionInfoSize != 0) {
          infoBuffer = (char*) calloc(versionInfoSize,sizeof(char));
          if (infoBuffer == NULL) {
              return ERROR_OUTOFMEMORY;
          }
          if (GetFileVersionInfo(nameBuffer, 0, versionInfoSize, infoBuffer) == 0) {
              free(infoBuffer);
              infoBuffer = NULL;
          }
          else {

              if (VerQueryValue(infoBuffer, TEXT("\\StringFileInfo\\040904e4\\CompanyName"), &queryVal, &queryLen) != 0) {
                  companyName = SanitizeDirString(std::wstring((const TCHAR*)queryVal));
              }
              else if (VerQueryValue(infoBuffer, TEXT("\\StringFileInfo\\040904b0\\CompanyName"), &queryVal, &queryLen) != 0) {
                  companyName = SanitizeDirString(std::wstring((const TCHAR*)queryVal));
              }
              else {
                  companyName = L"placeholder_company";
              }
              if (VerQueryValue(infoBuffer, TEXT("\\StringFileInfo\\040904e4\\ProductName"), &queryVal, &queryLen) != 0) {
                  productName = SanitizeDirString(std::wstring((const TCHAR*)queryVal));
              }
              else if (VerQueryValue(infoBuffer, TEXT("\\StringFileInfo\\040904b0\\ProductName"), &queryVal, &queryLen) != 0) {
                  productName = SanitizeDirString(std::wstring((const TCHAR*)queryVal));
              }
              else {
                  productName = L"placeholder_product";
              }
              free(infoBuffer);
          }
          stream << appdataPath << "\\" << companyName << "\\" << productName;
          path = stream.str();
      }
      else {
          // No version info in the binary (e.g. unit test executables).
          // Fall back to placeholder names so the path is still valid.
          stream << appdataPath << "\\" << L"placeholder_company" << "\\" << L"placeholder_product";
          path = stream.str();
      }
      return ERROR_SUCCESS;

  }

  std::wstring EnhancedSecureStorageWindowsPlugin::SanitizeDirString(std::wstring string)
  {
      std::wstring illegalChars = L"\\/:?\"<>|";
      for (auto it = string.begin(); it < string.end(); ++it) {
          if (illegalChars.find(*it) != std::wstring::npos) {
              *it = L'_';
          }
      }
      rtrim(string);
      return string;
  }

  bool EnhancedSecureStorageWindowsPlugin::PathExists(const std::wstring& path)
  {
      struct _stat info;
      if (_wstat(path.c_str(), &info) != 0) {
          return false;
      }
      return (info.st_mode & _S_IFDIR) != 0;
  }

  bool EnhancedSecureStorageWindowsPlugin::MakePath(const std::wstring& path)
  {
      int ret = _wmkdir(path.c_str());
      if (ret == 0) {
          return true;
      }
      switch (errno) {
      case ENOENT:
        {
          size_t pos = path.find_last_of('/');
          if (pos == std::wstring::npos)
              pos = path.find_last_of('\\');
          if (pos == std::wstring::npos)
              return false;
          if (!MakePath(path.substr(0, pos)))
              return false; 
        }
        return 0 == _wmkdir(path.c_str());
      case EEXIST:
          return PathExists(path);
      default:
          return false;
      }
  }

  PBYTE EnhancedSecureStorageWindowsPlugin::GetEncryptionKey()
  {
      const size_t KEY_SIZE = 16;
      DWORD credError = 0;
      PBYTE AesKey;
      PCREDENTIALW pcred;
      CA2W target_name(("key_" + ELEMENT_PREFERENCES_KEY_PREFIX).c_str());

      AesKey = (PBYTE)HeapAlloc(GetProcessHeap(), 0, KEY_SIZE);
      if (NULL == AesKey) {
          return NULL;
      }

      bool ok = CredReadW(target_name.m_psz, CRED_TYPE_GENERIC, 0, &pcred);
      if (ok) {
          if (pcred->CredentialBlobSize != KEY_SIZE) {
              CredFree(pcred);
              CredDeleteW(target_name.m_psz, CRED_TYPE_GENERIC, 0);
              goto NewKey;
          }
          memcpy(AesKey, pcred->CredentialBlob, KEY_SIZE);
          CredFree(pcred);
          return AesKey;
      }
      credError = GetLastError();
      if (credError != ERROR_NOT_FOUND) {
          HeapFree(GetProcessHeap(), 0, AesKey);
          return NULL;
      }
  NewKey:
      if (BCryptGenRandom(NULL, AesKey, KEY_SIZE, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != ERROR_SUCCESS) {
          HeapFree(GetProcessHeap(), 0, AesKey);
          return NULL;
      }
      CREDENTIALW cred = { 0 };
      cred.Type = CRED_TYPE_GENERIC;
      cred.TargetName = target_name.m_psz;
      cred.CredentialBlobSize = KEY_SIZE;
      cred.CredentialBlob = AesKey;
      cred.Persist = CRED_PERSIST_LOCAL_MACHINE;

      ok = CredWriteW(&cred, 0);
      if (!ok) {
          std::cerr << "Failed to write encryption key" << std::endl;
          HeapFree(GetProcessHeap(), 0, AesKey);
          return NULL;
      }
      return AesKey;
  }

  void EnhancedSecureStorageWindowsPlugin::HandleMethodCall(
      const flutter::MethodCall<flutter::EncodableValue> &method_call,
      std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result)
  {
    auto method = method_call.method_name();
    const auto *args = std::get_if<flutter::EncodableMap>(method_call.arguments());
    std::wstring path;
    if (GetApplicationSupportPath(path) != ERROR_SUCCESS) {
        result->Error("Exception occurred", "GetApplicationSupportPath");
        return;
    }
    try
    {
      if (method == "write")
      {
        auto key = this->GetValueKey(args);
        auto val = this->GetStringArg("value", args);
        if (key.has_value())
        {
          if (val.has_value())
            this->Write(key.value(), val.value());
          else
            this->Delete(key.value());
          result->Success();
        }
        else
        {
          result->Error("Exception occurred", "write");
        }
      }
      else if (method == "read")
      {
        auto key = this->GetValueKey(args);
        if (key.has_value())
        {
          auto val = this->Read(key.value());
          if (val.has_value())
            result->Success(flutter::EncodableValue(val.value()));
          else
            result->Success();
        }
        else
        {
          result->Error("Exception occurred", "read");
        }
      }
      else if (method == "readAll")
      {
        auto creds = this->ReadAll();
        result->Success(flutter::EncodableValue(creds));
      }
      else if (method == "delete")
      {
        auto key = this->GetValueKey(args);
        if (key.has_value())
        {
          this->Delete(key.value());
          result->Success();
        }
        else
        {
          result->Error("Exception occurred", "delete");
        }
      }
      else if (method == "deleteAll")
      {
        this->DeleteAll();
        result->Success();
      }
      else if (method == "containsKey")
      {
        auto key = this->GetValueKey(args);
        if (key.has_value())
        {
          auto contains_key = this->ContainsKey(key.value());
          result->Success(flutter::EncodableValue(contains_key));
        }
        else
        {
          result->Error("Exception occurred", "containsKey");
        }
      }
      else
      {
        result->NotImplemented();
      }
    }
    catch (DWORD e)
    {
      auto str_code = this->GetErrorString(e);
      result->Error("Exception encountered: " + str_code, method);
    }
    catch (const std::exception &e)
    {
      result->Error("Exception encountered", method + ": " + e.what());
    }
    catch (...)
    {
      // With _HAS_EXCEPTIONS=0, as Flutter sets it, exceptions that the C++ runtime throws don't match std::exception.
      result->Error("Exception encountered", method);
    }
  }

  void EnhancedSecureStorageWindowsPlugin::Write(const std::string &key, const std::string &val)
  {
      //The recommended size for AES-GCM IV is 12 bytes
      const DWORD NONCE_SIZE = 12;
      const DWORD KEY_SIZE = 16;

      NTSTATUS status;
      BCRYPT_ALG_HANDLE algo = NULL;
      BCRYPT_KEY_HANDLE keyHandle = NULL;
      DWORD bytesWritten = 0,
          ciphertextSize = 0;
      PBYTE ciphertext = NULL,
          iv = (PBYTE)HeapAlloc(GetProcessHeap(), 0, NONCE_SIZE),
          encryptionKey = GetEncryptionKey();
      BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo{};
      BCRYPT_AUTH_TAG_LENGTHS_STRUCT authTagLengths{};
      std::basic_ofstream<BYTE> fs;
      std::wstring appSupportPath;
      std::string error;

      if (iv == NULL) {
          error = "IV HeapAlloc Failed";
          goto err;
      }
      if (encryptionKey == NULL) {
          error = "encryptionKey is NULL";
          goto err;
      }
      status = BCryptOpenAlgorithmProvider(&algo, BCRYPT_AES_ALGORITHM, NULL, 0);
      if (!BCRYPT_SUCCESS(status)) {
          error = NtStatusToString("BCryptOpenAlgorithmProvider", status);
          goto err;
      }
      status = BCryptSetProperty(algo, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_GCM, sizeof(BCRYPT_CHAIN_MODE_GCM), 0);
      if (!BCRYPT_SUCCESS(status)) {
          error = NtStatusToString("BCryptSetProperty", status);
          goto err;
      }
      status = BCryptGetProperty(algo, BCRYPT_AUTH_TAG_LENGTH, (PBYTE)&authTagLengths, sizeof(BCRYPT_AUTH_TAG_LENGTHS_STRUCT), &bytesWritten, 0);
      if (!BCRYPT_SUCCESS(status)) {
          error = NtStatusToString("BCryptGetProperty", status);
          goto err;
      }
      BCRYPT_INIT_AUTH_MODE_INFO(authInfo);
      authInfo.pbNonce = (PUCHAR)HeapAlloc(GetProcessHeap(), 0, NONCE_SIZE);
      if (authInfo.pbNonce == NULL) {
          error = "pbNonce HeapAlloc Failed";
          goto err;
      }
      authInfo.cbNonce = NONCE_SIZE;
      status = BCryptGenRandom(NULL, iv, authInfo.cbNonce, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
      if (!BCRYPT_SUCCESS(status)) {
          error = NtStatusToString("BCryptGenRandom", status);
          goto err;
      }
      //copy the original IV into the authInfo, we can't write the IV directly into the authInfo because it will change after calling BCryptEncrypt and we still need to write the IV to file
      memcpy(authInfo.pbNonce, iv, authInfo.cbNonce);
      //We do not use additional authenticated data
      authInfo.pbAuthData = NULL;
      authInfo.cbAuthData = 0;
      //Make space for the authentication tag
      authInfo.pbTag = (PUCHAR)HeapAlloc(GetProcessHeap(), 0, authTagLengths.dwMaxLength);
      if (authInfo.pbTag == NULL) {
          error = "pbTag HeapAlloc Failed";
          goto err;
      }
      authInfo.cbTag = authTagLengths.dwMaxLength;
      status = BCryptGenerateSymmetricKey(algo, &keyHandle, NULL, 0, encryptionKey, KEY_SIZE, 0);
      if (!BCRYPT_SUCCESS(status)) {
          error = NtStatusToString("BCryptGenerateSymmetricKey", status);
          goto err;
      }
      //First call to BCryptEncrypt to get size of ciphertext
      status = BCryptEncrypt(keyHandle, (PUCHAR)val.c_str(), (ULONG)val.length() + 1, (PVOID)&authInfo, NULL, 0, NULL, 0, &bytesWritten, 0);
      if (!BCRYPT_SUCCESS(status)) {
          error = NtStatusToString("BCryptEncrypt1", status);
          goto err;
      }
      ciphertextSize = bytesWritten;
      ciphertext = (PBYTE)HeapAlloc(GetProcessHeap(), 0, ciphertextSize);
      if (ciphertext == NULL) {
          error = "CipherText HeapAlloc failed";
          goto err;
      }
      //Actual encryption
      status = BCryptEncrypt(keyHandle, (PUCHAR)val.c_str(), (ULONG)val.length() + 1, (PVOID)&authInfo, NULL, 0, ciphertext, ciphertextSize, &bytesWritten, 0);
      if (!BCRYPT_SUCCESS(status)) {
          error = NtStatusToString("BCryptEncrypt2", status);
          goto err;
      }
      GetApplicationSupportPath(appSupportPath);
      if (!PathExists(appSupportPath)) {
          MakePath(appSupportPath);
      }
      fs = std::basic_ofstream<BYTE>(appSupportPath + L"\\" + KeyToFileName(key), std::ios::binary | std::ios::trunc);
      if (!fs) {
          error = "Failed to open output stream";
          goto err;
      }
      fs.write(iv, NONCE_SIZE);
      fs.write(authInfo.pbTag, authInfo.cbTag);
      fs.write(ciphertext, ciphertextSize);
      fs.close();
      if (!fs) {
          error = "Failed to write file";
          goto err;
      }
      BCryptDestroyKey(keyHandle);
      BCryptCloseAlgorithmProvider(algo, 0);
      HeapFree(GetProcessHeap(), 0, iv);
      HeapFree(GetProcessHeap(), 0, encryptionKey);
      HeapFree(GetProcessHeap(), 0, authInfo.pbNonce);
      HeapFree(GetProcessHeap(), 0, authInfo.pbTag);
      HeapFree(GetProcessHeap(), 0, ciphertext);
      return;
  err:
      if (keyHandle) {
          BCryptDestroyKey(keyHandle);
      }
      if (algo) {
          BCryptCloseAlgorithmProvider(algo, 0);
      }
      if (iv) {
          HeapFree(GetProcessHeap(), 0, iv);
      }
      if (encryptionKey) {
          HeapFree(GetProcessHeap(), 0, encryptionKey);
      }
      if (authInfo.pbNonce) {
          HeapFree(GetProcessHeap(), 0, authInfo.pbNonce);
      }
      if (authInfo.pbTag) {
          HeapFree(GetProcessHeap(), 0, authInfo.pbTag);
      }
      if (ciphertext) {
          HeapFree(GetProcessHeap(), 0, ciphertext);
      }
      throw StorageError(error);
  }

  std::optional<std::string> EnhancedSecureStorageWindowsPlugin::Read(const std::string &key)
  {
      const DWORD NONCE_SIZE = 12;
      const DWORD KEY_SIZE = 16;

      NTSTATUS status;
      BCRYPT_ALG_HANDLE algo = NULL;
      BCRYPT_KEY_HANDLE keyHandle = NULL;
      BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo{};
      BCRYPT_AUTH_TAG_LENGTHS_STRUCT authTagLengths{};

      PBYTE encryptionKey = NULL,
          ciphertext = NULL,
          fileBuffer = NULL,
          plaintext = NULL;
      DWORD plaintextSize = 0,
          bytesWritten = 0,
          ciphertextSize = 0;
      std::wstring appSupportPath;
      std::basic_ifstream<BYTE> fs;
      std::streampos fileSize;
      std::optional<std::string> returnVal = std::nullopt;
      std::string error;

      GetApplicationSupportPath(appSupportPath);
      if (!PathExists(appSupportPath)) {
          MakePath(appSupportPath);
      }
      //Read full file into a buffer
      fs = std::basic_ifstream<BYTE>(appSupportPath + L"\\" + KeyToFileName(key), std::ios::binary);
      if (!fs.good()) {
          if (GetFileAttributes((appSupportPath + L"\\" + KeyToFileName(key)).c_str()) != INVALID_FILE_ATTRIBUTES) {
              error = "Failed to open input stream";
              goto cleanup;
          }
          DWORD fileError = GetLastError();
          if (!IsFileNotFound(fileError)) {
              throw fileError;
          }
          //Backwards comp.
          PCREDENTIALW pcred;
          CA2W target_name(key.c_str());
          bool ok = CredReadW(target_name.m_psz, CRED_TYPE_GENERIC, 0, &pcred);
          if (ok)
          {
              returnVal = CredentialValue(pcred);
              CredFree(pcred);
          }
          else
          {
              DWORD credError = GetLastError();
              if (credError != ERROR_NOT_FOUND) {
                  throw credError;
              }
          }
          goto cleanup;
      }
      fs.unsetf(std::ios::skipws);
      fs.seekg(0, std::ios::end);
      fileSize = fs.tellg();
      fs.seekg(0, std::ios::beg);
      fileBuffer = (PBYTE)HeapAlloc(GetProcessHeap(), 0, fileSize);
      if (NULL == fileBuffer) {
          error = "fileBuffer HeapAlloc failed";
          goto cleanup;
      }
      fs.read(fileBuffer, fileSize);
      if (!fs) {
          error = "Failed to read file";
          goto cleanup;
      }
      fs.close();

      encryptionKey = GetEncryptionKey();
      if (encryptionKey == NULL) {
          error = "encryptionKey is NULL";
          goto cleanup;
      }

      status = BCryptOpenAlgorithmProvider(&algo, BCRYPT_AES_ALGORITHM, NULL, 0);
      if (!BCRYPT_SUCCESS(status)) {
          error = NtStatusToString("BCryptOpenAlgorithmProvider", status);
          goto cleanup;
      }
      status = BCryptSetProperty(algo, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_GCM, sizeof(BCRYPT_CHAIN_MODE_GCM), 0);
      if (!BCRYPT_SUCCESS(status)) {
          error = NtStatusToString("BCryptOpenAlgorithmProvider", status);
          goto cleanup;
      }
      status = BCryptGetProperty(algo, BCRYPT_AUTH_TAG_LENGTH, (PBYTE)&authTagLengths, sizeof(BCRYPT_AUTH_TAG_LENGTHS_STRUCT), &bytesWritten, 0);
      if (!BCRYPT_SUCCESS(status)) {
          error = NtStatusToString("BCryptGetProperty", status);
          goto cleanup;
      }

      BCRYPT_INIT_AUTH_MODE_INFO(authInfo);
      authInfo.pbNonce = (PUCHAR)HeapAlloc(GetProcessHeap(), 0, NONCE_SIZE);
      if (authInfo.pbNonce == NULL) {
          error = "pbNonce HeapAlloc Failed";
          goto cleanup;
      }
      authInfo.cbNonce = NONCE_SIZE;
      //Check if file is at least long enough for iv and authentication tag
      if (fileSize <= static_cast<long long>(NONCE_SIZE) + authTagLengths.dwMaxLength) {
          error = "File is too small";
          goto cleanup;
      }
      authInfo.pbTag = (PUCHAR)HeapAlloc(GetProcessHeap(), 0, authTagLengths.dwMaxLength);
      if (authInfo.pbTag == NULL) {
          error = "pbTag HeapAlloc Failed";
          goto cleanup;
      }
      ciphertextSize = (DWORD)fileSize - NONCE_SIZE - authTagLengths.dwMaxLength;
      ciphertext = (PBYTE)HeapAlloc(GetProcessHeap(), 0, ciphertextSize);
      if (ciphertext == NULL) {
          error = "ciphertext HeapAlloc failed";
          goto cleanup;
      }
      //Copy different parts needed for decryption from filebuffer
#pragma warning(push)
#pragma warning(disable:6385)
      memcpy(authInfo.pbNonce, fileBuffer, NONCE_SIZE);
#pragma warning(pop)
      memcpy(authInfo.pbTag, &fileBuffer[NONCE_SIZE], authTagLengths.dwMaxLength);
      memcpy(ciphertext, &fileBuffer[NONCE_SIZE + authTagLengths.dwMaxLength], ciphertextSize);
      authInfo.cbTag = authTagLengths.dwMaxLength;

      status = BCryptGenerateSymmetricKey(algo, &keyHandle, NULL, 0, encryptionKey, KEY_SIZE, 0);
      if (!BCRYPT_SUCCESS(status)) {
          error = NtStatusToString("BCryptGenerateSymmetricKey", status);
          goto cleanup;
      }
      //First call is to determine size of plaintext
      status = BCryptDecrypt(keyHandle, ciphertext, ciphertextSize, (PVOID)&authInfo, NULL, 0, NULL, 0, &bytesWritten, 0);
      if (!BCRYPT_SUCCESS(status)) {
          error = NtStatusToString("BCryptDecrypt1", status);
          goto cleanup;
      }
      plaintextSize = bytesWritten;
      plaintext = (PBYTE)HeapAlloc(GetProcessHeap(), 0, plaintextSize);
      if (NULL == plaintext) {
          error = "plaintext HeapAlloc failed";
          goto cleanup;
      }
      //Actuual decryption
      status = BCryptDecrypt(keyHandle, ciphertext, ciphertextSize, (PVOID)&authInfo, NULL, 0, plaintext, plaintextSize, &bytesWritten, 0);
      if (!BCRYPT_SUCCESS(status)) {
          error = NtStatusToString("BCryptDecrypt2", status);
          goto cleanup;
      }
      returnVal = std::string((char*)plaintext, strnlen((char*)plaintext, bytesWritten));
  cleanup:
      if (keyHandle) {
          BCryptDestroyKey(keyHandle);
      }
      if (algo) {
          BCryptCloseAlgorithmProvider(algo, 0);
      }
      if (encryptionKey) {
          HeapFree(GetProcessHeap(), 0, encryptionKey);
      }
      if (ciphertext) {
          HeapFree(GetProcessHeap(), 0, ciphertext);
      }
      if (plaintext) {
          HeapFree(GetProcessHeap(), 0, plaintext);
      }
      if (fileBuffer) {
          HeapFree(GetProcessHeap(), 0, fileBuffer);
      }
      if (authInfo.pbNonce) {
          HeapFree(GetProcessHeap(), 0, authInfo.pbNonce);
      }
      if (authInfo.pbTag) {
          HeapFree(GetProcessHeap(), 0, authInfo.pbTag);
      }
      if (!error.empty()) {
          throw StorageError(error);
      }
      return returnVal;
  }

  flutter::EncodableMap EnhancedSecureStorageWindowsPlugin::ReadAll()
  {
      WIN32_FIND_DATA searchRes;
      HANDLE hFile;
      std::wstring appSupportPath;

      GetApplicationSupportPath(appSupportPath);
      if (!PathExists(appSupportPath)) {
          MakePath(appSupportPath);
      }
      //List the files first, so that an error while reading one can't leak the handle
      std::vector<std::string> keys;
      hFile = FindFirstFile((appSupportPath + L"\\*" + FILE_SUFFIX).c_str(), &searchRes);
      DWORD error = GetLastError();
      if (hFile != INVALID_HANDLE_VALUE) {
          do {
              auto key = FileNameToKey(searchRes.cFileName);
              if (key.has_value()) {
                  keys.push_back(key.value());
              }
          } while (FindNextFile(hFile, &searchRes) != 0);
          error = GetLastError();
          FindClose(hFile);
      }
      if (error != ERROR_NO_MORE_FILES && !IsFileNotFound(error)) {
          throw error;
      }

      flutter::EncodableMap creds;

      for (const auto& key : keys) {
          std::optional<std::string> val = this->Read(key);
          if (val.has_value()) {
              creds[this->RemoveKeyPrefix(key)] = val.value();
          }
      }

    //Backwards comp.
    PCREDENTIALW* pcreds;
    DWORD cred_count = 0;

    bool ok = CredEnumerateW(CREDENTIAL_FILTER.m_psz, 0, &cred_count, &pcreds);
    if (!ok)
    {
        error = GetLastError();
        if (error == ERROR_NOT_FOUND)
            return creds;
        throw error;
    }
    for (DWORD i = 0; i < cred_count; i++)
    {
      auto pcred = pcreds[i];
      std::string target_name(CW2A(pcred->TargetName));
      if (target_name.rfind(ELEMENT_PREFERENCES_KEY_PREFIX, 0) != 0) {
          continue;
      }
      auto key = this->RemoveKeyPrefix(target_name);
      //If the key exists then data was already read from a file, which implies that the data read from the credential system is outdated
      if (creds.find(key) == creds.end()) {
          creds[key] = CredentialValue(pcred);
      }
    }

    CredFree(pcreds);

    return creds;
  }

  void EnhancedSecureStorageWindowsPlugin::Delete(const std::string &key)
  {
      std::wstring appSupportPath;
      GetApplicationSupportPath(appSupportPath);
      BOOL ok = DeleteFile((appSupportPath + L"\\" + KeyToFileName(key)).c_str());
      if (!ok) {
          DWORD error = GetLastError();
          if (!IsFileNotFound(error)) {
              throw error;
          }
      }

    //Backwards comp.
    //The same conversion as in Read, or a key with other than ASCII characters is not found.
    CA2W target_name(key.c_str());
    ok = CredDeleteW(target_name.m_psz, CRED_TYPE_GENERIC, 0);
    if (!ok)
    {
      auto error = GetLastError();

      // Silently ignore if we try to delete a key that doesn't exist
      if (error == ERROR_NOT_FOUND)
        return;

      throw error;
    }
  }

  void EnhancedSecureStorageWindowsPlugin::DeleteAll()
  {

      WIN32_FIND_DATA searchRes;
      HANDLE hFile;
      std::wstring appSupportPath;

      GetApplicationSupportPath(appSupportPath);
      if (!PathExists(appSupportPath)) {
          MakePath(appSupportPath);
      }
      //Delete as much as possible, then report the first error.
      DWORD firstError = ERROR_SUCCESS;
      hFile = FindFirstFile((appSupportPath + L"\\*" + FILE_SUFFIX).c_str(), &searchRes);
      DWORD error = GetLastError();
      if (hFile != INVALID_HANDLE_VALUE) {
          do {
              std::wstring fileName(searchRes.cFileName);
              if (!DeleteFile((appSupportPath + L"\\" + fileName).c_str())) {
                  error = GetLastError();
                  if (error != ERROR_FILE_NOT_FOUND && firstError == ERROR_SUCCESS) {
                      firstError = error;
                  }
              }
          } while (FindNextFile(hFile, &searchRes) != 0);
          error = GetLastError();
          FindClose(hFile);
      }
      if (error != ERROR_NO_MORE_FILES && !IsFileNotFound(error) && firstError == ERROR_SUCCESS) {
          firstError = error;
      }

    //Backwards comp.
    PCREDENTIALW* pcreds;
    DWORD cred_count = 0;
    
    bool read_ok = CredEnumerateW(CREDENTIAL_FILTER.m_psz, 0, &cred_count, &pcreds);
    if (read_ok)
    {
      for (DWORD i = 0; i < cred_count; i++)
      {
        if (!CredDeleteW(pcreds[i]->TargetName, CRED_TYPE_GENERIC, 0))
        {
          error = GetLastError();
          if (error != ERROR_NOT_FOUND && firstError == ERROR_SUCCESS)
            firstError = error;
        }
      }
      CredFree(pcreds);
    }
    else
    {
      error = GetLastError();
      // ERROR_NOT_FOUND: no credentials to delete
      if (error != ERROR_NOT_FOUND && firstError == ERROR_SUCCESS)
        firstError = error;
    }

    if (firstError != ERROR_SUCCESS)
      throw firstError;
  }

  bool EnhancedSecureStorageWindowsPlugin::ContainsKey(const std::string &key)
  {
      std::wstring appSupportPath;
      GetApplicationSupportPath(appSupportPath);
      if (INVALID_FILE_ATTRIBUTES == GetFileAttributes((appSupportPath + L"\\" + KeyToFileName(key)).c_str())) {
          //Backwards comp.
          PCREDENTIALW pcred;
          CA2W target_name(key.c_str());

          bool ok = CredReadW(target_name.m_psz, CRED_TYPE_GENERIC, 0, &pcred);
          if (ok) {
              CredFree(pcred);
              return true;
          }

          auto error = GetLastError();
          if (error == ERROR_NOT_FOUND)
              return false;
          throw error;
      }
      return true;
  }
}  // namespace enhanced_secure_storage_windows

extern "C" __declspec(dllexport) void EnhancedSecureStorageWindowsPluginRegisterWithRegistrar(
    FlutterDesktopPluginRegistrarRef registrar)
{
  enhanced_secure_storage_windows::EnhancedSecureStorageWindowsPlugin::
      RegisterWithRegistrar(
          flutter::PluginRegistrarManager::GetInstance()
              ->GetRegistrar<flutter::PluginRegistrarWindows>(registrar));
}

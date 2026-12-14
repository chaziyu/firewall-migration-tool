#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "verification.h"

#include "../app_context.h"
#include "../utilities/encoding.h"

#include <windows.h>
#include <bcrypt.h>
#include <softpub.h>
#include <wincrypt.h>
#include <wintrust.h>

#include <algorithm>
#include <cctype>
#include <vector>

namespace fwmigrate::launcher {

bool VerifyFileSha256(const fs::path& path, const std::string& expected) {
    if (expected.size() != 64 || !std::all_of(expected.begin(), expected.end(), [](unsigned char c) { return std::isxdigit(c) != 0; })) return false;
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    DWORD objectLength = 0, hashLength = 0, copied = 0;
    bool ok = BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0 &&
        BCryptGetProperty(algorithm, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objectLength), sizeof(objectLength), &copied, 0) == 0 &&
        BCryptGetProperty(algorithm, BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&hashLength), sizeof(hashLength), &copied, 0) == 0;
    std::vector<BYTE> object(objectLength), digest(hashLength), buffer(1024 * 1024);
    if (ok) ok = BCryptCreateHash(algorithm, &hash, object.data(), objectLength, nullptr, 0, 0) == 0;
    DWORD count = 0;
    while (ok) {
        if (!ReadFile(file, buffer.data(), static_cast<DWORD>(buffer.size()), &count, nullptr)) { ok = false; break; }
        if (!count) break;
        ok = BCryptHashData(hash, buffer.data(), count, 0) == 0;
    }
    if (ok) ok = BCryptFinishHash(hash, digest.data(), hashLength, 0) == 0;
    if (hash) BCryptDestroyHash(hash);
    if (algorithm) BCryptCloseAlgorithmProvider(algorithm, 0);
    CloseHandle(file);
    static constexpr char hex[] = "0123456789abcdef";
    std::string actual;
    for (BYTE byte : digest) { actual.push_back(hex[byte >> 4]); actual.push_back(hex[byte & 15]); }
    return ok && _stricmp(actual.c_str(), expected.c_str()) == 0;
}

bool VerifyAuthenticode(const fs::path& file) {
    std::wstring expectedThumbprint = Utf8ToWide(FWMIGRATE_STRINGIFY(FWMIGRATE_TRUSTED_PUBLISHER_SHA1));
    wchar_t configuredThumbprint[128] = {};
    constexpr DWORD configuredThumbprintCapacity = static_cast<DWORD>(sizeof(configuredThumbprint) / sizeof(configuredThumbprint[0]));
    DWORD length = GetEnvironmentVariableW(L"FWMIGRATE_TRUSTED_PUBLISHER_SHA1", configuredThumbprint, configuredThumbprintCapacity);
    if (length >= configuredThumbprintCapacity) return false;
    if (length) expectedThumbprint.assign(configuredThumbprint, length);
    if (expectedThumbprint == L"0" || expectedThumbprint.empty()) return true;
    if (expectedThumbprint.size() != 40 || !std::all_of(expectedThumbprint.begin(), expectedThumbprint.end(), [](wchar_t c) {
        return (c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f') || (c >= L'A' && c <= L'F');
    })) return false;
    WINTRUST_FILE_INFO fileInfo{};
    fileInfo.cbStruct = sizeof(fileInfo);
    fileInfo.pcwszFilePath = file.c_str();
    WINTRUST_DATA trust{};
    trust.cbStruct = sizeof(trust);
    trust.dwUIChoice = WTD_UI_NONE;
    trust.fdwRevocationChecks = WTD_REVOKE_NONE;
    trust.dwUnionChoice = WTD_CHOICE_FILE;
    trust.pFile = &fileInfo;
    trust.dwStateAction = WTD_STATEACTION_VERIFY;
    trust.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;
    GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    LONG status = WinVerifyTrust(nullptr, &policy, &trust);
    trust.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &policy, &trust);
    if (status != ERROR_SUCCESS) return false;

    WINTRUST_DATA verify{};
    verify.cbStruct = sizeof(verify);
    verify.dwUIChoice = WTD_UI_NONE;
    verify.fdwRevocationChecks = WTD_REVOKE_NONE;
    verify.dwUnionChoice = WTD_CHOICE_FILE;
    verify.pFile = &fileInfo;
    verify.dwStateAction = WTD_STATEACTION_VERIFY;
    const LONG pinnedStatus = WinVerifyTrust(nullptr, &policy, &verify);
    if (pinnedStatus != ERROR_SUCCESS) {
        verify.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(nullptr, &policy, &verify);
        return false;
    }
    CRYPT_PROVIDER_DATA* provider = WTHelperProvDataFromStateData(verify.hWVTStateData);
    CRYPT_PROVIDER_SGNR* signer = provider ? WTHelperGetProvSignerFromChain(provider, 0, FALSE, 0) : nullptr;
    CRYPT_PROVIDER_CERT* certificate = signer ? WTHelperGetProvCertFromChain(signer, 0) : nullptr;
    BYTE thumbprint[20] = {};
    DWORD thumbprintSize = sizeof(thumbprint);
    bool matches = certificate && CertGetCertificateContextProperty(certificate->pCert, CERT_SHA1_HASH_PROP_ID,
        thumbprint, &thumbprintSize) && thumbprintSize == sizeof(thumbprint);
    std::wstring actual;
    static constexpr wchar_t hex[] = L"0123456789ABCDEF";
    if (matches) for (BYTE byte : thumbprint) { actual += hex[byte >> 4]; actual += hex[byte & 15]; }
    matches = matches && _wcsicmp(actual.c_str(), expectedThumbprint.c_str()) == 0;
    verify.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &policy, &verify);
    return matches;
}

}  // namespace fwmigrate::launcher

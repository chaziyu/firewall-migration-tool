#include "transaction.h"

#include <bcrypt.h>
#include <softpub.h>
#include <wincrypt.h>
#include <wintrust.h>

#include <algorithm>
#include <cctype>
#include <cstring>
#include <fstream>
#include <regex>
#include <sstream>
#include <vector>

namespace fwmigrate::updater {

std::wstring ArgValue(int argc, wchar_t** argv, const wchar_t* key) {
    for (int i = 1; i + 1 < argc; ++i) if (_wcsicmp(argv[i], key) == 0) return argv[i + 1];
    return {};
}

bool HasArgument(int argc, wchar_t** argv, const wchar_t* key) {
    for (int i = 1; i < argc; ++i) if (_wcsicmp(argv[i], key) == 0) return true;
    return false;
}

std::string ReadText(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    std::ostringstream out;
    out << in.rdbuf();
    return in ? out.str() : std::string{};
}

bool ValidAttempt(const std::wstring& id) {
    return id.size() == 32 && std::all_of(id.begin(), id.end(), [](wchar_t c) {
        return (c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f');
    });
}

std::wstring JsonString(const std::string& json, const char* name) {
    const std::regex field(std::string("\\\"") + name + "\\\"\\s*:\\s*\\\"([^\\\"]*)\\\"");
    std::smatch match;
    return std::regex_search(json, match, field) ? std::wstring(match[1].first, match[1].second) : std::wstring{};
}

std::string AsciiFromWide(const std::wstring& value) {
    std::string result;
    result.reserve(value.size());
    for (wchar_t ch : value) {
        if (ch < 0 || ch > 0x7f) return {};
        result.push_back(static_cast<char>(ch));
    }
    return result;
}

void RecordUpdaterDiagnosticEvent(const std::string& state, const std::string& stage) {
    auto safeToken = [](const std::string& value) {
        return !value.empty() && value.size() <= 64 && std::all_of(value.begin(), value.end(), [](unsigned char c) {
            return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
        });
    };
    if (!safeToken(state) || !safeToken(stage)) return;
    wchar_t local[MAX_PATH] = {};
    const DWORD length = GetEnvironmentVariableW(L"LOCALAPPDATA", local, MAX_PATH);
    if (!length || length >= MAX_PATH) return;
    const fs::path dir = fs::path(local) / kAppDataFolder / L"logs";
    const fs::path logPath = dir / L"desktop-events.jsonl";
    std::error_code ec;
    fs::create_directories(dir, ec);
    if (ec) return;
    constexpr uintmax_t kMaxBytes = 256 * 1024;
    const uintmax_t currentSize = fs::file_size(logPath, ec);
    if (!ec && currentSize >= kMaxBytes) {
        fs::remove(dir / L"desktop-events.2.jsonl", ec);
        ec.clear();
        fs::rename(dir / L"desktop-events.1.jsonl", dir / L"desktop-events.2.jsonl", ec);
        ec.clear();
        fs::rename(logPath, dir / L"desktop-events.1.jsonl", ec);
        if (ec) return;
    }
    static const ULONGLONG started = GetTickCount64();
    std::ofstream log(logPath, std::ios::binary | std::ios::app);
    if (log) {
        log << "{\"elapsed_ms\":" << (GetTickCount64() - started) << ",\"process\":\"updater\",\"state\":\""
            << state << "\",\"stage\":\"" << stage << "\"}\n";
    }
}

bool WriteTransactionState(const std::wstring& state, DWORD setupExitCode) {
    const std::string attemptId = AsciiFromWide(g_state.attempt_id);
    const std::string targetVersion = AsciiFromWide(g_state.target_version);
    const std::string stateAscii = AsciiFromWide(state);
    const std::string stageAscii = AsciiFromWide(g_state.update_stage);
    if (attemptId.empty() || targetVersion.empty() || stateAscii.empty() || stageAscii.empty()) return false;
    const fs::path root(g_state.attempt_dir);
    const fs::path tempPath = root / L"transaction.json.tmp";
    const fs::path statePath = root / L"transaction.json";
    const std::string body = "{\"schema_version\":1,\"attempt_id\":\"" +
        attemptId + "\",\"target_version\":\"" + targetVersion + "\",\"state\":\"" +
        stateAscii + "\",\"failure_stage\":\"" + stageAscii + "\",\"setup_exit_code\":" +
        std::to_string(setupExitCode) + "}\n";
    HANDLE file = CreateFileW(tempPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    const bool ok = WriteFile(file, body.data(), static_cast<DWORD>(body.size()), &written, nullptr) &&
        written == body.size() && FlushFileBuffers(file);
    CloseHandle(file);
    if (!ok) {
        DeleteFileW(tempPath.c_str());
        RecordUpdaterDiagnosticEvent("transaction_write_failed", stageAscii);
        return false;
    }
    // The launcher/acceptance monitor may briefly hold transaction.json open
    // without FILE_SHARE_DELETE. Keep the flushed temporary file and retry the
    // atomic rename rather than treating a transient reader as an update failure.
    bool replaced = false;
    for (unsigned attempt = 0; attempt < 40; ++attempt) {
        if (MoveFileExW(tempPath.c_str(), statePath.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            replaced = true;
            break;
        }
        const DWORD error = GetLastError();
        if (error != ERROR_SHARING_VIOLATION && error != ERROR_LOCK_VIOLATION &&
            error != ERROR_ACCESS_DENIED) break;
        if (attempt == 0) RecordUpdaterDiagnosticEvent("transaction_replace_retry", stageAscii);
        if (attempt + 1 < 40) Sleep(50);
    }
    if (!replaced) {
        DeleteFileW(tempPath.c_str());
        RecordUpdaterDiagnosticEvent("transaction_replace_failed", stageAscii);
        return false;
    }
    RecordUpdaterDiagnosticEvent(stateAscii, stageAscii);
    return true;
}

bool VerifyDigest(const fs::path& file, const std::wstring& expected) {
    HANDLE h = CreateFileW(file.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    DWORD object_len = 0, got = 0, hash_len = 0;
    bool ok = BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0 &&
        BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&object_len), sizeof(object_len), &got, 0) == 0 &&
        BCryptGetProperty(alg, BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&hash_len), sizeof(hash_len), &got, 0) == 0;
    std::string object(object_len, '\0'), digest(hash_len, '\0');
    if (ok) ok = BCryptCreateHash(alg, &hash, reinterpret_cast<PUCHAR>(object.data()), object_len, nullptr, 0, 0) == 0;
    std::vector<char> buffer(1024 * 1024);
    DWORD read = 0;
    while (ok) {
        if (!ReadFile(h, buffer.data(), static_cast<DWORD>(buffer.size()), &read, nullptr)) { ok = false; break; }
        if (!read) break;
        ok = BCryptHashData(hash, reinterpret_cast<PUCHAR>(buffer.data()), read, 0) == 0;
    }
    if (ok) ok = BCryptFinishHash(hash, reinterpret_cast<PUCHAR>(digest.data()), hash_len, 0) == 0;
    if (hash) BCryptDestroyHash(hash);
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    CloseHandle(h);
    static constexpr wchar_t hex[] = L"0123456789abcdef";
    std::wstring actual;
    for (unsigned char c : digest) { actual += hex[c >> 4]; actual += hex[c & 15]; }
    return ok && _wcsicmp(actual.c_str(), expected.c_str()) == 0;
}

std::string ManifestDigest(const std::string& manifest, const std::string& filename) {
    std::istringstream input(manifest);
    std::string line;
    while (std::getline(input, line)) {
        if (line.size() >= 3 && static_cast<unsigned char>(line[0]) == 0xEF &&
            static_cast<unsigned char>(line[1]) == 0xBB && static_cast<unsigned char>(line[2]) == 0xBF) line.erase(0, 3);
        std::istringstream fields(line);
        std::string digest, name;
        if (!(fields >> digest >> name)) continue;
        if (!name.empty() && name[0] == '*') name.erase(0, 1);
        if (name != filename || digest.size() != 64 ||
            !std::all_of(digest.begin(), digest.end(), [](unsigned char c) { return std::isxdigit(c) != 0; })) continue;
        return digest;
    }
    return {};
}

bool VerifyTrustedAuthenticode(const fs::path& file) {
    std::wstring expected(FWMIGRATE_STRINGIFY(FWMIGRATE_TRUSTED_PUBLISHER_SHA1),
        FWMIGRATE_STRINGIFY(FWMIGRATE_TRUSTED_PUBLISHER_SHA1) + strlen(FWMIGRATE_STRINGIFY(FWMIGRATE_TRUSTED_PUBLISHER_SHA1)));
    wchar_t configured[128] = {};
    DWORD length = GetEnvironmentVariableW(L"FWMIGRATE_TRUSTED_PUBLISHER_SHA1", configured, _countof(configured));
    if (length) {
        if (length >= _countof(configured)) return false;
        expected.assign(configured, length);
    }
    if (expected == L"0" || expected.empty()) return true;
    if (expected.size() != 40 || !std::all_of(expected.begin(), expected.end(), [](wchar_t c) {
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
    if (status != ERROR_SUCCESS) {
        trust.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(nullptr, &policy, &trust);
        return false;
    }
    CRYPT_PROVIDER_DATA* provider = WTHelperProvDataFromStateData(trust.hWVTStateData);
    CRYPT_PROVIDER_SGNR* signer = provider ? WTHelperGetProvSignerFromChain(provider, 0, FALSE, 0) : nullptr;
    CRYPT_PROVIDER_CERT* certificate = signer ? WTHelperGetProvCertFromChain(signer, 0) : nullptr;
    BYTE thumbprint[20] = {};
    DWORD thumbprintSize = sizeof(thumbprint);
    bool ok = certificate && CertGetCertificateContextProperty(certificate->pCert, CERT_SHA1_HASH_PROP_ID,
        thumbprint, &thumbprintSize) && thumbprintSize == sizeof(thumbprint);
    trust.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &policy, &trust);

    static constexpr wchar_t hex[] = L"0123456789ABCDEF";
    std::wstring actual;
    if (ok) for (BYTE byte : thumbprint) { actual += hex[byte >> 4]; actual += hex[byte & 15]; }
    return ok && _wcsicmp(actual.c_str(), expected.c_str()) == 0;
}

}  // namespace fwmigrate::updater

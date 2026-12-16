#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "encoding.h"

#include <windows.h>
#include <bcrypt.h>
#include <wincrypt.h>

#include <cctype>
#include <cwctype>

namespace fwmigrate::launcher {

std::wstring Utf8ToWide(const std::string& utf8) {
    if (utf8.empty()) return {};
    int needed = MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
    if (needed <= 0) return {};
    std::wstring wide(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), wide.data(), needed);
    return wide;
}

std::string WideToUtf8(const std::wstring& wide) {
    if (wide.empty()) return {};
    int needed = WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return {};
    std::string utf8(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), utf8.data(), needed, nullptr, nullptr);
    return utf8;
}

std::wstring ToLowerWide(std::wstring s) {
    for (wchar_t& ch : s) {
        ch = static_cast<wchar_t>(towlower(ch));
    }
    return s;
}

std::string ToLowerAscii(std::string s) {
    for (char& ch : s) {
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    }
    return s;
}

std::string TrimAscii(const std::string& s) {
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) ++start;
    size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) --end;
    return s.substr(start, end - start);
}

bool EndsWithCaseInsensitive(const std::wstring& value, const std::wstring& suffix) {
    if (suffix.size() > value.size()) return false;
    return _wcsnicmp(value.c_str() + (value.size() - suffix.size()), suffix.c_str(), suffix.size()) == 0;
}

std::string GenerateDesktopToken() {
    uint8_t bytes[32] = {};
    if (BCryptGenRandom(nullptr, bytes, sizeof(bytes), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        return {};
    }
    static constexpr char kHex[] = "0123456789abcdef";
    std::string hex;
    hex.reserve(sizeof(bytes) * 2);
    for (uint8_t b : bytes) {
        hex.push_back(kHex[(b >> 4) & 0x0F]);
        hex.push_back(kHex[b & 0x0F]);
    }
    return hex;
}

bool DecodeBase64Bounded(const std::string& b64, uint64_t maxBytes, std::vector<uint8_t>& out, std::string& err) {
    if (b64.size() > (maxBytes * 4ULL / 3ULL) + 8ULL) {
        err = "Export exceeds desktop save size limit";
        return false;
    }
    if (b64.empty()) {
        out.clear();
        return true;
    }
    DWORD decodedLen = 0;
    if (!CryptStringToBinaryA(
            b64.data(),
            static_cast<DWORD>(b64.size()),
            CRYPT_STRING_BASE64,
            nullptr,
            &decodedLen,
            nullptr,
            nullptr)) {
        err = "Invalid export payload";
        return false;
    }
    if (decodedLen > maxBytes) {
        err = "Export exceeds desktop save size limit";
        return false;
    }
    out.resize(decodedLen);
    if (decodedLen > 0 && !CryptStringToBinaryA(
            b64.data(),
            static_cast<DWORD>(b64.size()),
            CRYPT_STRING_BASE64,
            out.data(),
            &decodedLen,
            nullptr,
            nullptr)) {
        err = "Invalid export payload";
        out.clear();
        return false;
    }
    out.resize(decodedLen);
    return true;
}

bool EncodeBase64(const std::vector<uint8_t>& data, std::string& out) {
    if (data.empty()) {
        out.clear();
        return true;
    }
    DWORD needed = 0;
    if (!CryptBinaryToStringA(
            data.data(),
            static_cast<DWORD>(data.size()),
            CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF,
            nullptr,
            &needed)) {
        return false;
    }
    out.resize(needed);
    if (!CryptBinaryToStringA(
            data.data(),
            static_cast<DWORD>(data.size()),
            CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF,
            out.data(),
            &needed)) {
        out.clear();
        return false;
    }
    while (!out.empty() && out.back() == '\0') out.pop_back();
    return true;
}

}  // namespace fwmigrate::launcher

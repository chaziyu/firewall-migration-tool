#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <winhttp.h>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>

namespace fwmigrate::launcher {

namespace fs = std::filesystem;

class ScopedWinHttpHandle {
public:
    explicit ScopedWinHttpHandle(HINTERNET value = nullptr) : value_(value) {}
    ~ScopedWinHttpHandle() { if (value_) WinHttpCloseHandle(value_); }
    ScopedWinHttpHandle(const ScopedWinHttpHandle&) = delete;
    ScopedWinHttpHandle& operator=(const ScopedWinHttpHandle&) = delete;
    HINTERNET get() const { return value_; }
    explicit operator bool() const { return value_ != nullptr; }

private:
    HINTERNET value_ = nullptr;
};

bool HttpReadBounded(HINTERNET request, size_t maximum, std::string& body);

enum class DesktopFilePurpose { Download, Fmc, Local, Tsf };

bool RegisterLargeDesktopOpenFile(
    uint16_t port,
    const std::string& desktopToken,
    const fs::path& filePath,
    std::string& outToken,
    std::string& outError,
    DesktopFilePurpose purpose);

bool ProbeAuthenticatedBackend(uint16_t port, const std::string& desktopToken);

}  // namespace fwmigrate::launcher

#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace fwmigrate::launcher {

std::wstring Utf8ToWide(const std::string& utf8);
std::string WideToUtf8(const std::wstring& wide);
std::wstring ToLowerWide(std::wstring s);
std::string ToLowerAscii(std::string s);
std::string TrimAscii(const std::string& s);
bool EndsWithCaseInsensitive(const std::wstring& value, const std::wstring& suffix);

std::string GenerateDesktopToken();
bool DecodeBase64Bounded(const std::string& b64, uint64_t maxBytes, std::vector<uint8_t>& out, std::string& err);
bool EncodeBase64(const std::vector<uint8_t>& data, std::string& out);

}  // namespace fwmigrate::launcher

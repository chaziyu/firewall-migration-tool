#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "preferences.h"

#include "encoding.h"
#include "paths.h"

#include <windows.h>

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <mutex>
#include <set>

namespace fwmigrate::launcher {
namespace {

constexpr size_t kMaxPreferenceBytes = 64 * 1024;
std::mutex g_preferencesMutex;

bool IsVendor(const std::string& key) {
    static const std::set<std::string> vendors = {
        "fortigate", "palo_alto", "juniper_srx", "cisco_asa", "cisco_ftd", "checkpoint"
    };
    return vendors.find(key) != vendors.end();
}

bool IsIdentifier(const std::string& value, size_t maxLength = 128) {
    return !value.empty() && value.size() <= maxLength && std::all_of(value.begin(), value.end(), [](unsigned char c) {
        return std::isalpha(c) || std::isdigit(c) || c == '_' || c == '-' || c == ' ';
    });
}

bool IsTableId(const std::string& value) {
    const auto separator = value.find(':');
    return separator != std::string::npos && value.find(':', separator + 1) == std::string::npos
        && IsVendor(value.substr(0, separator)) && IsIdentifier(value.substr(separator + 1));
}

bool IsColor(const std::string& value) {
    return value.size() == 7 && value.front() == '#' && std::all_of(value.begin() + 1, value.end(), [](unsigned char c) {
        return std::isxdigit(c) != 0;
    });
}

JsonValue ReadRoot() {
    std::string text;
    JsonValue root = JsonValue::MakeObject();
    if (ReadTextFileUtf8(GetAppDataDir() / L"desktop_prefs.json", text)
        && text.size() <= kMaxPreferenceBytes) {
        JsonValue parsed;
        if (JsonParser(text).Parse(parsed) && parsed.type == JsonValue::Type::Object) root = std::move(parsed);
    }
    return root;
}

bool WriteRoot(const JsonValue& root) {
    const std::string text = JsonSerialize(root, 2) + "\n";
    if (text.size() > kMaxPreferenceBytes) return false;
    const fs::path path = GetAppDataDir() / L"desktop_prefs.json";
    const fs::path temporary = GetAppDataDir() / L"desktop_prefs.json.tmp";
    if (!WriteTextFileUtf8(temporary, text)) return false;
    if (!MoveFileExW(temporary.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DeleteFileW(temporary.c_str());
        return false;
    }
    return true;
}

bool ValidColumnMap(const JsonValue& value) {
    if (value.type != JsonValue::Type::Object || value.obj_val.size() > 256) return false;
    size_t total = 0;
    for (const auto& [table, columns] : value.obj_val) {
        if (!IsTableId(table) || columns.type != JsonValue::Type::Array || columns.arr_val.empty() || columns.arr_val.size() > 128) return false;
        total += table.size();
        std::set<std::string> unique;
        for (const auto& column : columns.arr_val) {
            if (column.type != JsonValue::Type::String || !IsIdentifier(column.str_val) || !unique.insert(column.str_val).second) return false;
            total += column.str_val.size();
        }
        if (total > kMaxPreferenceBytes / 2) return false;
    }
    return true;
}

bool ValidExcelProfiles(const JsonValue& value) {
    if (value.type != JsonValue::Type::Object || value.obj_val.size() > 6) return false;
    for (const auto& [vendor, profile] : value.obj_val) {
        if (!IsVendor(vendor) || profile.type != JsonValue::Type::String
            || (profile.str_val != "fast" && profile.str_val != "full")) return false;
    }
    return true;
}

bool ApplyPatch(JsonValue& root, const JsonValue& patch, std::string& error) {
    if (patch.type != JsonValue::Type::Object || JsonSerialize(patch).size() > kMaxPreferenceBytes / 2) {
        error = "Preference update is invalid or too large.";
        return false;
    }
    for (const auto& [key, value] : patch.obj_val) {
        if (key == "theme") {
            if (value.type != JsonValue::Type::String || (value.str_val != "light" && value.str_val != "dark")) goto invalid;
            root.obj_val[key] = value;
        } else if (key == "theme_color") {
            if (value.type != JsonValue::Type::String || !IsColor(value.str_val)) goto invalid;
            root.obj_val[key] = value;
        } else if (key == "excel_profiles" || key == "report_columns") {
            if ((key == "excel_profiles" && !ValidExcelProfiles(value)) || (key == "report_columns" && !ValidColumnMap(value))) goto invalid;
            const JsonValue* existing = root.Get(key);
            const bool existingValid = existing && (key == "excel_profiles" ? ValidExcelProfiles(*existing) : ValidColumnMap(*existing));
            JsonValue merged = existingValid ? *existing : JsonValue::MakeObject();
            for (const auto& [subkey, subvalue] : value.obj_val) merged.obj_val[subkey] = subvalue;
            root.obj_val[key] = std::move(merged);
        } else {
            goto invalid;
        }
    }
    root.obj_val["schema_version"] = JsonValue::MakeInt(1);
    return true;
invalid:
    error = "Preference update contains an unsupported key or value.";
    return false;
}

}  // namespace

JsonValue LoadDesktopPreferences() {
    std::lock_guard lock(g_preferencesMutex);
    const JsonValue stored = ReadRoot();
    JsonValue result = JsonValue::MakeObject();
    result.obj_val["schema_version"] = JsonValue::MakeInt(1);
    if (const JsonValue* theme = stored.Get("theme"); theme && theme->type == JsonValue::Type::String
        && (theme->str_val == "light" || theme->str_val == "dark")) result.obj_val["theme"] = *theme;
    if (const JsonValue* color = stored.Get("theme_color"); color && color->type == JsonValue::Type::String && IsColor(color->str_val)) result.obj_val["theme_color"] = *color;
    for (const auto& key : {"excel_profiles", "report_columns"}) {
        const JsonValue* value = stored.Get(key);
        if (value && ((key == std::string("excel_profiles") && ValidExcelProfiles(*value))
            || (key == std::string("report_columns") && ValidColumnMap(*value)))) result.obj_val[key] = *value;
    }
    return result;
}

bool UpdateDesktopPreferences(const JsonValue& patch, std::string& error) {
    std::lock_guard lock(g_preferencesMutex);
    JsonValue root = ReadRoot();
    if (!ApplyPatch(root, patch, error)) return false;
    if (!WriteRoot(root)) {
        error = "Could not save desktop preferences.";
        return false;
    }
    return true;
}

bool ResetDesktopPreference(const std::string& key, std::string& error) {
    std::lock_guard lock(g_preferencesMutex);
    JsonValue root = ReadRoot();
    if (key == "theme" || key == "theme_color") {
        root.obj_val.erase(key);
    } else {
        const auto separator = key.find(':');
        if (separator == std::string::npos) {
            error = "Preference key is not allowed.";
            return false;
        }
        const std::string group = key.substr(0, separator);
        const std::string member = key.substr(separator + 1);
        if ((group != "report_columns" && group != "excel_profiles")
            || (group == "report_columns" && !IsTableId(member))
            || (group == "excel_profiles" && (member.find(':') != std::string::npos || !IsVendor(member)))) {
            error = "Preference key is not allowed.";
            return false;
        }
        auto it = root.obj_val.find(group);
        if (it != root.obj_val.end() && it->second.type == JsonValue::Type::Object) it->second.obj_val.erase(member);
    }
    if (!WriteRoot(root)) {
        error = "Could not save desktop preferences.";
        return false;
    }
    return true;
}

std::wstring LoadPrefDir(const std::string& key) {
    std::lock_guard lock(g_preferencesMutex);
    std::string dir = ReadRoot().GetString(key);
    while (!dir.empty() && std::isspace(static_cast<unsigned char>(dir.front()))) dir.erase(dir.begin());
    while (!dir.empty() && std::isspace(static_cast<unsigned char>(dir.back()))) dir.pop_back();
    if (dir.empty()) return {};
    std::wstring wide = Utf8ToWide(dir);
    std::error_code ec;
    return fs::is_directory(fs::path(wide), ec) ? wide : std::wstring{};
}

void SavePrefDir(const std::string& key, const std::wstring& dir) {
    if (dir.empty() || (key != "last_upload_dir" && key != "last_save_dir")) return;
    std::lock_guard lock(g_preferencesMutex);
    JsonValue root = ReadRoot();
    root.obj_val[key] = JsonValue::MakeString(WideToUtf8(dir));
    (void)WriteRoot(root);
}

}  // namespace fwmigrate::launcher

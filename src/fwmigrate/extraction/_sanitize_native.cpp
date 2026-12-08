#define PY_SSIZE_T_CLEAN
#include <Python.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

namespace {

inline unsigned char AsciiLower(unsigned char c) noexcept {
    return (c >= 'A' && c <= 'Z') ? static_cast<unsigned char>(c + ('a' - 'A')) : c;
}

inline bool IsAsciiSpace(unsigned char c) noexcept {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f';
}

inline bool IsHorizSpace(unsigned char c) noexcept {
    return c == ' ' || c == '\t';
}

inline bool IsAsciiWord(unsigned char c) noexcept {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
}

inline bool IsAsciiAlpha(unsigned char c) noexcept {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

inline bool IsAsciiDigit(unsigned char c) noexcept {
    return c >= '0' && c <= '9';
}

inline bool IsWordBoundaryAt(const char* data, size_t len, size_t pos) noexcept {
    const bool prev_w = (pos > 0) && IsAsciiWord(static_cast<unsigned char>(data[pos - 1]));
    const bool curr_w = (pos < len) && IsAsciiWord(static_cast<unsigned char>(data[pos]));
    return prev_w != curr_w;
}

inline bool EqualAsciiCI(std::string_view a, std::string_view b_lower) noexcept {
    if (a.size() != b_lower.size()) {
        return false;
    }
    for (size_t i = 0; i < a.size(); ++i) {
        if (AsciiLower(static_cast<unsigned char>(a[i])) != static_cast<unsigned char>(b_lower[i])) {
            return false;
        }
    }
    return true;
}

inline bool StartsWithAsciiCI(const char* data, size_t len, size_t pos, std::string_view pat_lower) noexcept {
    if (pos + pat_lower.size() > len) {
        return false;
    }
    for (size_t i = 0; i < pat_lower.size(); ++i) {
        if (AsciiLower(static_cast<unsigned char>(data[pos + i])) != static_cast<unsigned char>(pat_lower[i])) {
            return false;
        }
    }
    return true;
}

inline bool ContainsAsciiCI(std::string_view haystack, std::string_view needle_lower) noexcept {
    const size_t nlen = needle_lower.size();
    if (nlen == 0) {
        return true;
    }
    if (haystack.size() < nlen) {
        return false;
    }
    const char* const h = haystack.data();
    const size_t hlen = haystack.size();
    const char f_lo = needle_lower[0];
    const char f_hi = (f_lo >= 'a' && f_lo <= 'z') ? static_cast<char>(f_lo - ('a' - 'A')) : f_lo;
    for (size_t i = 0; i + nlen <= hlen; ++i) {
        const char ch = h[i];
        if (ch == f_lo || ch == f_hi) {
            bool ok = true;
            for (size_t j = 1; j < nlen; ++j) {
                if (AsciiLower(static_cast<unsigned char>(h[i + j])) != static_cast<unsigned char>(needle_lower[j])) {
                    ok = false;
                    break;
                }
            }
            if (ok) {
                return true;
            }
        }
    }
    return false;
}

constexpr const char* kRedacted = "[REDACTED]";
constexpr size_t kRedactedLen = 10;

// ---------------------------------------------------------------------------
// 1. is_sensitive_key
// ---------------------------------------------------------------------------

constexpr std::array<std::string_view, 5> kAllowKeys = {
    "community-type",
    "vpn-community",
    "vpn-community-type",
    "key-length",
    "password-date",
};

constexpr std::array<std::string_view, 18> kExactSensitiveKeys = {
    "authpwd",
    "privpwd",
    "credential",
    "credentials",
    "connection-string",
    "conn-string",
    "authorization",
    "cookie",
    "private-key-data",
    "key-data",
    "activation-key",
    "sic-password-hash",
    "otp",
    "pkcs12-password",
    "one-time-password",
};

constexpr std::array<std::string_view, 6> kSensitiveSuffixes = {
    "-credential",
    "-credentials",
    "-credential-value",
    "-credentials-value",
    "-connection-string",
    "-conn-string",
};

constexpr std::array<std::string_view, 31> kSensitivePrefixes = {
    "password",
    "passphrase",
    "password-hash",
    "phash",
    "api-key",
    "apikey",
    "sid",
    "token",
    "set-cookie",
    "x-chkp-sid",
    "shared-secret",
    "challenge-response",
    "secret",
    "private-key",
    "privatekey",
    "psk",
    "pre-shared-key",
    "preshared-key",
    "community",
    "sic-name",
    "sic-password",
    "sic-key",
    "one-time-password",
    "passcode",
    "ddns-key",
    "agent-user-override-key",
    "newpass",
    "new-pass",
    "new-password",
    "key",
};

bool IsSensitiveKeyAscii(std::string_view raw) {
    while (!raw.empty() && IsAsciiSpace(static_cast<unsigned char>(raw.front()))) {
        raw.remove_prefix(1);
    }
    while (!raw.empty() && IsAsciiSpace(static_cast<unsigned char>(raw.back()))) {
        raw.remove_suffix(1);
    }
    std::string k;
    k.reserve(raw.size() + 4);
    for (size_t i = 0; i < raw.size(); ++i) {
        const unsigned char c = static_cast<unsigned char>(raw[i]);
        if (i > 0 && c >= 'A' && c <= 'Z') {
            const unsigned char prev = static_cast<unsigned char>(raw[i - 1]);
            if ((prev >= 'a' && prev <= 'z') || (prev >= '0' && prev <= '9')) {
                k.push_back('-');
            }
        }
        const unsigned char low = AsciiLower(c);
        k.push_back(low == '_' ? '-' : static_cast<char>(low));
    }

    for (std::string_view allow : kAllowKeys) {
        if (k == allow) {
            return false;
        }
    }
    for (std::string_view exact : kExactSensitiveKeys) {
        if (!exact.empty() && k == exact) {
            return true;
        }
    }
    for (std::string_view suf : kSensitiveSuffixes) {
        if (k.size() >= suf.size() && std::string_view(k).substr(k.size() - suf.size()) == suf) {
            return true;
        }
    }
    if (std::string_view(k).rfind("private-key-", 0) == 0 || std::string_view(k).rfind("sic-password-", 0) == 0) {
        return true;
    }
    const std::string_view kv(k);
    for (std::string_view p : kSensitivePrefixes) {
        if (kv == p) {
            return true;
        }
        if (kv.size() > p.size() && kv[p.size()] == '-' && kv.rfind(p, 0) == 0) {
            return true;
        }
        if (kv.size() > p.size() && kv[kv.size() - p.size() - 1] == '-' &&
            kv.substr(kv.size() - p.size()) == p) {
            return true;
        }
    }
    return false;
}

// ---------------------------------------------------------------------------
// 2. XML secret redaction (ASCII fast path)
// ---------------------------------------------------------------------------

struct XmlStackEntry {
    std::string name;
    bool sensitive;
    size_t start;
    size_t open_end;
};

static std::pair<std::string, bool> RedactXmlAttributesAscii(std::string_view tag) {
    std::vector<std::pair<size_t, size_t>> replacements;
    bool sensitive = false;
    size_t pos = 0;
    const size_t len = tag.size();

    auto is_delim = [](unsigned char c) { return c == '/' || c == '>' || c == '?'; };
    while (pos < len && !IsAsciiSpace(static_cast<unsigned char>(tag[pos])) && !is_delim(static_cast<unsigned char>(tag[pos]))) {
        ++pos;
    }
    while (pos < len) {
        while (pos < len && (IsAsciiSpace(static_cast<unsigned char>(tag[pos])) || tag[pos] == '/' || tag[pos] == '?')) {
            ++pos;
        }
        const size_t start = pos;
        while (pos < len && !IsAsciiSpace(static_cast<unsigned char>(tag[pos])) && tag[pos] != '=' &&
               !is_delim(static_cast<unsigned char>(tag[pos]))) {
            ++pos;
        }
        if (pos == start) {
            ++pos;
            continue;
        }
        const std::string_view name = tag.substr(start, pos - start);
        while (pos < len && IsAsciiSpace(static_cast<unsigned char>(tag[pos]))) {
            ++pos;
        }
        if (pos >= len || tag[pos] != '=') {
            continue;
        }
        ++pos;
        while (pos < len && IsAsciiSpace(static_cast<unsigned char>(tag[pos]))) {
            ++pos;
        }
        const char quote = (pos < len && (tag[pos] == '"' || tag[pos] == '\'')) ? tag[pos] : '\0';
        if (quote != '\0') {
            const size_t val_start = pos + 1;
            const size_t val_end = tag.find(quote, val_start);
            if (val_end == std::string_view::npos) {
                break;
            }
            pos = val_end + 1;
            if (IsSensitiveKeyAscii(name)) {
                replacements.emplace_back(val_start, val_end);
                sensitive = true;
            }
        } else {
            const size_t val_start = pos;
            while (pos < len && !IsAsciiSpace(static_cast<unsigned char>(tag[pos])) && !is_delim(static_cast<unsigned char>(tag[pos]))) {
                ++pos;
            }
            if (IsSensitiveKeyAscii(name)) {
                replacements.emplace_back(val_start, pos);
                sensitive = true;
            }
        }
    }
    if (replacements.empty()) {
        return {std::string(tag), sensitive};
    }
    std::string out;
    out.reserve(tag.size() + replacements.size() * kRedactedLen);
    size_t cursor = 0;
    for (const auto& r : replacements) {
        out.append(tag.substr(cursor, r.first - cursor));
        out.append(kRedacted, kRedactedLen);
        cursor = r.second;
    }
    out.append(tag.substr(cursor));
    return {std::move(out), sensitive};
}

static bool HasTrimmedContent(std::string_view s) noexcept {
    for (unsigned char c : s) {
        if (!IsAsciiSpace(c)) {
            return true;
        }
    }
    return false;
}

static std::string_view StripAscii(std::string_view s) noexcept {
    while (!s.empty() && IsAsciiSpace(static_cast<unsigned char>(s.front()))) {
        s.remove_prefix(1);
    }
    while (!s.empty() && IsAsciiSpace(static_cast<unsigned char>(s.back()))) {
        s.remove_suffix(1);
    }
    return s;
}

static std::string SanitizeXmlSecretTextAscii(std::string_view text) {
    if (text.find('<') == std::string_view::npos) {
        return std::string(text);
    }
    std::string output;
    output.reserve(text.size());
    std::vector<XmlStackEntry> stack;
    size_t pos = 0;
    size_t secret_start = std::string::npos;
    size_t secret_open_end = std::string::npos;

    auto any_secret = [&]() -> bool {
        for (const auto& e : stack) {
            if (e.sensitive) {
                return true;
            }
        }
        return false;
    };

    while (true) {
        const size_t start = text.find('<', pos);
        if (start == std::string_view::npos) {
            const std::string_view tail = text.substr(pos);
            if (!stack.empty() && any_secret()) {
                if (HasTrimmedContent(tail)) {
                    output.append(kRedacted, kRedactedLen);
                } else {
                    output.append(tail);
                }
            } else {
                output.append(tail);
            }
            break;
        }
        const size_t end = text.find('>', start + 1);
        if (end == std::string_view::npos) {
            std::string_view rem = text.substr(start + 1);
            while (!rem.empty() && (rem.front() == '?' || rem.front() == '!' || rem.front() == '/')) {
                rem.remove_prefix(1);
            }
            std::vector<std::string_view> parts;
            size_t p = 0;
            while (p < rem.size()) {
                while (p < rem.size() && IsAsciiSpace(static_cast<unsigned char>(rem[p]))) {
                    ++p;
                }
                if (p >= rem.size()) {
                    break;
                }
                size_t q = p;
                while (q < rem.size() && !IsAsciiSpace(static_cast<unsigned char>(rem[q]))) {
                    ++q;
                }
                parts.push_back(rem.substr(p, q - p));
                p = q;
            }
            std::string_view candidate = parts.empty() ? std::string_view{} : parts[0];
            while (!candidate.empty() && candidate.back() == '/') {
                candidate.remove_suffix(1);
            }
            bool sens_attr = false;
            for (size_t idx = 1; idx < parts.size(); ++idx) {
                std::string_view part = parts[idx];
                const size_t eq = part.find('=');
                std::string_view kpart = (eq == std::string_view::npos) ? part : part.substr(0, eq);
                while (!kpart.empty() && (kpart.front() == '"' || kpart.front() == '\'')) {
                    kpart.remove_prefix(1);
                }
                while (!kpart.empty() && (kpart.back() == '"' || kpart.back() == '\'')) {
                    kpart.remove_suffix(1);
                }
                if (IsSensitiveKeyAscii(kpart)) {
                    sens_attr = true;
                    break;
                }
            }
            if (secret_start != std::string::npos) {
                std::string res;
                res.reserve(secret_open_end + kRedactedLen);
                res.append(text.substr(0, secret_open_end));
                res.append(kRedacted, kRedactedLen);
                return res;
            }
            if (!candidate.empty() && (IsSensitiveKeyAscii(candidate) || sens_attr)) {
                std::string res;
                res.reserve(start + 2 + candidate.size() + kRedactedLen);
                res.append(text.substr(0, start));
                res.push_back('<');
                res.append(candidate);
                res.push_back('>');
                res.append(kRedacted, kRedactedLen);
                return res;
            }
            output.append(text.substr(pos));
            break;
        }

        const std::string_view raw_tag = text.substr(start + 1, end - start - 1);
        const std::string_view tag = StripAscii(raw_tag);
        const bool closing = !tag.empty() && tag.front() == '/';
        const bool self_closing = !tag.empty() && tag.back() == '/';
        std::string_view name;
        if (closing) {
            std::string_view inner = tag.substr(1);
            while (!inner.empty() && IsAsciiSpace(static_cast<unsigned char>(inner.front()))) {
                inner.remove_prefix(1);
            }
            size_t sp = 0;
            while (sp < inner.size() && !IsAsciiSpace(static_cast<unsigned char>(inner[sp]))) {
                ++sp;
            }
            name = inner.substr(0, sp);
        } else if (!tag.empty()) {
            size_t sp = 0;
            while (sp < tag.size() && !IsAsciiSpace(static_cast<unsigned char>(tag[sp]))) {
                ++sp;
            }
            name = tag.substr(0, sp);
            while (!name.empty() && name.back() == '/') {
                name.remove_suffix(1);
            }
        }
        if (name.empty() || tag.front() == '?' || tag.front() == '!') {
            if (secret_start != std::string::npos) {
                std::string res;
                res.reserve(secret_open_end + kRedactedLen);
                res.append(text.substr(0, secret_open_end));
                res.append(kRedacted, kRedactedLen);
                return res;
            }
            output.append(text.substr(pos, end + 1 - pos));
            pos = end + 1;
            continue;
        }

        const bool in_secret = any_secret();
        const std::string_view segment = text.substr(pos, start - pos);
        if (in_secret && HasTrimmedContent(segment)) {
            output.append(kRedacted, kRedactedLen);
        } else {
            output.append(segment);
        }

        if (closing) {
            if (stack.empty() || !EqualAsciiCI(stack.back().name, name)) {
                if (secret_start != std::string::npos) {
                    std::string res;
                    res.reserve(secret_open_end + kRedactedLen);
                    res.append(text.substr(0, secret_open_end));
                    res.append(kRedacted, kRedactedLen);
                    return res;
                }
                output.append(text.substr(start, end + 1 - start));
            } else {
                const bool was_secret = stack.back().sensitive;
                stack.pop_back();
                output.append(text.substr(start, end + 1 - start));
                if (was_secret && !any_secret()) {
                    secret_start = std::string::npos;
                    secret_open_end = std::string::npos;
                }
            }
        } else {
            auto [safe_tag, sens_attr] = RedactXmlAttributesAscii(raw_tag);
            const bool sensitive = IsSensitiveKeyAscii(name) || EqualAsciiCI(name, "bind-password") ||
                                   EqualAsciiCI(name, "authentication-key") || sens_attr;
            output.push_back('<');
            output.append(safe_tag);
            output.push_back('>');
            if (!self_closing) {
                stack.push_back({std::string(name), sensitive, start, end + 1});
                if (sensitive && secret_start == std::string::npos) {
                    secret_start = start;
                    secret_open_end = end + 1;
                }
            }
        }
        pos = end + 1;
    }

    if (!stack.empty() && secret_start != std::string::npos) {
        std::string res;
        res.reserve(secret_open_end + kRedactedLen);
        res.append(text.substr(0, secret_open_end));
        res.append(kRedacted, kRedactedLen);
        return res;
    }
    return output;
}

// ---------------------------------------------------------------------------
// 3. sanitize_raw_text (ASCII fast path + ordered passes matching Python)
// ---------------------------------------------------------------------------

static bool NeedsSanitizeRawPass(std::string_view s) noexcept {
    if (s.find('<') != std::string_view::npos) {
        return true;
    }
    static constexpr std::array<std::string_view, 16> kTriggers = {
        "pass",
        "key",
        "secret",
        "token",
        "psk",
        "community",
        "phash",
        "authpwd",
        "privpwd",
        "sic-",
        "ntp",
        "snmp-server",
        "authorization",
        "cookie",
        "x-chkp-sid",
        "passcode",
    };
    for (std::string_view trig : kTriggers) {
        if (ContainsAsciiCI(s, trig)) {
            return true;
        }
    }
    return false;
}

// Consume quoted or non-whitespace CLI token: (?:"[^"]*"|'[^']*'|[^\s\r\n]+)
static size_t ConsumeCliToken(const char* data, size_t len, size_t pos) noexcept {
    if (pos >= len) {
        return pos;
    }
    if (data[pos] == '"' || data[pos] == '\'') {
        const char q = data[pos];
        size_t j = pos + 1;
        while (j < len && data[j] != q) {
            ++j;
        }
        if (j < len && data[j] == q) {
            return j + 1;
        }
    }
    size_t j = pos;
    while (j < len && !IsAsciiSpace(static_cast<unsigned char>(data[j]))) {
        ++j;
    }
    return j;
}

// Match key_pattern at position i; returns end index or npos.
// Order matches sanitize.py:
// password(?:-hash)?|phash|authpwd|privpwd|one-time-password|passcode|shared-secret|sic-name|sic-password|
// secret|(?<!-)key|password|login-password|common-password|bind-password|new-?pass(?:word)?|
// pre-?shared-key|preshared-key|private-key|api-key|token|psk|community|ddns-key|ddns_key|
// agent-user-override-key|agent_user_override_key
static size_t MatchKeyPattern(const char* data, size_t len, size_t i) noexcept {
    const unsigned char c0 = AsciiLower(static_cast<unsigned char>(data[i]));
    switch (c0) {
        case 'p':
            if (StartsWithAsciiCI(data, len, i, "password-hash")) return i + 13;
            if (StartsWithAsciiCI(data, len, i, "password")) return i + 8;
            if (StartsWithAsciiCI(data, len, i, "phash")) return i + 5;
            if (StartsWithAsciiCI(data, len, i, "passcode")) return i + 8;
            if (StartsWithAsciiCI(data, len, i, "pre-shared-key")) return i + 14;
            if (StartsWithAsciiCI(data, len, i, "preshared-key")) return i + 13;
            if (StartsWithAsciiCI(data, len, i, "private-key")) return i + 11;
            if (StartsWithAsciiCI(data, len, i, "privpwd")) return i + 7;
            if (StartsWithAsciiCI(data, len, i, "psk")) return i + 3;
            return std::string::npos;
        case 'a':
            if (StartsWithAsciiCI(data, len, i, "authpwd")) return i + 7;
            if (StartsWithAsciiCI(data, len, i, "api-key")) return i + 7;
            if (StartsWithAsciiCI(data, len, i, "agent-user-override-key")) return i + 23;
            if (StartsWithAsciiCI(data, len, i, "agent_user_override_key")) return i + 23;
            return std::string::npos;
        case 'o':
            if (StartsWithAsciiCI(data, len, i, "one-time-password")) return i + 17;
            return std::string::npos;
        case 's':
            if (StartsWithAsciiCI(data, len, i, "shared-secret")) return i + 13;
            if (StartsWithAsciiCI(data, len, i, "sic-name")) return i + 8;
            if (StartsWithAsciiCI(data, len, i, "sic-password")) return i + 12;
            if (StartsWithAsciiCI(data, len, i, "secret")) return i + 6;
            return std::string::npos;
        case 'k':
            if ((i == 0 || data[i - 1] != '-') && StartsWithAsciiCI(data, len, i, "key")) return i + 3;
            return std::string::npos;
        case 'l':
            if (StartsWithAsciiCI(data, len, i, "login-password")) return i + 14;
            return std::string::npos;
        case 'c':
            if (StartsWithAsciiCI(data, len, i, "common-password")) return i + 15;
            if (StartsWithAsciiCI(data, len, i, "community")) return i + 9;
            return std::string::npos;
        case 'b':
            if (StartsWithAsciiCI(data, len, i, "bind-password")) return i + 13;
            return std::string::npos;
        case 'n':
            if (StartsWithAsciiCI(data, len, i, "new-password")) return i + 12;
            if (StartsWithAsciiCI(data, len, i, "newpassword")) return i + 11;
            if (StartsWithAsciiCI(data, len, i, "new-pass")) return i + 8;
            if (StartsWithAsciiCI(data, len, i, "newpass")) return i + 7;
            return std::string::npos;
        case 't':
            if (StartsWithAsciiCI(data, len, i, "token")) return i + 5;
            return std::string::npos;
        case 'd':
            if (StartsWithAsciiCI(data, len, i, "ddns-key")) return i + 8;
            if (StartsWithAsciiCI(data, len, i, "ddns_key")) return i + 8;
            return std::string::npos;
        default:
            return std::string::npos;
    }
}

static size_t MatchCiscoTypeKey(const char* data, size_t len, size_t i) noexcept {
    const unsigned char c0 = AsciiLower(static_cast<unsigned char>(data[i]));
    if (c0 == 'p') {
        if (StartsWithAsciiCI(data, len, i, "password")) return i + 8;
        if (StartsWithAsciiCI(data, len, i, "pre-shared-key")) return i + 14;
        if (StartsWithAsciiCI(data, len, i, "preshared-key")) return i + 13;
    } else if (c0 == 's') {
        if (StartsWithAsciiCI(data, len, i, "secret")) return i + 6;
    }
    return std::string::npos;
}

static size_t MatchModPrefix(const char* data, size_t len, size_t pos) noexcept {
    static constexpr std::array<std::string_view, 7> kMods = {
        "plain-text",
        "cleartext",
        "encrypted",
        "ascii",
        "hex",
        "0",
        "7",
    };
    for (std::string_view m : kMods) {
        if (StartsWithAsciiCI(data, len, pos, m)) {
            const size_t after = pos + m.size();
            if (after < len && IsAsciiSpace(static_cast<unsigned char>(data[after]))) {
                size_t next = after + 1;
                while (next < len && IsAsciiSpace(static_cast<unsigned char>(data[next]))) {
                    ++next;
                }
                return next;
            }
        }
    }
    return std::string::npos;
}

static std::string RedactNtpAuthKeys(std::string_view text) {
    if (!ContainsAsciiCI(text, "ntp")) {
        return std::string(text);
    }
    std::string out;
    out.reserve(text.size());
    const char* data = text.data();
    const size_t len = text.size();
    size_t pos = 0;
    while (pos <= len) {
        const size_t nl = text.find('\n', pos);
        const size_t line_end = (nl == std::string_view::npos) ? len : nl;
        size_t content_end = line_end;
        if (content_end > pos && data[content_end - 1] == '\r') {
            --content_end;
        }
        size_t p = pos;
        while (p < content_end && IsHorizSpace(static_cast<unsigned char>(data[p]))) {
            ++p;
        }
        bool matched = false;
        if (StartsWithAsciiCI(data, content_end, p, "ntp")) {
            p += 3;
            if (p < content_end && IsHorizSpace(static_cast<unsigned char>(data[p]))) {
                while (p < content_end && IsHorizSpace(static_cast<unsigned char>(data[p]))) ++p;
                if (StartsWithAsciiCI(data, content_end, p, "authentication-key")) {
                    p += 18;
                    if (p < content_end && IsHorizSpace(static_cast<unsigned char>(data[p]))) {
                        while (p < content_end && IsHorizSpace(static_cast<unsigned char>(data[p]))) ++p;
                        const size_t t1 = p;
                        while (p < content_end && !IsAsciiSpace(static_cast<unsigned char>(data[p]))) ++p;
                        if (p > t1 && p < content_end && IsHorizSpace(static_cast<unsigned char>(data[p]))) {
                            while (p < content_end && IsHorizSpace(static_cast<unsigned char>(data[p]))) ++p;
                            const size_t t2 = p;
                            while (p < content_end && !IsAsciiSpace(static_cast<unsigned char>(data[p]))) ++p;
                            if (p > t2 && p < content_end && IsHorizSpace(static_cast<unsigned char>(data[p]))) {
                                const size_t prefix_end = p;
                                while (p < content_end && IsHorizSpace(static_cast<unsigned char>(data[p]))) ++p;
                                if (p < content_end) {
                                    out.append(data + pos, prefix_end - pos);
                                    out.push_back(' ');
                                    out.append(kRedacted, kRedactedLen);
                                    out.append(data + content_end, line_end - content_end);
                                    matched = true;
                                }
                            }
                        }
                    }
                }
            }
        }
        if (!matched) {
            out.append(data + pos, line_end - pos);
        }
        if (nl == std::string_view::npos) {
            break;
        }
        out.push_back('\n');
        pos = nl + 1;
    }
    return out;
}

static std::string RedactSnmpAuthPriv(std::string_view text, bool is_priv) {
    if (!ContainsAsciiCI(text, "snmp-server")) {
        return std::string(text);
    }
    const char* data = text.data();
    const size_t len = text.size();
    std::string out;
    out.reserve(len);
    size_t cursor = 0;

    for (size_t i = 0; i < len;) {
        // Match at start of line
        if (i != 0 && data[i - 1] != '\n') {
            ++i;
            continue;
        }
        size_t p = i;
        while (p < len && IsAsciiSpace(static_cast<unsigned char>(data[p]))) {
            ++p;
        }
        if (!StartsWithAsciiCI(data, len, p, "snmp-server")) {
            ++i;
            continue;
        }
        p += 11;
        if (p >= len || !IsAsciiSpace(static_cast<unsigned char>(data[p]))) {
            ++i;
            continue;
        }
        while (p < len && IsAsciiSpace(static_cast<unsigned char>(data[p]))) ++p;
        if (!StartsWithAsciiCI(data, len, p, "user")) {
            ++i;
            continue;
        }
        p += 4;
        if (p >= len || !IsAsciiSpace(static_cast<unsigned char>(data[p]))) {
            ++i;
            continue;
        }
        while (p < len && IsAsciiSpace(static_cast<unsigned char>(data[p]))) ++p;
        const size_t line_limit = [&]() {
            size_t e = p;
            while (e < len && data[e] != '\r' && data[e] != '\n') ++e;
            return e;
        }();
        // Scan within [p, line_limit) for non-greedy \b(auth|priv)\s+alg\s+token
        bool found = false;
        for (size_t k = p; k < line_limit; ++k) {
            if (!IsWordBoundaryAt(data, line_limit, k)) continue;
            size_t q = k;
            if (!is_priv) {
                if (!StartsWithAsciiCI(data, line_limit, q, "auth")) continue;
                q += 4;
            } else {
                if (!StartsWithAsciiCI(data, line_limit, q, "priv")) continue;
                q += 4;
            }
            if (q >= line_limit || !IsAsciiSpace(static_cast<unsigned char>(data[q]))) continue;
            while (q < line_limit && IsAsciiSpace(static_cast<unsigned char>(data[q]))) ++q;
            // Match alg
            bool alg_ok = false;
            if (!is_priv) {
                if (StartsWithAsciiCI(data, line_limit, q, "md5")) {
                    q += 3;
                    alg_ok = true;
                } else if (StartsWithAsciiCI(data, line_limit, q, "sha")) {
                    q += 3;
                    if (q < line_limit && data[q] == '-') {
                        if (q + 1 < line_limit && IsAsciiDigit(static_cast<unsigned char>(data[q + 1]))) {
                            ++q;
                            while (q < line_limit && IsAsciiDigit(static_cast<unsigned char>(data[q]))) ++q;
                        }
                    } else {
                        while (q < line_limit && IsAsciiDigit(static_cast<unsigned char>(data[q]))) ++q;
                    }
                    alg_ok = true;
                }
            } else {
                if (StartsWithAsciiCI(data, line_limit, q, "3des")) {
                    q += 4;
                    alg_ok = true;
                } else if (StartsWithAsciiCI(data, line_limit, q, "des")) {
                    q += 3;
                    alg_ok = true;
                } else if (StartsWithAsciiCI(data, line_limit, q, "aes")) {
                    q += 3;
                    alg_ok = true;
                    size_t ws = q;
                    while (ws < line_limit && IsAsciiSpace(static_cast<unsigned char>(data[ws]))) ++ws;
                    if (ws > q && (StartsWithAsciiCI(data, line_limit, ws, "128") ||
                                   StartsWithAsciiCI(data, line_limit, ws, "192") ||
                                   StartsWithAsciiCI(data, line_limit, ws, "256"))) {
                        q = ws + 3;
                    }
                }
            }
            if (!alg_ok || q >= line_limit || !IsAsciiSpace(static_cast<unsigned char>(data[q]))) continue;
            while (q < line_limit && IsAsciiSpace(static_cast<unsigned char>(data[q]))) ++q;
            const size_t tok_end = ConsumeCliToken(data, len, q);
            if (tok_end > q) {
                out.append(data + cursor, q - cursor);
                out.append(kRedacted, kRedactedLen);
                cursor = tok_end;
                i = tok_end;
                found = true;
                break;
            }
        }
        if (!found) {
            i = line_limit + 1;
        }
    }
    out.append(data + cursor, len - cursor);
    return out;
}

static std::string RedactHttpHeaders(std::string_view text) {
    if (!ContainsAsciiCI(text, "authorization") && !ContainsAsciiCI(text, "cookie") &&
        !ContainsAsciiCI(text, "x-chkp-sid")) {
        return std::string(text);
    }
    const char* data = text.data();
    const size_t len = text.size();
    std::string out;
    out.reserve(len);
    size_t cursor = 0;

    for (size_t i = 0; i < len;) {
        if (i != 0 && data[i - 1] != '\n') {
            ++i;
            continue;
        }
        size_t p = i;
        while (p < len && IsAsciiSpace(static_cast<unsigned char>(data[p]))) ++p;
        size_t kw_end = std::string::npos;
        if (StartsWithAsciiCI(data, len, p, "authorization")) kw_end = p + 13;
        else if (StartsWithAsciiCI(data, len, p, "set-cookie")) kw_end = p + 10;
        else if (StartsWithAsciiCI(data, len, p, "x-chkp-sid")) kw_end = p + 10;
        else if (StartsWithAsciiCI(data, len, p, "cookie")) kw_end = p + 6;
        if (kw_end == std::string::npos) {
            ++i;
            continue;
        }
        size_t q = kw_end;
        while (q < len && IsAsciiSpace(static_cast<unsigned char>(data[q]))) ++q;
        if (q >= len || data[q] != ':') {
            ++i;
            continue;
        }
        ++q;
        while (q < len && IsAsciiSpace(static_cast<unsigned char>(data[q]))) ++q;
        size_t line_end = q;
        while (line_end < len && data[line_end] != '\n') ++line_end;
        if (line_end > q) {
            out.append(data + cursor, q - cursor);
            out.append(kRedacted, kRedactedLen);
            cursor = line_end;
            i = line_end;
        } else {
            ++i;
        }
    }
    out.append(data + cursor, len - cursor);
    return out;
}

static std::string RedactCiscoAndCliAndJson(std::string_view text) {
    // Pass 1: Cisco 0/7 pattern
    std::string stage1;
    {
        const char* data = text.data();
        const size_t len = text.size();
        stage1.reserve(len);
        size_t cursor = 0;
        for (size_t i = 0; i < len;) {
            const size_t kend = MatchCiscoTypeKey(data, len, i);
            if (kend == std::string::npos || kend >= len || !IsAsciiSpace(static_cast<unsigned char>(data[kend]))) {
                ++i;
                continue;
            }
            size_t ws1_end = kend;
            while (ws1_end < len && IsAsciiSpace(static_cast<unsigned char>(data[ws1_end]))) ++ws1_end;
            if (ws1_end >= len || (data[ws1_end] != '0' && data[ws1_end] != '7')) {
                ++i;
                continue;
            }
            const size_t tpos = ws1_end + 1;
            if (tpos >= len || !IsAsciiSpace(static_cast<unsigned char>(data[tpos]))) {
                ++i;
                continue;
            }
            size_t ws2_end = tpos;
            while (ws2_end < len && IsAsciiSpace(static_cast<unsigned char>(data[ws2_end]))) ++ws2_end;
            const size_t tok_end = ConsumeCliToken(data, len, ws2_end);
            if (tok_end > ws2_end) {
                stage1.append(data + cursor, ws1_end - cursor);
                stage1.append(kRedacted, kRedactedLen);
                cursor = tok_end;
                i = tok_end;
            } else {
                ++i;
            }
        }
        stage1.append(data + cursor, len - cursor);
    }

    // Pass 2: generic CLI key_pattern
    std::string stage2;
    {
        const char* data = stage1.data();
        const size_t len = stage1.size();
        stage2.reserve(len);
        size_t cursor = 0;
        for (size_t i = 0; i < len;) {
            const size_t kend = MatchKeyPattern(data, len, i);
            if (kend == std::string::npos || kend >= len || !IsAsciiSpace(static_cast<unsigned char>(data[kend]))) {
                ++i;
                continue;
            }
            size_t ws_end = kend;
            while (ws_end < len && IsAsciiSpace(static_cast<unsigned char>(data[ws_end]))) ++ws_end;
            const size_t mod_after = MatchModPrefix(data, len, ws_end);
            const size_t tok_start = (mod_after != std::string::npos) ? mod_after : ws_end;
            const size_t tok_end = ConsumeCliToken(data, len, tok_start);
            if (tok_end > tok_start) {
                stage2.append(data + cursor, tok_start - cursor);
                stage2.append(kRedacted, kRedactedLen);
                cursor = tok_end;
                i = tok_end;
            } else {
                ++i;
            }
        }
        stage2.append(data + cursor, len - cursor);
    }

    // Pass 3: JSON/dict ["']({key_pattern})["']\s*:\s*(val)
    std::string stage3;
    {
        const char* data = stage2.data();
        const size_t len = stage2.size();
        stage3.reserve(len);
        size_t cursor = 0;
        for (size_t i = 0; i < len;) {
            if (data[i] != '"' && data[i] != '\'') {
                ++i;
                continue;
            }
            const size_t kend = MatchKeyPattern(data, len, i + 1);
            if (kend == std::string::npos || kend >= len || (data[kend] != '"' && data[kend] != '\'')) {
                ++i;
                continue;
            }
            size_t p = kend + 1;
            while (p < len && IsAsciiSpace(static_cast<unsigned char>(data[p]))) ++p;
            if (p >= len || data[p] != ':') {
                ++i;
                continue;
            }
            ++p;
            while (p < len && IsAsciiSpace(static_cast<unsigned char>(data[p]))) ++p;
            size_t vend = p;
            if (p < len && (data[p] == '"' || data[p] == '\'')) {
                const char q = data[p];
                size_t j = p + 1;
                while (j < len && data[j] != q) ++j;
                vend = (j < len && data[j] == q) ? (j + 1) : p;
                if (vend == p) {
                    while (vend < len && data[vend] != ',' && data[vend] != '}' && data[vend] != '\r' && data[vend] != '\n') {
                        ++vend;
                    }
                }
            } else {
                while (vend < len && data[vend] != ',' && data[vend] != '}' && data[vend] != '\r' && data[vend] != '\n') {
                    ++vend;
                }
            }
            if (vend > p) {
                stage3.append(data + cursor, p - cursor);
                stage3.push_back('\'');
                stage3.append(kRedacted, kRedactedLen);
                stage3.push_back('\'');
                cursor = vend;
                i = vend;
            } else {
                ++i;
            }
        }
        stage3.append(data + cursor, len - cursor);
    }

    return stage3;
}

static std::string SanitizeRawTextAscii(std::string_view text) {
    if (text.empty() || !HasTrimmedContent(text)) {
        return std::string(text);
    }
    if (!NeedsSanitizeRawPass(text)) {
        return std::string(text);
    }
    std::string s = RedactNtpAuthKeys(text);
    s = RedactSnmpAuthPriv(s, false);
    s = RedactSnmpAuthPriv(s, true);
    s = RedactHttpHeaders(s);
    s = RedactCiscoAndCliAndJson(s);
    return SanitizeXmlSecretTextAscii(s);
}

// ---------------------------------------------------------------------------
// 4. Bulk scanners for source_reporting/sanitizer.py (ASCII fast path)
// ---------------------------------------------------------------------------

static bool ParseOctetStrict(const char* data, size_t start, size_t end, uint32_t& out) noexcept {
    const size_t n = end - start;
    if (n == 0 || n > 3) return false;
    if (n > 1 && data[start] == '0') return false;
    uint32_t v = 0;
    for (size_t i = start; i < end; ++i) {
        const unsigned char c = static_cast<unsigned char>(data[i]);
        if (!IsAsciiDigit(c)) return false;
        v = v * 10u + static_cast<uint32_t>(c - '0');
    }
    if (v > 255u) return false;
    out = v;
    return true;
}

static bool IsIPv4Netmask(uint32_t val) noexcept {
    if (val == 0u) return true;
    const uint32_t inv = (~val) & 0xFFFFFFFFu;
    return (inv & (inv + 1u)) == 0u;
}

static bool IsIPv4PrivatePy314(uint32_t a, uint32_t b, uint32_t c) noexcept {
    return (a == 0u) || (a == 10u) || (a == 172u && b >= 16u && b <= 31u) ||
           (a == 192u && b == 0u && c == 0u) || (a == 192u && b == 0u && c == 2u) ||
           (a == 192u && b == 168u) || (a == 198u && (b == 18u || b == 19u)) ||
           (a == 198u && b == 51u && c == 100u) || (a == 203u && b == 0u && c == 113u);
}

static inline bool IsEmailLocalChar(unsigned char c) noexcept {
    return IsAsciiAlpha(c) || IsAsciiDigit(c) || c == '.' || c == '_' || c == '%' || c == '+' || c == '-';
}

static inline bool IsDomainLabelChar(unsigned char c) noexcept {
    return IsAsciiAlpha(c) || IsAsciiDigit(c) || c == '-';
}

// ---------------------------------------------------------------------------
// Python bindings
// ---------------------------------------------------------------------------

PyObject* PyIsSensitiveKey(PyObject* /*self*/, PyObject* arg) {
    if (!PyUnicode_Check(arg)) {
        PyErr_SetString(PyExc_TypeError, "key must be str");
        return nullptr;
    }
    if (!PyUnicode_IS_ASCII(arg)) {
        Py_RETURN_NONE;
    }
    Py_ssize_t len = 0;
    const char* data = PyUnicode_AsUTF8AndSize(arg, &len);
    if (!data) {
        return nullptr;
    }
    if (IsSensitiveKeyAscii(std::string_view(data, static_cast<size_t>(len)))) {
        Py_RETURN_TRUE;
    }
    Py_RETURN_FALSE;
}

PyObject* PySanitizeXmlSecretText(PyObject* /*self*/, PyObject* arg) {
    if (!PyUnicode_Check(arg)) {
        PyErr_SetString(PyExc_TypeError, "text must be str");
        return nullptr;
    }
    if (!PyUnicode_IS_ASCII(arg)) {
        Py_RETURN_NONE;
    }
    Py_ssize_t len = 0;
    const char* data = PyUnicode_AsUTF8AndSize(arg, &len);
    if (!data) {
        return nullptr;
    }
    if (std::memchr(data, '<', static_cast<size_t>(len)) == nullptr) {
        Py_INCREF(arg);
        return arg;
    }
    const std::string res = SanitizeXmlSecretTextAscii(std::string_view(data, static_cast<size_t>(len)));
    return PyUnicode_FromStringAndSize(res.data(), static_cast<Py_ssize_t>(res.size()));
}

PyObject* PySanitizeRawText(PyObject* /*self*/, PyObject* arg) {
    if (!PyUnicode_Check(arg)) {
        PyErr_SetString(PyExc_TypeError, "text must be str");
        return nullptr;
    }
    if (!PyUnicode_IS_ASCII(arg)) {
        Py_RETURN_NONE;
    }
    Py_ssize_t len = 0;
    const char* data = PyUnicode_AsUTF8AndSize(arg, &len);
    if (!data) {
        return nullptr;
    }
    const std::string_view sv(data, static_cast<size_t>(len));
    if (sv.empty() || !HasTrimmedContent(sv) || !NeedsSanitizeRawPass(sv)) {
        Py_INCREF(arg);
        return arg;
    }
    const std::string res = SanitizeRawTextAscii(sv);
    return PyUnicode_FromStringAndSize(res.data(), static_cast<Py_ssize_t>(res.size()));
}

PyObject* PyScanIPv4Tokens(PyObject* /*self*/, PyObject* arg) {
    if (!PyUnicode_Check(arg)) {
        PyErr_SetString(PyExc_TypeError, "text must be str");
        return nullptr;
    }
    if (!PyUnicode_IS_ASCII(arg)) {
        Py_RETURN_NONE;
    }
    Py_ssize_t slen = 0;
    const char* data = PyUnicode_AsUTF8AndSize(arg, &slen);
    if (!data) {
        return nullptr;
    }
    const size_t len = static_cast<size_t>(slen);
    PyObject* out = PyList_New(0);
    if (!out) {
        return nullptr;
    }
    if (std::memchr(data, '.', len) == nullptr) {
        return out;
    }

    for (size_t i = 0; i < len;) {
        if (!IsAsciiDigit(static_cast<unsigned char>(data[i]))) {
            ++i;
            continue;
        }
        if (i > 0 && (IsAsciiDigit(static_cast<unsigned char>(data[i - 1])) || data[i - 1] == '.')) {
            while (i < len && IsAsciiDigit(static_cast<unsigned char>(data[i]))) ++i;
            continue;
        }
        uint32_t oct[4] = {0, 0, 0, 0};
        size_t p = i;
        bool ok = true;
        for (int k = 0; k < 4; ++k) {
            const size_t ostart = p;
            while (p < len && IsAsciiDigit(static_cast<unsigned char>(data[p])) && (p - ostart) < 3) ++p;
            if (!ParseOctetStrict(data, ostart, p, oct[k])) {
                ok = false;
                break;
            }
            if (k < 3) {
                if (p >= len || data[p] != '.') {
                    ok = false;
                    break;
                }
                ++p;
            }
        }
        if (!ok) {
            ++i;
            continue;
        }
        const size_t ip_end = p;
        int cidr = -1;
        size_t full_end = ip_end;
        if (p + 1 < len && data[p] == '/' && IsAsciiDigit(static_cast<unsigned char>(data[p + 1]))) {
            size_t cp = p + 1;
            int cv = 0;
            size_t cdigits = 0;
            while (cp < len && IsAsciiDigit(static_cast<unsigned char>(data[cp])) && cdigits < 2) {
                cv = cv * 10 + (data[cp] - '0');
                ++cp;
                ++cdigits;
            }
            if (cp >= len || (!IsAsciiDigit(static_cast<unsigned char>(data[cp])) && data[cp] != '.')) {
                if (cv <= 32) {
                    cidr = cv;
                    full_end = cp;
                } else {
                    i = cp;
                    continue;
                }
            } else {
                // (?![\d.]) rejects e.g. 1.2.3.4/123 or 1.2.3.4/12.3
                i = ip_end + 1;
                continue;
            }
        } else if (p < len && (IsAsciiDigit(static_cast<unsigned char>(data[p])) || data[p] == '.')) {
            i = ip_end + 1;
            continue;
        }

        const uint32_t val = (oct[0] << 24) | (oct[1] << 16) | (oct[2] << 8) | oct[3];
        if (IsIPv4Netmask(val) || oct[0] == 127u || (oct[0] == 169u && oct[1] == 254u) || oct[0] >= 224u) {
            i = full_end;
            continue;
        }
        const bool is_priv = IsIPv4PrivatePy314(oct[0], oct[1], oct[2]);
        if (!is_priv && oct[0] == 100u && (oct[1] & 0xC0u) == 64u) {
            i = full_end;
            continue;
        }

        PyObject* tup = Py_BuildValue(
            "(nns#iiiiiO)",
            static_cast<Py_ssize_t>(i),
            static_cast<Py_ssize_t>(full_end),
            data + i,
            static_cast<Py_ssize_t>(ip_end - i),
            cidr,
            static_cast<int>(oct[0]),
            static_cast<int>(oct[1]),
            static_cast<int>(oct[2]),
            static_cast<int>(oct[3]),
            is_priv ? Py_True : Py_False
        );
        if (!tup) {
            Py_DECREF(out);
            return nullptr;
        }
        if (PyList_Append(out, tup) < 0) {
            Py_DECREF(tup);
            Py_DECREF(out);
            return nullptr;
        }
        Py_DECREF(tup);
        i = full_end;
    }
    return out;
}

PyObject* PyScanEmailTokens(PyObject* /*self*/, PyObject* arg) {
    if (!PyUnicode_Check(arg)) {
        PyErr_SetString(PyExc_TypeError, "text must be str");
        return nullptr;
    }
    if (!PyUnicode_IS_ASCII(arg)) {
        Py_RETURN_NONE;
    }
    Py_ssize_t slen = 0;
    const char* data = PyUnicode_AsUTF8AndSize(arg, &slen);
    if (!data) {
        return nullptr;
    }
    const size_t len = static_cast<size_t>(slen);
    PyObject* out = PyList_New(0);
    if (!out) {
        return nullptr;
    }
    if (std::memchr(data, '@', len) == nullptr) {
        return out;
    }

    for (size_t i = 0; i < len;) {
        if (!IsEmailLocalChar(static_cast<unsigned char>(data[i])) || !IsWordBoundaryAt(data, len, i)) {
            ++i;
            continue;
        }
        size_t p = i;
        while (p < len && IsEmailLocalChar(static_cast<unsigned char>(data[p]))) ++p;
        if (p >= len || data[p] != '@' || p == i) {
            i = (p > i) ? p : (i + 1);
            continue;
        }
        const size_t dom_start = p + 1;
        size_t q = dom_start;
        size_t labels = 0;
        bool valid_dom = true;
        size_t last_valid_end = std::string::npos;
        while (q < len) {
            const size_t lstart = q;
            while (q < len && IsDomainLabelChar(static_cast<unsigned char>(data[q]))) ++q;
            if (q == lstart) {
                valid_dom = false;
                break;
            }
            ++labels;
            if (labels >= 2 && IsWordBoundaryAt(data, len, q)) {
                last_valid_end = q;
            }
            if (q < len && data[q] == '.') {
                ++q;
                continue;
            }
            break;
        }
        (void)valid_dom;
        if (last_valid_end == std::string::npos) {
            i = dom_start;
            continue;
        }
        PyObject* tup = Py_BuildValue(
            "(nns#s#)",
            static_cast<Py_ssize_t>(i),
            static_cast<Py_ssize_t>(last_valid_end),
            data + i,
            static_cast<Py_ssize_t>(last_valid_end - i),
            data + dom_start,
            static_cast<Py_ssize_t>(last_valid_end - dom_start)
        );
        if (!tup) {
            Py_DECREF(out);
            return nullptr;
        }
        if (PyList_Append(out, tup) < 0) {
            Py_DECREF(tup);
            Py_DECREF(out);
            return nullptr;
        }
        Py_DECREF(tup);
        i = last_valid_end;
    }
    return out;
}

PyObject* PyScanFqdnTokens(PyObject* /*self*/, PyObject* arg) {
    if (!PyUnicode_Check(arg)) {
        PyErr_SetString(PyExc_TypeError, "text must be str");
        return nullptr;
    }
    if (!PyUnicode_IS_ASCII(arg)) {
        Py_RETURN_NONE;
    }
    Py_ssize_t slen = 0;
    const char* data = PyUnicode_AsUTF8AndSize(arg, &slen);
    if (!data) {
        return nullptr;
    }
    const size_t len = static_cast<size_t>(slen);
    PyObject* out = PyList_New(0);
    if (!out) {
        return nullptr;
    }
    if (std::memchr(data, '.', len) == nullptr) {
        return out;
    }

    for (size_t i = 0; i < len;) {
        if (!IsDomainLabelChar(static_cast<unsigned char>(data[i])) || !IsWordBoundaryAt(data, len, i)) {
            ++i;
            continue;
        }
        size_t q = i;
        size_t dot_positions[64];
        size_t num_dots = 0;
        while (q < len) {
            const size_t lstart = q;
            while (q < len && IsDomainLabelChar(static_cast<unsigned char>(data[q])) && (q - lstart) < 63) ++q;
            if (q == lstart) break;
            if (q < len && data[q] == '.') {
                if (num_dots < 64) {
                    dot_positions[num_dots++] = q;
                }
                ++q;
                continue;
            }
            break;
        }
        bool matched_fqdn = false;
        for (size_t d = num_dots; d > 0; --d) {
            const size_t dot_pos = dot_positions[d - 1];
            const size_t tstart = dot_pos + 1;
            size_t tend = tstart;
            while (tend < len && IsAsciiAlpha(static_cast<unsigned char>(data[tend])) && (tend - tstart) < 24) ++tend;
            const size_t tlen = tend - tstart;
            if (tlen >= 2 && IsWordBoundaryAt(data, len, tend)) {
                PyObject* tup = Py_BuildValue(
                    "(nns#)",
                    static_cast<Py_ssize_t>(i),
                    static_cast<Py_ssize_t>(tend),
                    data + i,
                    static_cast<Py_ssize_t>(tend - i)
                );
                if (!tup) {
                    Py_DECREF(out);
                    return nullptr;
                }
                if (PyList_Append(out, tup) < 0) {
                    Py_DECREF(tup);
                    Py_DECREF(out);
                    return nullptr;
                }
                Py_DECREF(tup);
                i = tend;
                matched_fqdn = true;
                break;
            }
        }
        if (!matched_fqdn) {
            ++i;
        }
    }
    return out;
}

PyMethodDef kMethods[] = {
    {"is_sensitive_key", PyIsSensitiveKey, METH_O, "Fast ASCII check for sensitive key names."},
    {"sanitize_xml_secret_text", PySanitizeXmlSecretText, METH_O, "Fast single-pass XML secret redactor."},
    {"sanitize_raw_text", PySanitizeRawText, METH_O, "Fast single-pass CLI/JSON/XML secret redactor."},
    {"scan_ipv4_tokens", PyScanIPv4Tokens, METH_O, "Scan ASCII text for IPv4 tokens requiring anonymization."},
    {"scan_email_tokens", PyScanEmailTokens, METH_O, "Scan ASCII text for email tokens."},
    {"scan_fqdn_tokens", PyScanFqdnTokens, METH_O, "Scan ASCII text for FQDN tokens."},
    {nullptr, nullptr, 0, nullptr},
};

PyModuleDef kModule = {
    PyModuleDef_HEAD_INIT,
    "_sanitize_native",
    "Native C++17 secret sanitization and bulk token scanning helpers.",
    -1,
    kMethods,
};

}  // namespace

PyMODINIT_FUNC PyInit__sanitize_native(void) {
    return PyModule_Create(&kModule);
}

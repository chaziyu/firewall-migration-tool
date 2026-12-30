#include "tokenizer.h"

#include <cctype>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace fwmigrate::fortigate::parsing {

namespace {

inline bool EqualsIgnoreCaseAscii(std::string_view a, std::string_view lower_b) noexcept {
    if (a.size() != lower_b.size()) {
        return false;
    }
    for (size_t i = 0; i < a.size(); ++i) {
        unsigned char c = static_cast<unsigned char>(a[i]);
        if (c >= 'A' && c <= 'Z') {
            c = static_cast<unsigned char>(c + ('a' - 'A'));
        }
        if (static_cast<char>(c) != lower_b[i]) {
            return false;
        }
    }
    return true;
}

TokType ClassifyKeyword(std::string_view s) noexcept {
    switch (s.size()) {
        case 3:
            if (EqualsIgnoreCaseAscii(s, "set")) return TokType::SET;
            if (EqualsIgnoreCaseAscii(s, "end")) return TokType::END;
            break;
        case 4:
            if (EqualsIgnoreCaseAscii(s, "edit")) return TokType::EDIT;
            if (EqualsIgnoreCaseAscii(s, "next")) return TokType::NEXT;
            break;
        case 5:
            if (EqualsIgnoreCaseAscii(s, "unset")) return TokType::UNSET;
            break;
        case 6:
            if (EqualsIgnoreCaseAscii(s, "config")) return TokType::CONFIG;
            if (EqualsIgnoreCaseAscii(s, "append")) return TokType::APPEND;
            break;
        default:
            break;
    }
    return TokType::UNKNOWN;
}

inline bool IsSpaceTab(char c) noexcept {
    return c == ' ' || c == '\t';
}

inline bool IsAsciiWhitespace(char c) noexcept {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f';
}

std::string_view TrimAscii(std::string_view s) noexcept {
    while (!s.empty() && IsAsciiWhitespace(s.front())) {
        s.remove_prefix(1);
    }
    while (!s.empty() && IsAsciiWhitespace(s.back())) {
        s.remove_suffix(1);
    }
    return s;
}

void SplitWhitespaceParts(std::string_view line, std::vector<std::string>& out) {
    out.clear();
    size_t i = 0;
    const size_t n = line.size();
    while (i < n) {
        while (i < n && IsAsciiWhitespace(line[i])) {
            ++i;
        }
        if (i >= n) {
            break;
        }
        size_t j = i;
        while (j < n && !IsAsciiWhitespace(line[j])) {
            ++j;
        }
        out.emplace_back(line.substr(i, j - i));
        i = j;
    }
}

bool TrySplitSimpleQuoted(std::string_view line, std::vector<std::string>& out) {
    out.clear();
    size_t i = 0;
    const size_t n = line.size();
    while (i < n) {
        while (i < n && IsSpaceTab(line[i])) {
            ++i;
        }
        if (i >= n) {
            break;
        }
        if (line[i] == '"') {
            const size_t close = line.find('"', i + 1);
            if (close == std::string_view::npos) {
                return false;
            }
            if (close + 1 < n && !IsSpaceTab(line[close + 1])) {
                return false;
            }
            out.emplace_back(line.substr(i + 1, close - (i + 1)));
            i = close + 1;
        } else {
            size_t j = i;
            while (j < n && !IsSpaceTab(line[j])) {
                if (line[j] == '"' || line[j] == '\'' || line[j] == '\\' ||
                    line[j] == '\r' || line[j] == '\n' || line[j] == '\v' || line[j] == '\f') {
                    return false;
                }
                ++j;
            }
            out.emplace_back(line.substr(i, j - i));
            i = j;
        }
    }
    return true;
}

void ScanLexicalState(std::string_view text, char& quote, bool& escaped) noexcept {
    for (char ch : text) {
        if (escaped) {
            escaped = false;
            continue;
        }
        if (quote == '\'') {
            if (ch == '\'') {
                quote = '\0';
            }
            continue;
        }
        if (ch == '\\') {
            escaped = true;
        } else if (quote == '\0' && (ch == '"' || ch == '\'')) {
            quote = ch;
        } else if (quote == '"' && ch == '"') {
            quote = '\0';
        }
    }
}

// POSIX shlex(posix=True, whitespace_split=True, commenters="")
bool SplitShlexPosix(std::string_view cmd, std::vector<std::string>& out, std::string& err_msg) {
    out.clear();
    std::string current;
    bool has_token = false;
    char quote = '\0';
    bool escaped = false;

    for (size_t i = 0; i < cmd.size(); ++i) {
        const char ch = cmd[i];
        if (escaped) {
            if (quote == '"' && ch != '"' && ch != '\\') {
                current.push_back('\\');
            }
            if (ch != '\n' || quote != '\0') {
                current.push_back(ch);
            }
            escaped = false;
            has_token = true;
            continue;
        }
        if (quote == '\'') {
            if (ch == '\'') {
                quote = '\0';
            } else {
                current.push_back(ch);
            }
            has_token = true;
            continue;
        }
        if (quote == '"') {
            if (ch == '"') {
                quote = '\0';
            } else if (ch == '\\') {
                escaped = true;
            } else {
                current.push_back(ch);
            }
            has_token = true;
            continue;
        }
        if (IsAsciiWhitespace(ch)) {
            if (has_token) {
                out.push_back(std::move(current));
                current.clear();
                has_token = false;
            }
            continue;
        }
        if (ch == '\\') {
            escaped = true;
            has_token = true;
        } else if (ch == '"' || ch == '\'') {
            quote = ch;
            has_token = true;
        } else {
            current.push_back(ch);
            has_token = true;
        }
    }
    if (quote != '\0') {
        err_msg = "No closing quotation";
        return false;
    }
    if (escaped) {
        err_msg = "No escaped character";
        return false;
    }
    if (has_token) {
        out.push_back(std::move(current));
    }
    return true;
}

void EmitParts(const std::vector<std::string>& parts, Py_ssize_t line_no, std::vector<NativeToken>& tokens) {
    if (parts.empty()) {
        return;
    }
    tokens.push_back(NativeToken{ClassifyKeyword(parts[0]), parts[0], line_no});
    for (size_t i = 1; i < parts.size(); ++i) {
        tokens.push_back(NativeToken{TokType::STRING, parts[i], line_no});
    }
}

}  // namespace

bool TokenizeFortiGate(
    std::string_view text,
    std::vector<NativeToken>& tokens,
    std::string& out_err) {
    tokens.reserve(text.size() / 12 + 16);
    std::vector<std::string_view> logical_lines;
    Py_ssize_t start_line = 0;
    char quote = '\0';
    bool escaped = false;
    std::vector<std::string> parts;
    std::string logical_buf;

    size_t pos = 0;
    const size_t n = text.size();
    Py_ssize_t line_no = 1;

    while (pos < n) {
        size_t line_end = pos;
        while (line_end < n && text[line_end] != '\n' && text[line_end] != '\r') {
            ++line_end;
        }
        std::string_view physical_line(text.data() + pos, line_end - pos);
        bool has_newline = false;
        if (line_end < n) {
            has_newline = true;
            if (text[line_end] == '\r' && line_end + 1 < n && text[line_end + 1] == '\n') {
                pos = line_end + 2;
            } else {
                pos = line_end + 1;
            }
        } else {
            pos = n;
        }

        if (logical_lines.empty()) {
            std::string_view stripped = TrimAscii(physical_line);
            if (stripped.empty()) {
                ++line_no;
                continue;
            }
            if (stripped.front() == '#') {
                tokens.push_back(NativeToken{TokType::COMMENT, std::string(stripped), line_no});
                ++line_no;
                continue;
            }
            const bool has_special =
                physical_line.find('"') != std::string_view::npos ||
                physical_line.find('\'') != std::string_view::npos ||
                physical_line.find('\\') != std::string_view::npos;
            if (!has_special) {
                SplitWhitespaceParts(physical_line, parts);
                EmitParts(parts, line_no, tokens);
                ++line_no;
                continue;
            }
            if (physical_line.find('\'') == std::string_view::npos &&
                physical_line.find('\\') == std::string_view::npos &&
                TrySplitSimpleQuoted(physical_line, parts)) {
                EmitParts(parts, line_no, tokens);
                ++line_no;
                continue;
            }
            start_line = line_no;
        }

        logical_lines.push_back(physical_line);
        ScanLexicalState(physical_line, quote, escaped);
        if (has_newline && escaped) {
            escaped = false;
        }
        if (quote != '\0' || escaped) {
            ++line_no;
            continue;
        }

        logical_buf.clear();
        for (size_t i = 0; i < logical_lines.size(); ++i) {
            if (i > 0) {
                logical_buf.push_back('\n');
            }
            logical_buf.append(logical_lines[i]);
        }
        std::string err_msg;
        if (!SplitShlexPosix(logical_buf, parts, err_msg)) {
            out_err = "Malformed syntax at line " + std::to_string(start_line) + ": " + err_msg;
            return false;
        }
        EmitParts(parts, start_line, tokens);
        logical_lines.clear();
        start_line = 0;
        quote = '\0';
        escaped = false;
        ++line_no;
    }

    if (!logical_lines.empty()) {
        logical_buf.clear();
        for (size_t i = 0; i < logical_lines.size(); ++i) {
            if (i > 0) {
                logical_buf.push_back('\n');
            }
            logical_buf.append(logical_lines[i]);
        }
        tokens.push_back(NativeToken{TokType::UNKNOWN, std::move(logical_buf), start_line});
    }
    return true;
}

}  // namespace fwmigrate::fortigate::parsing

#include "json.h"

#include <cctype>
#include <cstdio>
#include <sstream>

namespace fwmigrate::launcher {

bool JsonParser::Parse(JsonValue& out) {
    SkipWs();
    if (!ParseValue(out)) return false;
    SkipWs();
    return pos_ == src_.size();
}

void JsonParser::SkipWs() {
    while (pos_ < src_.size()) {
        char c = src_[pos_];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            ++pos_;
        } else {
            break;
        }
    }
}

bool JsonParser::ParseValue(JsonValue& out) {
    SkipWs();
    if (pos_ >= src_.size()) return false;
    char c = src_[pos_];
    if (c == '{') return ParseObject(out);
    if (c == '[') return ParseArray(out);
    if (c == '"') {
        std::string s;
        if (!ParseString(s)) return false;
        out = JsonValue::MakeString(std::move(s));
        return true;
    }
    if (c == 't' && src_.compare(pos_, 4, "true") == 0) {
        pos_ += 4;
        out = JsonValue::MakeBool(true);
        return true;
    }
    if (c == 'f' && src_.compare(pos_, 5, "false") == 0) {
        pos_ += 5;
        out = JsonValue::MakeBool(false);
        return true;
    }
    if (c == 'n' && src_.compare(pos_, 4, "null") == 0) {
        pos_ += 4;
        out = JsonValue::MakeNull();
        return true;
    }
    if (c == '-' || std::isdigit(static_cast<unsigned char>(c))) {
        return ParseNumber(out);
    }
    return false;
}

void JsonParser::AppendUtf8(std::string& out, uint32_t cp) {
    if (cp <= 0x7F) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FF) {
        out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp <= 0xFFFF) {
        out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else {
        out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
}

bool JsonParser::ParseHex4(uint32_t& code) {
    if (pos_ + 4 > src_.size()) return false;
    code = 0;
    for (int i = 0; i < 4; ++i) {
        char c = src_[pos_++];
        code <<= 4;
        if (c >= '0' && c <= '9') code |= static_cast<uint32_t>(c - '0');
        else if (c >= 'a' && c <= 'f') code |= static_cast<uint32_t>(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') code |= static_cast<uint32_t>(c - 'A' + 10);
        else return false;
    }
    return true;
}

bool JsonParser::ParseString(std::string& out) {
    if (pos_ >= src_.size() || src_[pos_] != '"') return false;
    ++pos_;
    out.clear();
    while (pos_ < src_.size()) {
        char c = src_[pos_++];
        if (c == '"') return true;
        if (c == '\\') {
            if (pos_ >= src_.size()) return false;
            char esc = src_[pos_++];
            switch (esc) {
                case '"': out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/': out.push_back('/'); break;
                case 'b': out.push_back('\b'); break;
                case 'f': out.push_back('\f'); break;
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                case 'u': {
                    uint32_t cp = 0;
                    if (!ParseHex4(cp)) return false;
                    if (cp >= 0xD800 && cp <= 0xDBFF && pos_ + 2 <= src_.size() &&
                        src_[pos_] == '\\' && src_[pos_ + 1] == 'u') {
                        size_t saved = pos_;
                        pos_ += 2;
                        uint32_t low = 0;
                        if (ParseHex4(low) && low >= 0xDC00 && low <= 0xDFFF) {
                            cp = 0x10000 + (((cp - 0xD800) << 10) | (low - 0xDC00));
                        } else {
                            pos_ = saved;
                        }
                    }
                    AppendUtf8(out, cp);
                    break;
                }
                default: return false;
            }
        } else {
            out.push_back(c);
        }
    }
    return false;
}

bool JsonParser::ParseNumber(JsonValue& out) {
    size_t start = pos_;
    if (src_[pos_] == '-') ++pos_;
    if (pos_ >= src_.size()) return false;
    if (src_[pos_] == '0') {
        ++pos_;
    } else if (std::isdigit(static_cast<unsigned char>(src_[pos_]))) {
        while (pos_ < src_.size() && std::isdigit(static_cast<unsigned char>(src_[pos_]))) ++pos_;
    } else {
        return false;
    }
    bool is_float = false;
    if (pos_ < src_.size() && src_[pos_] == '.') {
        is_float = true;
        ++pos_;
        if (pos_ >= src_.size() || !std::isdigit(static_cast<unsigned char>(src_[pos_]))) return false;
        while (pos_ < src_.size() && std::isdigit(static_cast<unsigned char>(src_[pos_]))) ++pos_;
    }
    if (pos_ < src_.size() && (src_[pos_] == 'e' || src_[pos_] == 'E')) {
        is_float = true;
        ++pos_;
        if (pos_ < src_.size() && (src_[pos_] == '+' || src_[pos_] == '-')) ++pos_;
        if (pos_ >= src_.size() || !std::isdigit(static_cast<unsigned char>(src_[pos_]))) return false;
        while (pos_ < src_.size() && std::isdigit(static_cast<unsigned char>(src_[pos_]))) ++pos_;
    }
    std::string token = src_.substr(start, pos_ - start);
    if (!is_float) {
        try {
            out = JsonValue::MakeInt(std::stoll(token));
            return true;
        } catch (...) {
            is_float = true;
        }
    }
    try {
        out.type = JsonValue::Type::Double;
        out.double_val = std::stod(token);
        return true;
    } catch (...) {
        return false;
    }
}

bool JsonParser::ParseArray(JsonValue& out) {
    ++pos_;  // '['
    out = JsonValue{};
    out.type = JsonValue::Type::Array;
    SkipWs();
    if (pos_ < src_.size() && src_[pos_] == ']') {
        ++pos_;
        return true;
    }
    while (pos_ < src_.size()) {
        JsonValue elem;
        if (!ParseValue(elem)) return false;
        out.arr_val.push_back(std::move(elem));
        SkipWs();
        if (pos_ >= src_.size()) return false;
        if (src_[pos_] == ']') {
            ++pos_;
            return true;
        }
        if (src_[pos_] != ',') return false;
        ++pos_;
    }
    return false;
}

bool JsonParser::ParseObject(JsonValue& out) {
    ++pos_;  // '{'
    out = JsonValue::MakeObject();
    SkipWs();
    if (pos_ < src_.size() && src_[pos_] == '}') {
        ++pos_;
        return true;
    }
    while (pos_ < src_.size()) {
        SkipWs();
        std::string key;
        if (!ParseString(key)) return false;
        SkipWs();
        if (pos_ >= src_.size() || src_[pos_] != ':') return false;
        ++pos_;
        JsonValue val;
        if (!ParseValue(val)) return false;
        out.obj_val[std::move(key)] = std::move(val);
        SkipWs();
        if (pos_ >= src_.size()) return false;
        if (src_[pos_] == '}') {
            ++pos_;
            return true;
        }
        if (src_[pos_] != ',') return false;
        ++pos_;
    }
    return false;
}

std::string JsonEscape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    out.push_back('"');
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[7];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    out.push_back('"');
    return out;
}

std::string JsonSerialize(const JsonValue& v, int indent, int depth) {
    switch (v.type) {
        case JsonValue::Type::Null: return "null";
        case JsonValue::Type::Bool: return v.bool_val ? "true" : "false";
        case JsonValue::Type::Int: return std::to_string(v.int_val);
        case JsonValue::Type::Double: {
            std::ostringstream oss;
            oss << v.double_val;
            return oss.str();
        }
        case JsonValue::Type::String: return JsonEscape(v.str_val);
        case JsonValue::Type::Array: {
            if (v.arr_val.empty()) return "[]";
            std::string out = "[";
            for (size_t i = 0; i < v.arr_val.size(); ++i) {
                if (i > 0) out += ",";
                out += JsonSerialize(v.arr_val[i], indent, depth + 1);
            }
            out += "]";
            return out;
        }
        case JsonValue::Type::Object: {
            if (v.obj_val.empty()) return "{}";
            std::string out = "{";
            bool first = true;
            for (const auto& [k, val] : v.obj_val) {
                if (!first) out += ",";
                first = false;
                if (indent >= 0) {
                    out += "\n" + std::string(static_cast<size_t>((depth + 1) * indent), ' ');
                }
                out += JsonEscape(k);
                out += (indent >= 0) ? ": " : ":";
                out += JsonSerialize(val, indent, depth + 1);
            }
            if (indent >= 0) {
                out += "\n" + std::string(static_cast<size_t>(depth * indent), ' ');
            }
            out += "}";
            return out;
        }
    }
    return "null";
}

}  // namespace fwmigrate::launcher

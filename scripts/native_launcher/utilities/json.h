#pragma once

#include <cstdint>
#include <map>
#include <string>
#include <utility>
#include <vector>

namespace fwmigrate::launcher {

struct JsonValue {
    enum class Type { Null, Bool, Int, Double, String, Array, Object };

    Type type = Type::Null;
    bool bool_val = false;
    int64_t int_val = 0;
    double double_val = 0.0;
    std::string str_val;
    std::vector<JsonValue> arr_val;
    std::map<std::string, JsonValue> obj_val;

    static JsonValue MakeNull() { return JsonValue{}; }
    static JsonValue MakeBool(bool v) {
        JsonValue j;
        j.type = Type::Bool;
        j.bool_val = v;
        return j;
    }
    static JsonValue MakeInt(int64_t v) {
        JsonValue j;
        j.type = Type::Int;
        j.int_val = v;
        j.double_val = static_cast<double>(v);
        return j;
    }
    static JsonValue MakeString(std::string v) {
        JsonValue j;
        j.type = Type::String;
        j.str_val = std::move(v);
        return j;
    }
    static JsonValue MakeObject() {
        JsonValue j;
        j.type = Type::Object;
        return j;
    }

    const JsonValue* Get(const std::string& key) const {
        if (type != Type::Object) return nullptr;
        auto it = obj_val.find(key);
        return it == obj_val.end() ? nullptr : &it->second;
    }

    std::string GetString(const std::string& key, const std::string& fallback = "") const {
        const JsonValue* v = Get(key);
        if (v && v->type == Type::String) return v->str_val;
        return fallback;
    }

    bool GetBool(const std::string& key, bool fallback = false) const {
        const JsonValue* v = Get(key);
        if (v && v->type == Type::Bool) return v->bool_val;
        return fallback;
    }

    int64_t GetInt(const std::string& key, int64_t fallback = 0) const {
        const JsonValue* v = Get(key);
        if (!v) return fallback;
        if (v->type == Type::Int) return v->int_val;
        if (v->type == Type::Double) return static_cast<int64_t>(v->double_val);
        return fallback;
    }
};

class JsonParser {
public:
    explicit JsonParser(const std::string& src) : src_(src) {}
    bool Parse(JsonValue& out);

private:
    const std::string& src_;
    size_t pos_ = 0;

    void SkipWs();
    bool ParseValue(JsonValue& out);
    static void AppendUtf8(std::string& out, uint32_t cp);
    bool ParseHex4(uint32_t& code);
    bool ParseString(std::string& out);
    bool ParseNumber(JsonValue& out);
    bool ParseArray(JsonValue& out);
    bool ParseObject(JsonValue& out);
};

std::string JsonEscape(const std::string& s);
std::string JsonSerialize(const JsonValue& v, int indent = -1, int depth = 0);

}  // namespace fwmigrate::launcher

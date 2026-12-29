#pragma once

// Pure C++17 RFC-8259 JSON parser & serializer (platform-agnostic, zero OS deps).

#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <string>
#include <utility>
#include <vector>

namespace synccrest::core {

enum class JsonType {
    Null = 0,
    Bool,
    Int,
    Double,
    String,
    Array,
    Object
};

struct JsonValue {
    using Array = std::vector<JsonValue>;
    using Object = std::map<std::string, JsonValue>;

    JsonType type = JsonType::Null;
    bool boolVal = false;
    int64_t intVal = 0;
    double doubleVal = 0.0;
    std::string stringVal;
    Array arrayVal;
    Object objectVal;

    JsonValue() = default;
    JsonValue(std::nullptr_t) : type(JsonType::Null) {}
    JsonValue(bool b) : type(JsonType::Bool), boolVal(b) {}
    JsonValue(int i) : type(JsonType::Int), intVal(i) {}
    JsonValue(int64_t i) : type(JsonType::Int), intVal(i) {}
    JsonValue(uint64_t u) : type(JsonType::Int), intVal(static_cast<int64_t>(u)) {}
    JsonValue(double d) : type(JsonType::Double), doubleVal(d) {}
    JsonValue(const char *s) : type(JsonType::String), stringVal(s ? s : "") {}
    JsonValue(std::string s) : type(JsonType::String), stringVal(std::move(s)) {}
    JsonValue(Array a) : type(JsonType::Array), arrayVal(std::move(a)) {}
    JsonValue(Object o) : type(JsonType::Object), objectVal(std::move(o)) {}

    static JsonValue MakeObject() {
        JsonValue v;
        v.type = JsonType::Object;
        return v;
    }

    static JsonValue MakeArray() {
        JsonValue v;
        v.type = JsonType::Array;
        return v;
    }

    bool IsNull() const { return type == JsonType::Null; }
    bool IsBool() const { return type == JsonType::Bool; }
    bool IsInt() const { return type == JsonType::Int; }
    bool IsNumber() const { return type == JsonType::Int || type == JsonType::Double; }
    bool IsString() const { return type == JsonType::String; }
    bool IsArray() const { return type == JsonType::Array; }
    bool IsObject() const { return type == JsonType::Object; }

    double AsDouble(double fallback = 0.0) const {
        if (type == JsonType::Double) return doubleVal;
        if (type == JsonType::Int) return static_cast<double>(intVal);
        return fallback;
    }

    int64_t AsInt(int64_t fallback = 0) const {
        if (type == JsonType::Int) return intVal;
        if (type == JsonType::Double) return static_cast<int64_t>(doubleVal);
        return fallback;
    }

    bool AsBool(bool fallback = false) const {
        return type == JsonType::Bool ? boolVal : fallback;
    }

    const std::string &AsString() const {
        static const std::string kEmpty;
        return type == JsonType::String ? stringVal : kEmpty;
    }

    const JsonValue *Get(const std::string &key) const {
        if (type != JsonType::Object) return nullptr;
        auto it = objectVal.find(key);
        return it == objectVal.end() ? nullptr : &it->second;
    }

    JsonValue &operator[](const std::string &key) {
        if (type != JsonType::Object) {
            type = JsonType::Object;
            objectVal.clear();
        }
        return objectVal[key];
    }

    std::string GetString(const std::string &key, const std::string &fallback = "") const {
        const JsonValue *v = Get(key);
        return (v && v->IsString()) ? v->stringVal : fallback;
    }

    int64_t GetInt(const std::string &key, int64_t fallback = 0) const {
        const JsonValue *v = Get(key);
        return (v && v->IsNumber()) ? v->AsInt(fallback) : fallback;
    }

    double GetDouble(const std::string &key, double fallback = 0.0) const {
        const JsonValue *v = Get(key);
        return (v && v->IsNumber()) ? v->AsDouble(fallback) : fallback;
    }

    bool GetBool(const std::string &key, bool fallback = false) const {
        const JsonValue *v = Get(key);
        return (v && v->IsBool()) ? v->boolVal : fallback;
    }
};

namespace detail_json {

constexpr int kMaxDepth = 64;

inline void AppendUtf8(std::string &out, uint32_t cp) {
    if (cp <= 0x7Fu) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FFu) {
        out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0xFFFFu) {
        out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0x10FFFFu) {
        out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    }
}

class Parser {
public:
    explicit Parser(const std::string &src) : s_(src) {}

    bool Parse(JsonValue &out, std::string *err) {
        SkipWs();
        if (!ParseValue(out, 0)) {
            if (err) *err = err_;
            return false;
        }
        SkipWs();
        if (pos_ != s_.size()) {
            Fail("Unexpected trailing characters");
            if (err) *err = err_;
            return false;
        }
        return true;
    }

private:
    const std::string &s_;
    size_t pos_ = 0;
    std::string err_;

    void Fail(const std::string &msg) {
        if (err_.empty()) {
            err_ = msg + " at offset " + std::to_string(pos_);
        }
    }

    void SkipWs() {
        while (pos_ < s_.size()) {
            unsigned char c = static_cast<unsigned char>(s_[pos_]);
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                ++pos_;
            } else {
                break;
            }
        }
    }

    bool ParseValue(JsonValue &out, int depth) {
        if (depth > kMaxDepth) {
            Fail("Maximum nesting depth exceeded");
            return false;
        }
        SkipWs();
        if (pos_ >= s_.size()) {
            Fail("Unexpected end of input");
            return false;
        }
        char c = s_[pos_];
        if (c == 'n') return ParseLiteral("null", JsonValue(nullptr), out);
        if (c == 't') return ParseLiteral("true", JsonValue(true), out);
        if (c == 'f') return ParseLiteral("false", JsonValue(false), out);
        if (c == '"') {
            std::string str;
            if (!ParseString(str)) return false;
            out = JsonValue(std::move(str));
            return true;
        }
        if (c == '[') return ParseArray(out, depth + 1);
        if (c == '{') return ParseObject(out, depth + 1);
        if (c == '-' || (c >= '0' && c <= '9')) return ParseNumber(out);
        Fail("Unexpected character");
        return false;
    }

    bool ParseLiteral(const char *lit, const JsonValue &val, JsonValue &out) {
        size_t i = 0;
        while (lit[i] != '\0') {
            if (pos_ >= s_.size() || s_[pos_] != lit[i]) {
                Fail(std::string("Expected literal ") + lit);
                return false;
            }
            ++pos_;
            ++i;
        }
        out = val;
        return true;
    }

    bool ParseHex4(uint32_t &out) {
        if (pos_ + 4 > s_.size()) {
            Fail("Incomplete unicode escape");
            return false;
        }
        uint32_t val = 0;
        for (int i = 0; i < 4; ++i) {
            char c = s_[pos_++];
            val <<= 4;
            if (c >= '0' && c <= '9') {
                val |= static_cast<uint32_t>(c - '0');
            } else if (c >= 'a' && c <= 'f') {
                val |= static_cast<uint32_t>(10 + (c - 'a'));
            } else if (c >= 'A' && c <= 'F') {
                val |= static_cast<uint32_t>(10 + (c - 'A'));
            } else {
                Fail("Invalid hex digit in unicode escape");
                return false;
            }
        }
        out = val;
        return true;
    }

    bool ParseString(std::string &out) {
        if (pos_ >= s_.size() || s_[pos_] != '"') {
            Fail("Expected '\"'");
            return false;
        }
        ++pos_;
        out.clear();
        while (pos_ < s_.size()) {
            unsigned char c = static_cast<unsigned char>(s_[pos_++]);
            if (c == '"') {
                return true;
            }
            if (c < 0x20u) {
                Fail("Unescaped control character in string");
                return false;
            }
            if (c != '\\') {
                out.push_back(static_cast<char>(c));
                continue;
            }
            if (pos_ >= s_.size()) {
                Fail("Unterminated escape sequence");
                return false;
            }
            char esc = s_[pos_++];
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
                    if (cp >= 0xD800u && cp <= 0xDBFFu) {
                        if (pos_ + 2 <= s_.size() && s_[pos_] == '\\' && s_[pos_ + 1] == 'u') {
                            pos_ += 2;
                            uint32_t low = 0;
                            if (!ParseHex4(low)) return false;
                            if (low >= 0xDC00u && low <= 0xDFFFu) {
                                cp = 0x10000u + (((cp - 0xD800u) << 10) | (low - 0xDC00u));
                            } else {
                                Fail("Invalid low surrogate");
                                return false;
                            }
                        } else {
                            Fail("Missing low surrogate");
                            return false;
                        }
                    }
                    AppendUtf8(out, cp);
                    break;
                }
                default:
                    Fail("Invalid escape character");
                    return false;
            }
        }
        Fail("Unterminated string");
        return false;
    }

    bool ParseNumber(JsonValue &out) {
        size_t start = pos_;
        if (s_[pos_] == '-') ++pos_;
        if (pos_ >= s_.size()) {
            Fail("Invalid number");
            return false;
        }
        if (s_[pos_] == '0') {
            ++pos_;
        } else if (s_[pos_] >= '1' && s_[pos_] <= '9') {
            while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') ++pos_;
        } else {
            Fail("Invalid number");
            return false;
        }

        bool isFloat = false;
        if (pos_ < s_.size() && s_[pos_] == '.') {
            isFloat = true;
            ++pos_;
            if (pos_ >= s_.size() || !(s_[pos_] >= '0' && s_[pos_] <= '9')) {
                Fail("Invalid fractional number");
                return false;
            }
            while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') ++pos_;
        }
        if (pos_ < s_.size() && (s_[pos_] == 'e' || s_[pos_] == 'E')) {
            isFloat = true;
            ++pos_;
            if (pos_ < s_.size() && (s_[pos_] == '+' || s_[pos_] == '-')) ++pos_;
            if (pos_ >= s_.size() || !(s_[pos_] >= '0' && s_[pos_] <= '9')) {
                Fail("Invalid exponent");
                return false;
            }
            while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') ++pos_;
        }

        std::string tok = s_.substr(start, pos_ - start);
        if (!isFloat) {
            char *endPtr = nullptr;
            long long v = std::strtoll(tok.c_str(), &endPtr, 10);
            if (endPtr == tok.c_str() + tok.size()) {
                out = JsonValue(static_cast<int64_t>(v));
                return true;
            }
        }
        char *endPtr = nullptr;
        double d = std::strtod(tok.c_str(), &endPtr);
        if (endPtr != tok.c_str() + tok.size() || !std::isfinite(d)) {
            Fail("Number out of range");
            return false;
        }
        out = JsonValue(d);
        return true;
    }

    bool ParseArray(JsonValue &out, int depth) {
        ++pos_;  // '['
        out = JsonValue::MakeArray();
        SkipWs();
        if (pos_ < s_.size() && s_[pos_] == ']') {
            ++pos_;
            return true;
        }
        while (true) {
            JsonValue elem;
            if (!ParseValue(elem, depth)) return false;
            out.arrayVal.push_back(std::move(elem));
            SkipWs();
            if (pos_ >= s_.size()) {
                Fail("Unterminated array");
                return false;
            }
            if (s_[pos_] == ']') {
                ++pos_;
                return true;
            }
            if (s_[pos_] != ',') {
                Fail("Expected ',' or ']' in array");
                return false;
            }
            ++pos_;
        }
    }

    bool ParseObject(JsonValue &out, int depth) {
        ++pos_;  // '{'
        out = JsonValue::MakeObject();
        SkipWs();
        if (pos_ < s_.size() && s_[pos_] == '}') {
            ++pos_;
            return true;
        }
        while (true) {
            SkipWs();
            std::string key;
            if (!ParseString(key)) return false;
            SkipWs();
            if (pos_ >= s_.size() || s_[pos_] != ':') {
                Fail("Expected ':' after object key");
                return false;
            }
            ++pos_;
            JsonValue val;
            if (!ParseValue(val, depth)) return false;
            out.objectVal[std::move(key)] = std::move(val);
            SkipWs();
            if (pos_ >= s_.size()) {
                Fail("Unterminated object");
                return false;
            }
            if (s_[pos_] == '}') {
                ++pos_;
                return true;
            }
            if (s_[pos_] != ',') {
                Fail("Expected ',' or '}' in object");
                return false;
            }
            ++pos_;
        }
    }
};

inline void EscapeJsonString(std::string &out, const std::string &s) {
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
                if (c < 0x20u) {
                    char buf[8]{};
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    out.push_back('"');
}

inline void AppendIndent(std::string &out, int level) {
    out.append(static_cast<size_t>(level) * 2u, ' ');
}

inline void SerializeValue(std::string &out, const JsonValue &v, bool pretty, int indent) {
    switch (v.type) {
        case JsonType::Null:
            out += "null";
            break;
        case JsonType::Bool:
            out += v.boolVal ? "true" : "false";
            break;
        case JsonType::Int:
            out += std::to_string(v.intVal);
            break;
        case JsonType::Double: {
            if (!std::isfinite(v.doubleVal)) {
                out += "null";
            } else {
                char buf[64]{};
                std::snprintf(buf, sizeof(buf), "%.10g", v.doubleVal);
                out += buf;
            }
            break;
        }
        case JsonType::String:
            EscapeJsonString(out, v.stringVal);
            break;
        case JsonType::Array: {
            if (v.arrayVal.empty()) {
                out += "[]";
                break;
            }
            out.push_back('[');
            if (pretty) out.push_back('\n');
            for (size_t i = 0; i < v.arrayVal.size(); ++i) {
                if (i > 0) {
                    out.push_back(',');
                    if (pretty) out.push_back('\n');
                }
                if (pretty) AppendIndent(out, indent + 1);
                SerializeValue(out, v.arrayVal[i], pretty, indent + 1);
            }
            if (pretty) {
                out.push_back('\n');
                AppendIndent(out, indent);
            }
            out.push_back(']');
            break;
        }
        case JsonType::Object: {
            if (v.objectVal.empty()) {
                out += "{}";
                break;
            }
            out.push_back('{');
            if (pretty) out.push_back('\n');
            bool first = true;
            for (const auto &kv : v.objectVal) {
                if (!first) {
                    out.push_back(',');
                    if (pretty) out.push_back('\n');
                }
                first = false;
                if (pretty) AppendIndent(out, indent + 1);
                EscapeJsonString(out, kv.first);
                out += pretty ? ": " : ":";
                SerializeValue(out, kv.second, pretty, indent + 1);
            }
            if (pretty) {
                out.push_back('\n');
                AppendIndent(out, indent);
            }
            out.push_back('}');
            break;
        }
    }
}

}  // namespace detail_json

inline bool ParseJson(const std::string &src, JsonValue &out, std::string *err = nullptr) {
    detail_json::Parser p(src);
    return p.Parse(out, err);
}

inline std::string SerializeJson(const JsonValue &v, bool pretty = false) {
    std::string out;
    out.reserve(128);
    detail_json::SerializeValue(out, v, pretty, 0);
    return out;
}

}  // namespace synccrest::core

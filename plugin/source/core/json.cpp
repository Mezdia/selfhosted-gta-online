#include "lso/json.hpp"

#include <cctype>
#include <cstdlib>
#include <stdexcept>

namespace lso::json {

const Value* Value::find(const std::string& key) const {
    if (type != Type::Object) return nullptr;
    for (const auto& entry : object) {
        if (entry.first == key) return &entry.second;
    }
    return nullptr;
}

const std::string* Value::getString(const std::string& key) const {
    const Value* value = find(key);
    return value && value->type == Type::String ? &value->string : nullptr;
}

const std::vector<Value>* Value::getArray(const std::string& key) const {
    const Value* value = find(key);
    return value && value->type == Type::Array ? &value->array : nullptr;
}

bool Value::getBool(const std::string& key, bool fallback) const {
    const Value* value = find(key);
    return value && value->type == Type::Boolean ? value->boolean : fallback;
}

namespace {

class Parser {
public:
    explicit Parser(const std::string& text) : text_(text) {}

    Value parseDocument() {
        skipWhitespace();
        Value value = parseValue();
        skipWhitespace();
        if (position_ != text_.size()) {
            fail("unexpected trailing data");
        }
        return value;
    }

private:
    const std::string& text_;
    std::size_t position_ = 0;

    [[noreturn]] void fail(const std::string& message) const {
        throw std::runtime_error("JSON error at byte " + std::to_string(position_) + ": " + message);
    }

    char peek() const {
        if (position_ >= text_.size()) fail("unexpected end of input");
        return text_[position_];
    }

    char get() {
        const char value = peek();
        ++position_;
        return value;
    }

    void skipWhitespace() {
        while (position_ < text_.size() &&
               std::isspace(static_cast<unsigned char>(text_[position_]))) {
            ++position_;
        }
    }

    void expect(char expected) {
        if (get() != expected) fail(std::string("expected '") + expected + "'");
    }

    Value parseValue() {
        skipWhitespace();
        switch (peek()) {
            case '{': return parseObject();
            case '[': return parseArray();
            case '"': {
                Value value;
                value.type = Type::String;
                value.string = parseString();
                return value;
            }
            case 't': return parseLiteral("true", true);
            case 'f': return parseLiteral("false", false);
            case 'n': return parseNull();
            default: return parseNumber();
        }
    }

    Value parseLiteral(const char* literal, bool boolean) {
        for (const char* cursor = literal; *cursor; ++cursor) {
            if (get() != *cursor) fail("invalid literal");
        }
        Value value;
        value.type = Type::Boolean;
        value.boolean = boolean;
        return value;
    }

    Value parseNull() {
        for (const char* cursor = "null"; *cursor; ++cursor) {
            if (get() != *cursor) fail("invalid null literal");
        }
        return Value{};
    }

    Value parseNumber() {
        const std::size_t start = position_;
        if (peek() == '-') ++position_;

        while (position_ < text_.size() &&
               std::isdigit(static_cast<unsigned char>(text_[position_]))) {
            ++position_;
        }
        if (position_ < text_.size() && text_[position_] == '.') {
            ++position_;
            while (position_ < text_.size() &&
                   std::isdigit(static_cast<unsigned char>(text_[position_]))) {
                ++position_;
            }
        }
        if (position_ < text_.size() && (text_[position_] == 'e' || text_[position_] == 'E')) {
            ++position_;
            if (position_ < text_.size() && (text_[position_] == '+' || text_[position_] == '-')) {
                ++position_;
            }
            while (position_ < text_.size() &&
                   std::isdigit(static_cast<unsigned char>(text_[position_]))) {
                ++position_;
            }
        }

        if (position_ == start) fail("expected a value");

        Value value;
        value.type = Type::Number;
        value.number = std::strtod(text_.c_str() + start, nullptr);
        return value;
    }

    std::string parseString() {
        expect('"');
        std::string result;

        auto appendUtf8 = [&result](unsigned codePoint) {
            if (codePoint <= 0x7F) {
                result.push_back(static_cast<char>(codePoint));
            } else if (codePoint <= 0x7FF) {
                result.push_back(static_cast<char>(0xC0 | (codePoint >> 6)));
                result.push_back(static_cast<char>(0x80 | (codePoint & 0x3F)));
            } else if (codePoint <= 0xFFFF) {
                result.push_back(static_cast<char>(0xE0 | (codePoint >> 12)));
                result.push_back(static_cast<char>(0x80 | ((codePoint >> 6) & 0x3F)));
                result.push_back(static_cast<char>(0x80 | (codePoint & 0x3F)));
            } else {
                result.push_back(static_cast<char>(0xF0 | (codePoint >> 18)));
                result.push_back(static_cast<char>(0x80 | ((codePoint >> 12) & 0x3F)));
                result.push_back(static_cast<char>(0x80 | ((codePoint >> 6) & 0x3F)));
                result.push_back(static_cast<char>(0x80 | (codePoint & 0x3F)));
            }
        };

        auto readHexEscape = [this]() -> unsigned {
            unsigned codePoint = 0;
            for (int index = 0; index < 4; ++index) {
                const char digit = get();
                codePoint <<= 4;
                if (digit >= '0' && digit <= '9') codePoint |= digit - '0';
                else if (digit >= 'a' && digit <= 'f') codePoint |= digit - 'a' + 10;
                else if (digit >= 'A' && digit <= 'F') codePoint |= digit - 'A' + 10;
                else fail("invalid unicode escape");
            }
            return codePoint;
        };

        while (true) {
            const char value = get();
            if (value == '"') break;
            if (static_cast<unsigned char>(value) < 0x20) fail("control character in string");

            if (value != '\\') {
                result.push_back(value);
                continue;
            }

            const char escape = get();
            switch (escape) {
                case '"': result.push_back('"'); break;
                case '\\': result.push_back('\\'); break;
                case '/': result.push_back('/'); break;
                case 'b': result.push_back('\b'); break;
                case 'f': result.push_back('\f'); break;
                case 'n': result.push_back('\n'); break;
                case 'r': result.push_back('\r'); break;
                case 't': result.push_back('\t'); break;
                case 'u': {
                    const unsigned codePoint = readHexEscape();
                    if (codePoint >= 0xD800 && codePoint <= 0xDBFF) {
                        // High surrogate: a following low surrogate forms an
                        // astral code point; without one, substitute U+FFFD
                        // so the output stays valid UTF-8.
                        if (position_ + 1 < text_.size() && text_[position_] == '\\' &&
                            text_[position_ + 1] == 'u') {
                            const std::size_t backtrack = position_;
                            position_ += 2;
                            const unsigned low = readHexEscape();
                            if (low >= 0xDC00 && low <= 0xDFFF) {
                                appendUtf8(0x10000 + ((codePoint - 0xD800) << 10) + (low - 0xDC00));
                            } else {
                                appendUtf8(0xFFFD);
                                position_ = backtrack;
                            }
                        } else {
                            appendUtf8(0xFFFD);
                        }
                    } else if (codePoint >= 0xDC00 && codePoint <= 0xDFFF) {
                        appendUtf8(0xFFFD); // stray low surrogate
                    } else {
                        appendUtf8(codePoint);
                    }
                    break;
                }
                default: fail("invalid escape sequence");
            }
        }

        return result;
    }

    Value parseArray() {
        expect('[');
        Value value;
        value.type = Type::Array;
        skipWhitespace();
        if (peek() == ']') {
            ++position_;
            return value;
        }

        while (true) {
            value.array.push_back(parseValue());
            skipWhitespace();
            const char delimiter = get();
            if (delimiter == ']') break;
            if (delimiter != ',') fail("expected ',' or ']' in array");
            skipWhitespace();
        }

        return value;
    }

    Value parseObject() {
        expect('{');
        Value value;
        value.type = Type::Object;
        skipWhitespace();
        if (peek() == '}') {
            ++position_;
            return value;
        }

        while (true) {
            skipWhitespace();
            const std::string key = parseString();
            skipWhitespace();
            expect(':');
            value.object.emplace_back(key, parseValue());
            skipWhitespace();
            const char delimiter = get();
            if (delimiter == '}') break;
            if (delimiter != ',') fail("expected ',' or '}' in object");
        }

        return value;
    }
};

} // namespace

Value parse(const std::string& text) {
    return Parser(text).parseDocument();
}

} // namespace lso::json

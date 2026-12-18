#include "lso/json_writer.hpp"

#include <cstdio>
#include <initializer_list>
#include <utility>

namespace lso::json {

namespace {

void appendEscaped(std::string& out, const std::string& text) {
    out.push_back('"');
    for (char character : text) {
        switch (character) {
            case '"':
                out += "\\\"";
                break;
            case '\\':
                out += "\\\\";
                break;
            case '\b':
                out += "\\b";
                break;
            case '\f':
                out += "\\f";
                break;
            case '\n':
                out += "\\n";
                break;
            case '\r':
                out += "\\r";
                break;
            case '\t':
                out += "\\t";
                break;
            default:
                if (static_cast<unsigned char>(character) < 0x20) {
                    char buffer[8];
                    std::snprintf(buffer, sizeof(buffer), "\\u%04x", character);
                    out += buffer;
                } else {
                    out.push_back(character);
                }
        }
    }
    out.push_back('"');
}

void writeValue(std::string& out, const Value& value) {
    switch (value.type) {
        case Type::Null:
            out += "null";
            break;
        case Type::Boolean:
            out += value.boolean ? "true" : "false";
            break;
        case Type::Number: {
            const double number = value.number;
            if (number == static_cast<double>(static_cast<long long>(number)) &&
                number >= -9.0e15 && number <= 9.0e15) {
                char buffer[32];
                std::snprintf(buffer, sizeof(buffer), "%lld", static_cast<long long>(number));
                out += buffer;
            } else {
                char buffer[40];
                std::snprintf(buffer, sizeof(buffer), "%.17g", number);
                out += buffer;
            }
            break;
        }
        case Type::String:
            appendEscaped(out, value.string);
            break;
        case Type::Array: {
            out.push_back('[');
            bool first = true;
            for (const Value& entry : value.array) {
                if (!first) out.push_back(',');
                first = false;
                writeValue(out, entry);
            }
            out.push_back(']');
            break;
        }
        case Type::Object: {
            out.push_back('{');
            bool first = true;
            for (const auto& entry : value.object) {
                if (!first) out.push_back(',');
                first = false;
                appendEscaped(out, entry.first);
                out.push_back(':');
                writeValue(out, entry.second);
            }
            out.push_back('}');
            break;
        }
    }
}

} // namespace

std::string escapeJsonString(const std::string& text) {
    std::string out;
    appendEscaped(out, text);
    return out;
}

std::string write(const Value& value) {
    std::string out;
    writeValue(out, value);
    return out;
}

Value objectFrom(std::initializer_list<std::pair<std::string, Value>> entries) {
    Value value;
    value.type = Type::Object;
    value.object.assign(entries.begin(), entries.end());
    return value;
}

Value stringFrom(std::string text) {
    Value value;
    value.type = Type::String;
    value.string = std::move(text);
    return value;
}

Value numberFrom(double value) {
    Value out;
    out.type = Type::Number;
    out.number = value;
    return out;
}

Value boolFrom(bool value) {
    Value out;
    out.type = Type::Boolean;
    out.boolean = value;
    return out;
}

} // namespace lso::json

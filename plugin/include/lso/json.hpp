#pragma once

#include <cstddef>
#include <string>
#include <utility>
#include <vector>

namespace lso::json {

enum class Type {
    Null,
    Boolean,
    Number,
    String,
    Array,
    Object,
};

struct Value {
    Type type = Type::Null;
    bool boolean = false;
    double number = 0.0;
    std::string string;
    std::vector<Value> array;
    std::vector<std::pair<std::string, Value>> object;

    const Value* find(const std::string& key) const;
    const std::string* getString(const std::string& key) const;
    const std::vector<Value>* getArray(const std::string& key) const;
    bool getBool(const std::string& key, bool fallback = false) const;
};

Value parse(const std::string& text);

} // namespace lso::json

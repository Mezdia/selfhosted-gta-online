#pragma once

#include <string>

#include "lso/json.hpp"

namespace lso::json {

// Serializes a json::Value tree. Numbers that are integral print without a
// decimal part so ticket/session fields round-trip identically to the Node
// reference.
std::string write(const Value& value);

// Convenience builders for common response shapes.
Value objectFrom(std::initializer_list<std::pair<std::string, Value>> entries);
Value stringFrom(std::string text);
Value numberFrom(double value);
Value boolFrom(bool value);

// Escaping helper shared with hand-built request bodies.
std::string escapeJsonString(const std::string& text);

} // namespace lso::json

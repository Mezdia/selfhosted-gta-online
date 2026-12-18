#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace lso::xmlb {

// Byte-exact port of the npm "xml" 1.0.1 render rules for the shapes used by
// the ROS handlers:
//   * attribute-only nodes render self-closing ("<Tag a="1"/>");
//   * array-valued nodes always render open/close ("<Tag>…</Tag>", even empty);
//   * text nodes render inline and are escaped (&, ", ', <, >);
//   * attributes keep insertion order and escape their values;
//   * "declaration" emits <?xml version="1.0" encoding="UTF-8"?>;
//   * indent inserts newlines exactly where the reference does.
class Node {
public:
    static Node element(std::string name);

    Node& attr(std::string key, const std::string& value);
    Node& attr(std::string key, std::int64_t value);
    Node& attr(std::string key, std::size_t value);

    // Text content; values are escaped on render like escapeForXML.
    Node& text(const std::string& value);
    Node& text(std::int64_t value);
    Node& text(std::size_t value);

    Node& addChild(Node child);

    // Marks this node as built from an array value (the reference pushes ''
    // sentinels, so the length is children + 2 and the element never
    // self-closes).
    Node& arrayStyled(bool value = true);

    std::string render(const std::string& indent = "", bool declaration = false) const;

private:
    void renderNode(std::string& out, const std::string& indent, std::size_t indentCount, bool isRoot) const;
    std::size_t contentLength() const;

    std::string name_;
    std::vector<std::pair<std::string, std::string>> attributes_;
    std::vector<Node> children_;
    std::string text_;
    bool hasText_ = false;
    bool arrayStyled_ = false;
};

// Shared with hand-built responses that embed values into static XML strings.
std::string escapeForXml(const std::string& text);

// Number formatting matching JavaScript Number.prototype.toString for the
// integer ranges used on the wire.
std::string numberToString(std::int64_t value);

} // namespace lso::xmlb

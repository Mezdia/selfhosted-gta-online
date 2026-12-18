#include "lso/xmlbuilder.hpp"

#include <cstdio>

namespace lso::xmlb {

namespace {

std::string indentSpaces(const std::string& indent, std::size_t count) {
    // create_indent builds (new Array(count + 1)).join(character): with
    // count = 0 the result is empty, count = 1 produces one occurrence.
    std::string result;
    for (std::size_t index = 0; index < count; ++index) {
        result += indent;
    }
    return result;
}

} // namespace

std::string escapeForXml(const std::string& text) {
    std::string result;
    result.reserve(text.size());
    for (char character : text) {
        switch (character) {
            case '&':
                result += "&amp;";
                break;
            case '"':
                result += "&quot;";
                break;
            case '\'':
                result += "&apos;";
                break;
            case '<':
                result += "&lt;";
                break;
            case '>':
                result += "&gt;";
                break;
            default:
                result.push_back(character);
        }
    }
    return result;
}

std::string numberToString(std::int64_t value) {
    char buffer[32];
    std::snprintf(buffer, sizeof(buffer), "%lld", static_cast<long long>(value));
    return buffer;
}

Node Node::element(std::string name) {
    Node node;
    node.name_ = std::move(name);
    return node;
}

Node& Node::attr(std::string key, const std::string& value) {
    attributes_.emplace_back(std::move(key), escapeForXml(value));
    return *this;
}

Node& Node::attr(std::string key, std::int64_t value) {
    attributes_.emplace_back(std::move(key), escapeForXml(numberToString(value)));
    return *this;
}

Node& Node::attr(std::string key, std::size_t value) {
    return attr(std::move(key), static_cast<std::int64_t>(value));
}

Node& Node::text(const std::string& value) {
    text_ = value;
    hasText_ = true;
    return *this;
}

Node& Node::text(std::int64_t value) {
    return text(numberToString(value));
}

Node& Node::text(std::size_t value) {
    return text(static_cast<std::int64_t>(value));
}

Node& Node::addChild(Node child) {
    children_.push_back(std::move(child));
    return *this;
}

Node& Node::arrayStyled(bool value) {
    arrayStyled_ = value;
    return *this;
}

std::size_t Node::contentLength() const {
    if (arrayStyled_) return children_.size() + 2;
    if (hasText_) return 1;
    return children_.size();
}

void Node::renderNode(std::string& out, const std::string& indent, std::size_t indentCount, bool isRoot) const {
    const std::string indents = indent.empty() ? std::string() : indentSpaces(indent, indentCount);
    const std::size_t len = contentLength();

    out += indents;
    if (!name_.empty()) {
        out += '<';
        out += name_;
    }
    if (!attributes_.empty()) {
        out += ' ';
        bool first = true;
        for (const auto& attribute : attributes_) {
            if (!first) out += ' ';
            first = false;
            out += attribute.first;
            out += "=\"";
            out += attribute.second;
            out += '"';
        }
    }
    if (len != 0) {
        if (!name_.empty()) out += '>';
    } else {
        if (!name_.empty()) out += "/>";
    }
    if (!indent.empty() && len > 1) {
        out += '\n';
    }

    if (len == 0) {
        if (!indent.empty()) out += '\n';
        return;
    }

    if (hasText_) {
        out += escapeForXml(text_);
    } else {
        for (const Node& child : children_) {
            child.renderNode(out, indent, indentCount + 1, false);
        }
    }

    // Close: array content indents the closing tag, single text does not; the
    // root element omits the trailing newline (its `end` callback is set).
    if (len > 1) {
        out += indents;
    }
    if (!name_.empty()) {
        out += "</";
        out += name_;
        out += '>';
    }
    if (!indent.empty() && !isRoot) {
        out += '\n';
    }
}

std::string Node::render(const std::string& indent, bool declaration) const {
    std::string out;
    if (declaration) {
        // addXmlDeclaration: <?xml version="1.0" encoding="UTF-8"?> followed by
        // the indent newline when indentation is enabled.
        out += "<?xml version=\"1.0\" encoding=\"UTF-8\"?>";
        if (!indent.empty()) out += '\n';
    }
    renderNode(out, indent, indent.empty() ? 0 : 1, true);
    return out;
}

} // namespace lso::xmlb

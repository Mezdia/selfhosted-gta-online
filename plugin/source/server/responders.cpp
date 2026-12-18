#include "lso/responders.hpp"

#include "lso/xmlbuilder.hpp"

namespace lso::responders {

namespace {

void assignBytes(http::Response& out, int status, const std::string& contentType, const std::string& text) {
    out.status = status;
    out.headers["Content-Type"] = contentType;
    out.body.assign(text.begin(), text.end());
    out.noEncrypt = false;
}

} // namespace

void sendXml(int status, const std::string& xml, http::Response& out) {
    assignBytes(out, status, "text/xml", xml);
}

void sendJson(int status, const std::string& json, http::Response& out) {
    assignBytes(out, status, "application/json", json);
}

void sendText(int status, const std::string& text, http::Response& out) {
    assignBytes(out, status, "text/plain", text);
}

std::string errorXml(int status, const std::string& errorCode, const std::string& errorMessage) {
    using namespace lso::xmlb;
    Node response = Node::element("Response").arrayStyled();
    response.addChild(Node::element("Status").text(static_cast<std::int64_t>(status)));
    Node error = Node::element("Error");
    error.attr("Code", errorCode);
    error.text(errorMessage);
    response.addChild(std::move(error));
    return response.render("", true);
}

} // namespace lso::responders

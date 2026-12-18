#include "lso/rosops.hpp"

#include "lso/responders.hpp"

namespace lso::p2pcertops {

// CreateP2PCertificate: issues short-lived P2P client certificates signed by
// the embedded RockstarP2PDTLS CA. The X.509/DER signing chain (uECC P-256 +
// minimal DER encoder) lands with the remaining crypto work; until then the
// handler fails visibly so the absence is debuggable on console.
void handleCreateP2PCertificate(const middleware::RequestContext& context, lso::http::Response& response) {
    (void)context;
    lso::responders::sendText(503, "P2P certificate issuance is not available in this build", response);
}

void handleCreateP2PCertificateCyprus(const middleware::RequestContext& context, lso::http::Response& response) {
    handleCreateP2PCertificate(context, response);
}

} // namespace lso::p2pcertops

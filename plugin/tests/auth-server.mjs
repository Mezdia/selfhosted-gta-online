import http from "node:http";

const server = http.createServer((request, response) => {
  if (request.url === "/health") {
    response.writeHead(200, { "Content-Type": "text/plain" });
    response.end("ok");
    return;
  }

  let body = "";
  request.on("data", (chunk) => {
    body += chunk;
  });
  request.on("end", () => {
    let parsed = {};
    try {
      parsed = JSON.parse(body || "{}");
    } catch {
      response.writeHead(400, { "Content-Type": "application/json" });
      response.end(JSON.stringify({ status: "error", code: "BAD_JSON" }));
      return;
    }

    if (
      parsed.consoleId === "host-test-console" &&
      parsed.credentialToken === "host-test-credential" &&
      parsed.gameVersion === "1.57"
    ) {
      response.writeHead(200, { "Content-Type": "application/json" });
      response.end(JSON.stringify({ status: "ok", authCode: "host-test-code" }));
      return;
    }

    response.writeHead(401, { "Content-Type": "application/json" });
    response.end(JSON.stringify({ status: "error", code: "INVALID_CREDENTIAL" }));
  });
});

server.listen(18081, "127.0.0.1", () => {
  console.log("auth-test-server ready");
});

const shutdown = () => server.close(() => process.exit(0));
process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);

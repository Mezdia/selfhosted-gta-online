#!/bin/sh
set -e

BIN="$1"
DIR=$(dirname "$0")

node "$DIR/auth-server.mjs" &
SERVER_PID=$!
trap 'kill "$SERVER_PID" 2>/dev/null || true' EXIT

READY=0
for _ in $(seq 1 50); do
    if node -e "fetch('http://127.0.0.1:18081/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"; then
        READY=1
        break
    fi
    sleep 0.1
done

if [ "$READY" -ne 1 ]; then
    echo "auth test server did not start" >&2
    exit 1
fi

"$BIN" 127.0.0.1 18081

#!/data/data/com.termux/files/usr/bin/bash
set -e

ARTIFACT_ID="18047063380"
WORKER_HOST="${WORKER_HOST:-your-worker.workers.dev}"
WORKER_UUID="${WORKER_UUID:-550e8400-e29b-41d4-a716-446655440000}"
EDGE_IP="${1:-}"

if [ -z "$GH_TOKEN" ]; then
  echo "ERROR: Set GH_TOKEN first (export GH_TOKEN=ghp_...)"
  exit 1
fi

pkg install -y curl unzip >/dev/null 2>&1 || true

echo "[1/3] Downloading miliswarm-android-arm64 from GitHub Actions..."
curl -sSL -H "Authorization: Bearer $GH_TOKEN" \
  -H "Accept: application/vnd.github+json" \
  "https://api.github.com/repos/miladjahani/miliswarm-client/actions/artifacts/${ARTIFACT_ID}/zip" \
  -o miliswarm-bins.zip

unzip -o miliswarm-bins.zip miliswarm-android-arm64 >/dev/null
chmod +x ./miliswarm-android-arm64
rm -f miliswarm-bins.zip

echo "[2/3] Starting MiLi-Swarm client on 127.0.0.1:10808..."
ARGS="-listen 127.0.0.1:10808 -host ${WORKER_HOST} -uuid ${WORKER_UUID} -frag=true"
if [ -n "$EDGE_IP" ]; then
  ARGS="$ARGS -edge-ip ${EDGE_IP}"
fi

./miliswarm-android-arm64 $ARGS &
PID=$!
trap "kill $PID 2>/dev/null || true" EXIT

sleep 2
echo "[3/3] Testing real traffic through MiLi-Swarm SOCKS5..."
curl -sS --max-time 15 --socks5-hostname 127.0.0.1:10808 https://ifconfig.me && echo ""
echo "--- Live client is running (SOCKS5 127.0.0.1:10808). Press Ctrl+C to stop. ---"
wait $PID

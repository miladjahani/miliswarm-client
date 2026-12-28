# miliswarm-client (Private POC)

موتور کلاینت **MiLi-Swarm v1.0** به زبان Go با `uTLS` کروم، `TLS Fragmentation`، احراز هویت شبح، مولتی‌پلکس 0-RTT و سرور محلی `SOCKS5`.

## اجرای سریع (Termux / Linux / Windows)
پس از دانلود باینری از بخش **GitHub Actions → Artifacts** (یا بیلد با `go build ./cmd/miliswarm`):

```bash
./miliswarm-android-arm64 \
  -listen 127.0.0.1:10808 \
  -host your-worker.workers.dev \
  -edge-ip 104.18.1.1:443 \
  -uuid 550e8400-e29b-41d4-a716-446655440000 \
  -proxy-hints "proxy1.domain:443,proxy2.domain:443" \
  -frag=true
```

سپس در تلگرام یا مرورگر (یا `curl --socks5-hostname 127.0.0.1:10808 https://ifconfig.me`) روی `127.0.0.1:10808` تست بگیرید.

## تست تطابق باینری با Worker
```bash
go test -v -race ./...
```

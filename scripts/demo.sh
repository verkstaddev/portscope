#!/usr/bin/env bash
# Starts a few fake local services, scans them with portscope, then cleans up.
set -euo pipefail
cd "$(dirname "$0")/.."

go build -o bin/portscope ./cmd/portscope

python3 - <<'PY' &
import socket
import threading

def ssh(conn):
    conn.sendall(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n")
    conn.close()

def http(conn):
    conn.recv(4096)
    body = b"hello"
    conn.sendall(
        b"HTTP/1.1 200 OK\r\nServer: demo-nginx/1.24.0\r\nContent-Length: 5\r\nConnection: close\r\n\r\n" + body
    )
    conn.close()

def redis(conn):
    conn.recv(4096)
    conn.sendall(b"+PONG\r\n")
    conn.close()

def serve(port, handler):
    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", port))
    sock.listen(16)
    while True:
        conn, _ = sock.accept()
        threading.Thread(target=handler, args=(conn,), daemon=True).start()

for port, handler in ((2222, ssh), (8080, http), (6379, redis)):
    threading.Thread(target=serve, args=(port, handler), daemon=True).start()
threading.Event().wait()
PY
SERVER_PID=$!
trap 'kill "$SERVER_PID" 2>/dev/null || true' EXIT
sleep 0.5

./bin/portscope scan 127.0.0.1 --ports 22,80,443,2222,6379,8000,8080

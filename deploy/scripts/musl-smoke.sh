#!/usr/bin/env bash
# Verifies static musl ELF contracts (architecture, no INTERP, no NEEDED) and
# runs an isolated loopback smoke for version parity, SQLite WAL/migration/FTS5
# and synthetic-CA TLS/WSS on native-architecture binaries.
set -euo pipefail

usage() {
    cat >&2 <<'EOF'
usage: musl-smoke.sh --target <triple> --solend <path> --solen <path> [--skip-runtime]
targets: x86_64-unknown-linux-musl, aarch64-unknown-linux-musl
EOF
}

die() {
    echo "musl-smoke: $*" >&2
    exit 1
}

target=
solend=
solen=
skip_runtime=false
while (( $# > 0 )); do
    case "$1" in
        --target)
            (( $# >= 2 )) || { usage; exit 2; }
            target=$2
            shift 2
            ;;
        --solend)
            (( $# >= 2 )) || { usage; exit 2; }
            solend=$2
            shift 2
            ;;
        --solen)
            (( $# >= 2 )) || { usage; exit 2; }
            solen=$2
            shift 2
            ;;
        --skip-runtime)
            skip_runtime=true
            shift
            ;;
        --help|-h)
            usage
            exit 0
            ;;
        *)
            echo "musl-smoke: unknown argument: $1" >&2
            usage
            exit 2
            ;;
    esac
done

if [[ -z $target || -z $solend || -z $solen ]]; then
    usage
    exit 2
fi

case "$target" in
    x86_64-unknown-linux-musl)
        expected_machine='Advanced Micro Devices X86-64'
        ;;
    aarch64-unknown-linux-musl)
        expected_machine='AArch64'
        ;;
    *)
        echo "musl-smoke: unsupported target: $target" >&2
        exit 2
        ;;
esac

for binary in "$solend" "$solen"; do
    [[ -f $binary ]] || die "missing binary: $binary"
    [[ -x $binary ]] || die "binary is not executable: $binary"
done

command -v readelf >/dev/null 2>&1 || die 'readelf is required'

check_static() {
    local label=$1 path=$2
    local hdr phdr dyn machine interp needed dyn_rc=0

    if ! hdr=$(readelf -h "$path"); then
        die "$label: readelf -h failed"
    fi
    machine=$(printf '%s\n' "$hdr" | awk -F: '
        {
            key = $1
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", key)
            if (key == "Machine") {
                value = $2
                gsub(/^[[:space:]]+|[[:space:]]+$/, "", value)
                print value
                exit
            }
        }')
    [[ -n $machine ]] || die "$label: readelf -h output has no Machine header"
    [[ $machine == "$expected_machine" ]] || \
        die "$label: expected machine '$expected_machine', got '$machine'"

    if ! phdr=$(readelf -l "$path"); then
        die "$label: readelf -l failed"
    fi
    interp=$(printf '%s\n' "$phdr" | awk '$1 == "INTERP" { n++ } END { print n + 0 }')
    (( interp == 0 )) || die "$label: expected 0 INTERP segments, found $interp"

    dyn=$(readelf -d "$path" 2>&1) || dyn_rc=$?
    if (( dyn_rc != 0 )) && ! printf '%s\n' "$dyn" | grep -q 'There is no dynamic section'; then
        die "$label: readelf -d failed (exit $dyn_rc)"
    fi
    needed=$(printf '%s\n' "$dyn" | awk '/\(NEEDED\)/ { n++ } END { print n + 0 }')
    (( needed == 0 )) || die "$label: expected 0 NEEDED entries, found $needed"

    echo "ELF_OK binary=$label machine=$machine interp=0 needed=0"
}

check_static solend "$solend"
check_static solen "$solen"

if [[ $skip_runtime == true ]]; then
    echo "SOLEN_MUSL_SMOKE target=$target machine=$expected_machine solend_interp=0 solend_needed=0 solen_interp=0 solen_needed=0 runtime=skipped status=ok"
    exit 0
fi

for tool in python3 openssl awk grep mktemp; do
    command -v "$tool" >/dev/null 2>&1 || die "$tool is required for runtime smoke"
done

tmp=$(mktemp -d)
pids=()

remove_pid() {
    local target=$1 pid kept=()
    for pid in "${pids[@]}"; do
        [[ $pid == "$target" ]] || kept+=("$pid")
    done
    pids=("${kept[@]}")
}

stop_pid() {
    # Untrack before signalling so EXIT cleanup never double-stops a reaped PID.
    local pid=$1 i
    remove_pid "$pid"
    if ! kill -0 "$pid" 2>/dev/null; then
        wait "$pid" 2>/dev/null || true
        return 0
    fi
    if ! kill -TERM "$pid" 2>/dev/null && kill -0 "$pid" 2>/dev/null; then
        echo "musl-smoke: failed to send SIGTERM to pid $pid" >&2
        return 1
    fi
    for i in 1 2 3 4 5 6 7 8 9 10; do
        kill -0 "$pid" 2>/dev/null || { wait "$pid" 2>/dev/null || true; return 0; }
        sleep 0.2
    done
    if ! kill -KILL "$pid" 2>/dev/null && kill -0 "$pid" 2>/dev/null; then
        echo "musl-smoke: failed to send SIGKILL to pid $pid" >&2
        return 1
    fi
    for i in 1 2 3 4 5 6 7 8 9 10; do
        kill -0 "$pid" 2>/dev/null || { wait "$pid" 2>/dev/null || true; return 0; }
        sleep 0.1
    done
    echo "musl-smoke: pid $pid still running after SIGKILL" >&2
    return 1
}

cleanup() {
    # Report every cleanup failure on stderr and fail the script instead of swallowing it.
    local pid rc=0
    if (( ${#pids[@]} > 0 )); then
        local pending=("${pids[@]}")
        for pid in "${pending[@]}"; do
            [[ -n $pid ]] && { stop_pid "$pid" || { echo "musl-smoke: cleanup could not stop pid $pid" >&2; rc=1; }; }
        done
    fi
    pids=()
    if ! rm -rf -- "$tmp"; then
        echo "musl-smoke: failed to remove temporary directory $tmp" >&2
        rc=1
    fi
    if (( rc != 0 )); then
        echo "musl-smoke: cleanup reported errors" >&2
        exit 1
    fi
}
# EXIT trap reaps any remaining child and removes the temporary root.
trap cleanup EXIT

free_port() {
    python3 - <<'PY'
import socket
sock = socket.socket()
sock.bind(("127.0.0.1", 0))
print(sock.getsockname()[1])
sock.close()
PY
}

wait_http_ok() {
    local url=$1
    python3 - "$url" <<'PY'
import sys
import time
import urllib.request

opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
deadline = time.monotonic() + 20.0
last = "timeout"
while time.monotonic() < deadline:
    try:
        with opener.open(sys.argv[1], timeout=1.0) as resp:
            if resp.status == 200:
                sys.exit(0)
            last = f"HTTP {resp.status}"
    except Exception as exc:
        last = type(exc).__name__
    time.sleep(0.2)
print(f"probe failed: {last}", file=sys.stderr)
sys.exit(1)
PY
}

mkdir -p "$tmp/home" "$tmp/data-wal"

solend_version=$("$solend" --version) || die 'solend --version failed'
solen_version=$("$solen" --version) || die 'solen --version failed'
v_solend=$(printf '%s\n' "$solend_version" | head -n 1 | awk '{ print $NF }')
v_solen=$(printf '%s\n' "$solen_version" | head -n 1 | awk '{ print $NF }')
[[ -n $v_solend ]] || die 'solend --version produced no version'
[[ -n $v_solen ]] || die 'solen --version produced no version'
[[ $v_solend == "$v_solen" ]] || die "version mismatch: solend=$v_solend solen=$v_solen"
echo "VERSION_OK solend=$v_solend solen=$v_solen"

control_token=$(python3 -c 'import secrets; print(secrets.token_hex(32))')
onebot_token=$(python3 -c 'import secrets; print(secrets.token_hex(24))')

config1="$tmp/config-wal.toml"
cat > "$config1" <<'TOML'
[server]
bind_host = "127.0.0.1"
port = 18245
control_token_ref = "${SOLEN_CONTROL_TOKEN}"
metrics_require_auth = true

[storage]
data_dir = "./data"

[channels.onebot_v11]
enabled = false
mode = "forward_ws"
TOML

if ! env -i "PATH=$PATH" "HOME=$tmp/home" "TMPDIR=$tmp" "SOLEN_DATA_DIR=$tmp/data-wal" \
    "$solen" secrets set --name smoke_secret --value synthetic-musl-smoke --config "$config1" \
    >"$tmp/secrets-set.log" 2>&1; then
    cat "$tmp/secrets-set.log" >&2 || true
    die 'solen secrets set failed (SQLite migration/FTS5/AEAD init)'
fi
if ! env -i "PATH=$PATH" "HOME=$tmp/home" "TMPDIR=$tmp" "SOLEN_DATA_DIR=$tmp/data-wal" \
    "$solen" secrets list --config "$config1" >"$tmp/secrets-list.log" 2>&1; then
    cat "$tmp/secrets-list.log" >&2 || true
    die 'solen secrets list failed'
fi
if ! grep -qx 'smoke_secret' "$tmp/secrets-list.log"; then
    die 'solen secrets list missing stored secret'
fi

python3 - "$tmp/data-wal/solen.db" <<'PY' || die 'SQLite WAL/FTS5 schema verification failed'
import sqlite3
import sys

con = sqlite3.connect(sys.argv[1])
try:
    mode = con.execute("PRAGMA journal_mode").fetchone()[0]
    assert str(mode).lower() == "wal", f"journal_mode={mode}"
    rows = con.execute(
        "SELECT name, sql FROM sqlite_master WHERE type = 'table' AND name LIKE 'memory_facts%'"
    ).fetchall()
    tables = {name: (sql or "") for name, sql in rows}
    assert "memory_facts_fts" in tables, sorted(tables)
    assert "fts5" in tables["memory_facts_fts"].lower(), tables["memory_facts_fts"]
    con.execute(
        "SELECT rowid FROM memory_facts_fts WHERE memory_facts_fts MATCH 'synthetic' LIMIT 1"
    ).fetchall()
    triggers = {
        name
        for (name,) in con.execute(
            "SELECT name FROM sqlite_master WHERE type = 'trigger' AND name LIKE 'memory_facts_a%'"
        )
    }
    assert {"memory_facts_ai", "memory_facts_ad", "memory_facts_au"} <= triggers, sorted(triggers)
finally:
    con.close()
PY
echo "SQLITE_SCHEMA_OK journal_mode=wal fts5=memory_facts_fts"

http1=$(free_port)
env -i "PATH=$PATH" "HOME=$tmp/home" "TMPDIR=$tmp" \
    "SOLEN_CONTROL_TOKEN=$control_token" "SOLEN_BIND_HOST=127.0.0.1" \
    "SOLEN_PORT=$http1" "SOLEN_DATA_DIR=$tmp/data-wal" "SOLEN_LOG_LEVEL=info" \
    "$solend" --config "$config1" >"$tmp/solend-wal.log" 2>&1 &
pid1=$!
pids+=("$pid1")

if ! wait_http_ok "http://127.0.0.1:$http1/healthz"; then
    tail -n 20 "$tmp/solend-wal.log" >&2 || true
    die 'solend /healthz did not return 200'
fi
if ! wait_http_ok "http://127.0.0.1:$http1/readyz"; then
    tail -n 20 "$tmp/solend-wal.log" >&2 || true
    die 'solend /readyz did not return 200'
fi

wal_seen=false
for ((i = 0; i < 25; i++)); do
    if [[ -f "$tmp/data-wal/solen.db-wal" ]]; then
        wal_seen=true
        break
    fi
    if ! kill -0 "$pid1" 2>/dev/null; then
        break
    fi
    sleep 0.2
done
[[ $wal_seen == true ]] || die 'solen.db-wal was not created while solend was running'
stop_pid "$pid1"
echo "SQLITE_WAL_OK healthz=200 readyz=200 wal_sidecar=solen.db-wal"

cat > "$tmp/wss_server.py" <<'PY'
import base64
import hashlib
import os
import socket
import ssl
import sys
import threading
import time

cert, key, port_file, marker_file, expected_token = sys.argv[1:6]
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)

listener = socket.socket()
listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
listener.bind(("127.0.0.1", 0))
listener.listen(8)
port_tmp = port_file + ".tmp"
with open(port_tmp, "w", encoding="utf-8") as handle:
    handle.write(str(listener.getsockname()[1]))
os.replace(port_tmp, port_file)


def recv_exact(sock, count):
    data = b""
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            return None
        data += chunk
    return data


def recv_headers(sock):
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            return None
        buf += chunk
        if len(buf) > 65536:
            return None
    return buf.split(b"\r\n\r\n", 1)[0].decode("latin-1")


def write_marker(text):
    tmp = marker_file + ".tmp"
    with open(tmp, "w", encoding="utf-8") as handle:
        handle.write(text)
    os.replace(tmp, marker_file)


def handle(raw):
    conn = None
    try:
        conn = ctx.wrap_socket(raw, server_side=True)
        head = recv_headers(conn)
        if not head:
            return
        lines = head.split("\r\n")
        request = lines[0].split(" ")
        headers = {}
        for line in lines[1:]:
            if ":" in line:
                name, value = line.split(":", 1)
                headers[name.strip().lower()] = value.strip()
        ws_key = headers.get("sec-websocket-key")
        if (
            len(request) < 2
            or request[0] != "GET"
            or not ws_key
            or headers.get("upgrade", "").lower() != "websocket"
            or request[1] != "/ws"
        ):
            conn.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            write_marker(f"path={request[1] if len(request) > 1 else '?'} tls=ok upgrade=bad\n")
            return
        if headers.get("authorization", "") != f"Bearer {expected_token}":
            conn.sendall(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            write_marker(f"path={request[1]} tls=ok upgrade=ok auth=bad\n")
            return
        accept = base64.b64encode(hashlib.sha1((ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
        conn.sendall((
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
        ).encode())
        conn.sendall(b"\x89\x00")
        pong_error = None
        try:
            conn.settimeout(5)
            header = recv_exact(conn, 2)
            if header is None:
                pong_error = "truncated_header"
            elif header[0] != 0x8A:
                pong_error = f"invalid_first_byte=0x{header[0]:02x}"
            elif header[1] != 0x80:
                pong_error = f"invalid_second_byte=0x{header[1]:02x}"
            elif recv_exact(conn, 4) is None:
                pong_error = "truncated_mask"
        except TimeoutError:
            pong_error = "timeout"
        except Exception as exc:
            pong_error = f"read_error={type(exc).__name__}"
        pong_ok = pong_error is None
        marker = f"path={request[1]} tls=ok upgrade=ok auth=ok pong={'ok' if pong_ok else 'missing'}"
        if pong_error:
            marker += f" pong_error={pong_error}"
        write_marker(marker + "\n")
        deadline = time.time() + 30
        while time.time() < deadline:
            try:
                conn.settimeout(1)
                data = conn.recv(4096)
                if not data:
                    break
            except socket.timeout:
                continue
            except Exception:
                break
    except Exception:
        pass
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
        else:
            try:
                raw.close()
            except Exception:
                pass


while True:
    try:
        raw_conn, _ = listener.accept()
    except OSError:
        break
    threading.Thread(target=handle, args=(raw_conn,), daemon=True).start()
PY

tls_dir="$tmp/tls"
mkdir -p "$tls_dir"
if ! openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$tls_dir/ca.key" -out "$tls_dir/ca.pem" -days 2 \
    -subj "/CN=solen-musl-smoke-ca" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" >"$tmp/openssl-ca.log" 2>&1; then
    cat "$tmp/openssl-ca.log" >&2 || true
    die 'failed to generate synthetic CA'
fi
if ! openssl req -newkey rsa:2048 -nodes \
    -keyout "$tls_dir/server.key" -out "$tls_dir/server.csr" \
    -subj "/CN=127.0.0.1" >"$tmp/openssl-csr.log" 2>&1; then
    cat "$tmp/openssl-csr.log" >&2 || true
    die 'failed to generate synthetic server CSR'
fi
cat > "$tls_dir/server.ext" <<'EXT'
subjectAltName=IP:127.0.0.1
extendedKeyUsage=serverAuth
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
EXT
if ! openssl x509 -req -in "$tls_dir/server.csr" \
    -CA "$tls_dir/ca.pem" -CAkey "$tls_dir/ca.key" -CAcreateserial \
    -out "$tls_dir/server.pem" -days 2 -sha256 -extfile "$tls_dir/server.ext" \
    >"$tmp/openssl-sign.log" 2>&1; then
    cat "$tmp/openssl-sign.log" >&2 || true
    die 'failed to sign synthetic server certificate'
fi

python3 "$tmp/wss_server.py" "$tls_dir/server.pem" "$tls_dir/server.key" \
    "$tmp/wss.port" "$tmp/wss.marker" "$onebot_token" >"$tmp/wss-server.log" 2>&1 &
wss_pid=$!
pids+=("$wss_pid")

for ((i = 0; i < 20; i++)); do
    if [[ -s "$tmp/wss.port" ]]; then
        break
    fi
    kill -0 "$wss_pid" 2>/dev/null || break
    sleep 0.1
done
if [[ ! -s "$tmp/wss.port" ]]; then
    cat "$tmp/wss-server.log" >&2 || true
    die 'local synthetic-CA WSS server did not start'
fi
wss_port=$(cat "$tmp/wss.port")

config2="$tmp/config-wss.toml"
cat > "$config2" <<TOML
[server]
bind_host = "127.0.0.1"
port = 18245
control_token_ref = "\${SOLEN_CONTROL_TOKEN}"
metrics_require_auth = true

[storage]
data_dir = "./data"

[channels.onebot_v11]
enabled = true
mode = "forward_ws"
ws_url = "wss://127.0.0.1:${wss_port}/ws"
access_token_ref = "\${ONEBOT_ACCESS_TOKEN}"
TOML

http2=$(free_port)
mkdir -p "$tmp/data-wss"
env -i "PATH=$PATH" "HOME=$tmp/home" "TMPDIR=$tmp" \
    "SOLEN_CONTROL_TOKEN=$control_token" "ONEBOT_ACCESS_TOKEN=$onebot_token" \
    "SSL_CERT_FILE=$tls_dir/ca.pem" \
    "SOLEN_BIND_HOST=127.0.0.1" "SOLEN_PORT=$http2" "SOLEN_DATA_DIR=$tmp/data-wss" \
    "SOLEN_LOG_LEVEL=info" \
    "$solend" --config "$config2" >"$tmp/solend-wss.log" 2>&1 &
pid2=$!
pids+=("$pid2")

wss_ok=false
for ((i = 0; i < 150; i++)); do
    if [[ -f "$tmp/wss.marker" ]] && grep -q 'pong=ok' "$tmp/wss.marker"; then
        wss_ok=true
        break
    fi
    if ! kill -0 "$pid2" 2>/dev/null || ! kill -0 "$wss_pid" 2>/dev/null; then
        break
    fi
    sleep 0.2
done
if [[ $wss_ok != true ]]; then
    if [[ -f "$tmp/wss.marker" ]]; then
        echo "wss marker: $(cat "$tmp/wss.marker")" >&2
    fi
    tail -n 25 "$tmp/solend-wss.log" >&2 || true
    tail -n 10 "$tmp/wss-server.log" >&2 || true
    die 'synthetic CA TLS/WSS loopback handshake did not complete'
fi
if ! wait_http_ok "http://127.0.0.1:$http2/readyz"; then
    tail -n 25 "$tmp/solend-wss.log" >&2 || true
    die 'solend /readyz did not return 200 with connected WSS channel'
fi
stop_pid "$pid2"
stop_pid "$wss_pid"
echo "TLS_WSS_OK ca=synthetic san=IP:127.0.0.1 handshake=ok pong=ok readyz=200"

echo "SOLEN_MUSL_SMOKE target=$target machine=$expected_machine solend_interp=0 solend_needed=0 solen_interp=0 solen_needed=0 version=$v_solend wal=ok fts5=ok tls_wss=ok status=ok"

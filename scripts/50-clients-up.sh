#!/usr/bin/env bash
# Nạp JWT từ identities/*.jwt (do controller-init xuất) rồi bật 3 cặp container client.
# JWT chỉ dùng một lần: sau lần enroll đầu, danh tính nằm trong volume zt-<tên>-id.
# Chạy lại script là an toàn (token cũ bị bỏ qua khi volume đã có identity).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL="*"

COMPOSE=(docker compose -f docker-compose.ziti-clients.yml)

load() { # $1=tên identity  $2=tên biến
  local f="identities/$1.jwt" v
  if [[ -s "$f" ]]; then
    v="$(tr -d '\r\n' < "$f")"; export "$2=$v"
  elif docker volume inspect "zt-$1-id" >/dev/null 2>&1; then
    echo "[i] $1: không có $f, dùng identity đã enroll trong volume."
  else
    echo "[x] $1: thiếu $f và chưa có volume zt-$1-id. Chạy lõi Ziti + controller-init trước." >&2
    exit 1
  fi
}

load client-01 ZITI_ENROLL_TOKEN_CLIENT01
load client-02 ZITI_ENROLL_TOKEN_CLIENT02
load admin-01  ZITI_ENROLL_TOKEN_ADMIN01

"${COMPOSE[@]}" up -d --build \
  client-01-tunnel client-01 client-02-tunnel client-02 admin-01-tunnel admin-01
"${COMPOSE[@]}" ps
echo "Tiếp theo: ./scripts/50-clients-test.sh"

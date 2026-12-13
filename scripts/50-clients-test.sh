#!/usr/bin/env bash
# Kiểm thử đầu cuối phía client: ai được vào dịch vụ nào.
#   Dùng: ./scripts/50-clients-test.sh [--label NAME]
# Ghi evidence/ziti/clients[-label]/RESULT.md. Thoát 1 nếu có dòng LỆCH.
#
# Kỳ vọng:
#   client-01 -> web.ziti OK         client-01 -> ssh.ziti bị từ chối (lateral movement)
#   client-02 -> cả hai bị từ chối   admin-01  -> ssh.ziti có banner SSH + Permission denied (publickey)
#   admin-01  -> web.ziti bị từ chối
# "Bị từ chối" = không phân giải được tên (Ziti không công bố dịch vụ cho identity không có quyền)
# HOẶC không kết nối được. Script ghi rõ là trường hợp nào.
#
# Sự cố thường gặp
#  - Mọi dòng của client-01 đều "không phân giải": DNS của tunneler chưa vào resolv.conf của container.
#    Xem: docker exec zt-client-01 cat /etc/resolv.conf ; docker logs zt-client-01-tunnel | tail -30
#    Nếu thiếu 100.64.0.2, thêm vào file compose: dns_search/dns hoặc chạy trong tools:
#    `echo "nameserver 100.64.0.2" > /etc/resolv.conf` (chỉ để thử; ghi lại trong báo cáo).
#  - Tunneler báo lỗi enroll: JWT đã dùng/hết hạn. Xóa identity trong Ziti, xóa volume zt-<tên>-id,
#    chạy lại controller-init rồi 50-clients-up.sh.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL="*"

LABEL=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --label) LABEL="-${2:?thiếu tên}"; shift 2 ;;
    *) echo "Tham số lạ: $1" >&2; exit 2 ;;
  esac
done
OUT="evidence/ziti/clients${LABEL}"; mkdir -p "$OUT"
ROWS=(); FAIL=0

ex() { local c="$1"; shift; docker exec "$c" "$@"; }

for c in zt-client-01 zt-client-02 zt-admin-01; do
  docker inspect -f '{{.State.Running}}' "$c" 2>/dev/null | grep -q true \
    || { echo "[x] container $c không chạy. Chạy scripts/50-clients-up.sh trước." >&2; exit 1; }
done

# Chờ tunneler nạp identity + dịch vụ (tối đa ~40 giây): client-01 phải phân giải được web.ziti.
echo "[i] Chờ tunneler sẵn sàng..."
for _ in $(seq 1 20); do
  ex zt-client-01 getent hosts web.ziti >/dev/null 2>&1 && break; sleep 2
done

esc() { printf '%s' "$1" | sed 's/|/\\|/g'; }
row() { # id mô_tả kỳ_vọng kết_quả trạng_thái
  ROWS+=("| $1 | $(esc "$2") | $(esc "$3") | $(esc "$4") | $5 |")
  printf '  [%s] %s: %s\n' "$5" "$1" "$2"
  [[ "$5" == "LỆCH" ]] && FAIL=1 || true
}

# Trả về: OK:<http-code> | NODNS | NOCONN:<mã>
http_probe() {
  local c="$1" host="$2" ip code
  ip="$(ex "$c" getent hosts "$host" 2>/dev/null | awk '{print $1; exit}')" || true
  [[ -z "${ip:-}" ]] && { echo NODNS; return; }
  code="$(ex "$c" curl -s -o /dev/null -m 8 -w '%{http_code}' "http://$host/" 2>/dev/null)" || true
  if [[ "$code" == "200" ]]; then echo "OK:200"; else echo "NOCONN:${code:-000}"; fi
}
tcp_probe() { # nc kết nối cổng 22, in banner
  local c="$1" host="$2" ip out
  ip="$(ex "$c" getent hosts "$host" 2>/dev/null | awk '{print $1; exit}')" || true
  [[ -z "${ip:-}" ]] && { echo NODNS; return; }
  out="$(ex "$c" sh -c "echo | nc -w 6 $host 22 2>/dev/null | head -1" 2>/dev/null)" || true
  [[ -n "$out" ]] && echo "OK:$out" || echo "NOCONN"
}
denied() { [[ "$1" == NODNS || "$1" == NOCONN* ]]; }

# --- HTTP tới web.ziti
r=$(http_probe zt-client-01 web.ziti)
[[ "$r" == OK:200 ]] && s=ĐẠT || s=LỆCH; row C1 "client-01 -> web.ziti (có quyền Dial)" "HTTP 200" "$r" "$s"
r=$(http_probe zt-client-02 web.ziti)
denied "$r" && s=ĐẠT || s=LỆCH; row C2 "client-02 -> web.ziti (không quyền)" "bị từ chối" "$r" "$s"
r=$(http_probe zt-admin-01 web.ziti)
denied "$r" && s=ĐẠT || s=LỆCH; row C3 "admin-01 -> web.ziti (chỉ quyền ssh)" "bị từ chối" "$r" "$s"

# --- SSH tới ssh.ziti
r=$(tcp_probe zt-client-01 ssh.ziti)
denied "$r" && s=ĐẠT || s=LỆCH; row C4 "client-01 -> ssh.ziti (chỉ quyền web: lateral movement)" "bị từ chối" "$r" "$s"
r=$(tcp_probe zt-client-02 ssh.ziti)
denied "$r" && s=ĐẠT || s=LỆCH; row C5 "client-02 -> ssh.ziti (không quyền)" "bị từ chối" "$r" "$s"
r=$(tcp_probe zt-admin-01 ssh.ziti)
[[ "$r" == OK:SSH-2.0-* ]] && s=ĐẠT || s=LỆCH; row C6 "admin-01 -> ssh.ziti (có quyền Dial)" "banner SSH-2.0-..." "$r" "$s"

# --- Xác thực SSH: dịch vụ chạy thật nhưng không có khóa nên bị chặn ở tầng ứng dụng.
sshout="$(ex zt-admin-01 ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
  -o ConnectTimeout=8 nobody@ssh.ziti true 2>&1 || true)"
if grep -q 'Permission denied (publickey)' <<<"$sshout"; then s=ĐẠT; else s=LỆCH; fi
row C7 "admin-01 ssh không có khóa" "Permission denied (publickey)" "$(tail -1 <<<"$sshout")" "$s"

{
  echo "# Kiểm thử client Ziti $(date -u +%Y-%m-%dT%H:%M:%SZ)"; echo
  echo "| ID | Kiểm tra | Kỳ vọng | Kết quả | Trạng thái |"; echo "|---|---|---|---|---|"
  printf '%s\n' "${ROWS[@]}"
  echo; echo "Lưu ý: 'bị từ chối' gồm cả trường hợp tên không phân giải (Ziti không công bố dịch vụ cho identity thiếu quyền)."
} > "$OUT/RESULT.md"
docker logs --tail 40 zt-client-01-tunnel > "$OUT/tunnel-client-01.log" 2>&1 || true

echo "Ghi vào $OUT/RESULT.md"
exit "$FAIL"

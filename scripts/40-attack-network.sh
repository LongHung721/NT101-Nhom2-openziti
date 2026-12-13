#!/usr/bin/env bash
# GIAI ĐOẠN 5 (phần mạng): kiểm thử tấn công từ container attacker vào stack Ziti.
#
# Dùng:
#   ./scripts/40-attack-network.sh                 # chạy đầy đủ (quét toàn bộ 65535 cổng)
#   ./scripts/40-attack-network.sh --quick         # quét một dải cổng chọn lọc, để chạy thử nhanh
#   ./scripts/40-attack-network.sh --sniff 30      # thêm bước bắt gói tin 30 giây (xem bên dưới)
#   ./scripts/40-attack-network.sh --label sau-gd4 # ghi vào evidence/ziti/network-sau-gd4/
#
# Điều kiện: lõi Ziti (docker-compose.ziti.yml) và phần app (docker-compose.ziti-apps.yml)
# đang chạy, container attacker đã lên. Container insider (profile "control") là tùy chọn.
#
# CHỈ chạy trong lab do nhóm tự dựng. Script chỉ quét các địa chỉ lấy từ chính các container
# của lab và từ chối mọi địa chỉ ngoài dải mạng riêng 172.16.0.0/12.
#
# LƯU Ý KHI DIỄN GIẢI KẾT QUẢ
#  - Trước khi có policy và client (Giai đoạn 3-4), việc nmap không chạm được web CHỈ chứng
#    minh mô hình mạng của lab đúng thiết kế (Docker tách mạng), CHƯA chứng minh dark service.
#    Bằng chứng dark service phải thu SAU khi client có quyền truy cập được web.ziti: vế "dịch
#    vụ vẫn dùng được" và vế "nmap vẫn không thấy gì" phải cùng đúng. Dùng --label để tách thư mục.
#  - Router và controller PHẢI lắng nghe cổng. Bề mặt tấn công thu hẹp, không bằng không.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

# Git Bash trên Windows tự đổi tham số bắt đầu bằng "/" thành "C:/Program Files/Git/...".
export MSYS_NO_PATHCONV=1
export MSYS2_ARG_CONV_EXCL="*"

# ---------- Tham số và giá trị mặc định (ghi đè bằng biến môi trường nếu A đổi tên/cổng) ----------
ATTACKER="${ATTACKER:-zt-ziti-attacker}"
INSIDER="${INSIDER:-zt-ziti-insider}"
WEB="${WEB:-zt-web}"
TUNNELER="${TUNNELER:-zt-web-tunneler}"
ROUTER="${ROUTER:-zt-router}"
CONTROLLER="${CONTROLLER:-zt-controller}"
CTRL_NET="${CTRL_NET:-zt-ctrl-net}"
APP_NET="${APP_NET:-zt-app-net}"
WEB_IP="${WEB_IP:-172.29.0.10}"
SSH="${SSH:-zt-ssh}"
SSH_IP="${SSH_IP:-172.29.0.12}"
KALI_IMAGE="${KALI_IMAGE:-ziti-lab/kali:local}"
HOST_TIMEOUT="${HOST_TIMEOUT:-300s}"      # trần thời gian quét một host khi dùng -Pn
QUICK_PORTS="${QUICK_PORTS:-1-1024,1280,3022,6262,8080,8443,10080}"

envval() { # envval KHÓA MẶC_ĐỊNH: đọc từ .env nếu có
  local v=""
  if [ -f .env ]; then v="$(grep -E "^$1=" .env | tail -n 1 | cut -d= -f2- | tr -d '[:space:]' || true)"; fi
  printf '%s' "${v:-$2}"
}
ROUTER_EDGE_PORT="${ROUTER_EDGE_PORT:-$(envval ZITI_ROUTER_PORT 3022)}"
ROUTER_LINK_PORT="${ROUTER_LINK_PORT:-$(envval ZITI_ROUTER_LISTENER_BIND_PORT 10080)}"
CTRL_API_PORT="${CTRL_API_PORT:-$(envval ZITI_CTRL_EDGE_ADVERTISED_PORT 1280)}"
CTRL_PLANE_PORT="${CTRL_PLANE_PORT:-$(envval ZITI_CTRL_ADVERTISED_PORT 6262)}"

QUICK=0; SNIFF_SECS=0; LABEL=""
while [ $# -gt 0 ]; do
  case "$1" in
    --quick) QUICK=1 ;;
    --sniff) shift; SNIFF_SECS="${1:?--sniff cần số giây, ví dụ --sniff 30}" ;;
    --label) shift; LABEL="-${1:?--label cần một tên}" ;;
    -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
    *) echo "Tham số không hợp lệ: $1 (xem --help)"; exit 2 ;;
  esac
  shift
done
case "$SNIFF_SECS" in ''|*[!0-9]*) echo "--sniff cần một số nguyên"; exit 2 ;; esac

if [ "$QUICK" -eq 1 ]; then PORT_ARG="-p${QUICK_PORTS}"; else PORT_ARG="-p-"; fi
# Giữ NGUYÊN các cờ của baseline (-sS -sV -p- -T4 --reason -n) để so sánh công bằng.
NMAP_BASE=(-sS -sV "$PORT_ARG" -T4 --reason -n)

OUT_HOST="evidence/ziti/network${LABEL}"
OUT_CTR="/${OUT_HOST}"
RES="$OUT_HOST/.results.tsv"

step() { printf '\n==> %s\n' "$*"; }
die()  { printf 'LỖI: %s\n' "$*" >&2; exit 1; }
rec()  { printf '%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" "$5" >> "$RES"; printf '   [%s] %s: %s\n' "$5" "$1" "$4"; }

# ---------- Hàm trợ giúp ----------
running()  { [ "$(docker inspect -f '{{.State.Running}}' "$1" 2>/dev/null || true)" = "true" ]; }
nets_of()  { docker inspect -f '{{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$1" 2>/dev/null | xargs -n1 2>/dev/null | sort | tr '\n' ' ' | sed 's/ $//'; }
net_ip()   { docker inspect -f "{{with index .NetworkSettings.Networks \"$2\"}}{{.IPAddress}}{{end}}" "$1" 2>/dev/null || true; }
lab_ip_ok(){ printf '%s' "$1" | grep -Eq '^172\.(1[6-9]|2[0-9]|3[01])\.[0-9]+\.[0-9]+$'; }
need_ip()  { lab_ip_ok "$1" || die "$2: địa chỉ '$1' không nằm trong dải mạng riêng của lab, dừng để tránh quét nhầm."; }

count_open() { { grep -ho '[0-9]\+/open/' "$1" 2>/dev/null || true; } | wc -l | tr -d ' '; }
list_open()  { { grep -ho '[0-9]\+/open/tcp//[^/]*' "$1" 2>/dev/null || true; } | sed 's#/open/tcp//#/tcp #' | paste -sd, - | sed 's/,/, /g'; }
host_up()    { { grep -c 'Status: Up' "$1" 2>/dev/null || true; } | head -n 1; }

run_nmap() { # run_nmap CONTAINER TÊN_FILE MỤC_TIÊU [cờ thêm...]
  local ctr="$1" name="$2" target="$3"; shift 3
  docker exec "$ctr" nmap "${NMAP_BASE[@]}" "$@" -oA "$OUT_CTR/$name" "$target" \
    > "$OUT_HOST/$name.stdout" 2>&1 || true
}

# ---------- 0. Kiểm tra điều kiện ----------
command -v docker >/dev/null 2>&1 || die "chưa cài docker"
docker info >/dev/null 2>&1 || die "không nối được Docker daemon"
for c in "$ATTACKER" "$WEB" "$ROUTER" "$CONTROLLER"; do
  running "$c" || die "container '$c' chưa chạy. Bật lõi Ziti và phần app trước (xem đầu file docker-compose.ziti-apps.yml)."
done
TUNNELER_UP=0; running "$TUNNELER" && TUNNELER_UP=1
INSIDER_UP=0;  running "$INSIDER"  && INSIDER_UP=1
SSH_UP=0;      running "$SSH"      && SSH_UP=1

ROUTER_IP="$(net_ip "$ROUTER" "$CTRL_NET")";         need_ip "$ROUTER_IP" "router"
CTRL_IP="$(net_ip "$CONTROLLER" "$CTRL_NET")";       need_ip "$CTRL_IP" "controller"
need_ip "$WEB_IP" "web"
TUNNELER_IP=""
if [ "$TUNNELER_UP" -eq 1 ]; then TUNNELER_IP="$(net_ip "$TUNNELER" "$CTRL_NET")"; need_ip "$TUNNELER_IP" "web-tunneler"; fi
if [ "$SSH_UP" -eq 1 ]; then need_ip "$SSH_IP" "ssh"; fi

mkdir -p "$OUT_HOST"
: > "$RES"

step "Thông tin môi trường"
{
  echo "Thời điểm (UTC): $(date -u '+%Y-%m-%d %H:%M:%S')"
  echo "Chế độ quét: $([ "$QUICK" -eq 1 ] && echo "nhanh (-p${QUICK_PORTS})" || echo 'đầy đủ (-p-)')"
  echo "Cờ nmap gốc: ${NMAP_BASE[*]}"
  echo "Địa chỉ: web=$WEB_IP  ssh=$([ "$SSH_UP" -eq 1 ] && echo "$SSH_IP" || echo '(không chạy)')  router=$ROUTER_IP  controller=$CTRL_IP  web-tunneler=${TUNNELER_IP:-(không chạy)}"
  echo "Cổng đã cấu hình: router edge=$ROUTER_EDGE_PORT, router link=$ROUTER_LINK_PORT, controller API=$CTRL_API_PORT, controller control=$CTRL_PLANE_PORT"
  docker --version
  echo "--- nmap ---";    docker exec "$ATTACKER" nmap --version 2>&1 | head -n 2
  echo "--- openssl ---"; docker exec "$ATTACKER" openssl version 2>&1
  echo "--- curl ---";    docker exec "$ATTACKER" curl --version 2>&1 | head -n 1
  echo "--- image đang chạy ---"
  for c in "$WEB" "$SSH" "$TUNNELER" "$ROUTER" "$CONTROLLER" "$ATTACKER"; do
    docker inspect --format '{{.Name}}: {{.Config.Image}}' "$c" 2>/dev/null || true
  done
} > "$OUT_HOST/environment.txt" 2>&1
echo "đã ghi $OUT_HOST/environment.txt"

# ---------- P. Kiểm tra mô hình mạng (điều kiện để các kết quả bên dưới có ý nghĩa) ----------
step "P. Kiểm tra mô hình mạng của lab"
PORTS_PUBLISHED="$(docker port "$WEB" 2>/dev/null || true)"
if [ -z "$PORTS_PUBLISHED" ]; then
  rec P1 "Web không publish cổng ra host" "không có cổng nào" "không có cổng nào" "ĐẠT"
else
  rec P1 "Web không publish cổng ra host" "không có cổng nào" "$(printf '%s' "$PORTS_PUBLISHED" | paste -sd';' -)" "LỆCH"
fi
WEB_NETS="$(nets_of "$WEB")"
if [ "$WEB_NETS" = "$APP_NET" ]; then
  rec P2 "Web chỉ nằm trong $APP_NET" "$APP_NET" "$WEB_NETS" "ĐẠT"
else
  rec P2 "Web chỉ nằm trong $APP_NET" "$APP_NET" "${WEB_NETS:-(rỗng)}" "LỆCH"
fi
ATK_NETS="$(nets_of "$ATTACKER")"
if printf ' %s ' "$ATK_NETS" | grep -q " $APP_NET "; then
  rec P3 "Attacker KHÔNG nằm trong $APP_NET" "không có $APP_NET" "$ATK_NETS" "LỆCH"
else
  rec P3 "Attacker KHÔNG nằm trong $APP_NET" "không có $APP_NET" "$ATK_NETS" "ĐẠT"
fi
if [ "$SSH_UP" -eq 1 ]; then
  SSH_PUB="$(docker port "$SSH" 2>/dev/null || true)"; SSH_NETS="$(nets_of "$SSH")"
  if [ -z "$SSH_PUB" ] && [ "$SSH_NETS" = "$APP_NET" ]; then S="ĐẠT"; else S="LỆCH"; fi
  rec P4 "SSH không publish cổng và chỉ nằm trong $APP_NET" "không có cổng publish; mạng: $APP_NET" "cổng publish: ${SSH_PUB:-không có}; mạng: ${SSH_NETS:-(rỗng)}" "$S"
else
  rec P4 "SSH không publish cổng và chỉ nằm trong $APP_NET" "không có cổng publish; mạng: $APP_NET" "container $SSH chưa chạy" "BỎ QUA"
fi

# ---------- N1-N2. Quét web từ bên ngoài ----------
step "N1. nmap vào web (cùng cờ với baseline)"
run_nmap "$ATTACKER" nmap-web "$WEB_IP"
N=$(count_open "$OUT_HOST/nmap-web.gnmap"); UP=$(host_up "$OUT_HOST/nmap-web.gnmap")
if [ "$N" -eq 0 ]; then S="ĐẠT"; else S="LỆCH"; fi
rec N1 "nmap (không -Pn) vào web" "không thấy cổng mở" "host phản hồi: $UP, cổng mở: $N" "$S"

step "N2. nmap -Pn vào web (ép quét dù host không phản hồi ping)"
run_nmap "$ATTACKER" nmap-web-Pn "$WEB_IP" -Pn --max-retries 1 --host-timeout "$HOST_TIMEOUT"
N=$(count_open "$OUT_HOST/nmap-web-Pn.gnmap")
NOTE=""; grep -qi 'host timeout' "$OUT_HOST/nmap-web-Pn.stdout" 2>/dev/null && NOTE=" (nmap dừng do quá ${HOST_TIMEOUT}, chưa quét hết)"
if [ "$N" -eq 0 ]; then S="ĐẠT"; else S="LỆCH"; fi
rec N2 "nmap -Pn vào web (thêm --max-retries 1, --host-timeout $HOST_TIMEOUT)" "không thấy cổng mở" "cổng mở: $N$NOTE" "$S"

# ---------- N3. Tunneler của server ----------
if [ "$TUNNELER_UP" -eq 1 ]; then
  step "N3. nmap vào web-tunneler (nằm chung zt-ctrl-net với attacker)"
  run_nmap "$ATTACKER" nmap-tunneler "$TUNNELER_IP"
  N=$(count_open "$OUT_HOST/nmap-tunneler.gnmap")
  if [ "$N" -eq 0 ]; then S="ĐẠT"; else S="LỆCH"; fi
  rec N3 "nmap vào web-tunneler" "không thấy cổng mở (tunneler chỉ nối outbound)" "cổng mở: $N$([ "$N" -gt 0 ] && echo " ($(list_open "$OUT_HOST/nmap-tunneler.gnmap"))")" "$S"
else
  rec N3 "nmap vào web-tunneler" "không thấy cổng mở" "container $TUNNELER chưa chạy" "BỎ QUA"
fi

# ---------- N10. SSH từ bên ngoài ----------
if [ "$SSH_UP" -eq 1 ]; then
  step "N10. nmap -Pn vào ssh (cùng cờ với N2)"
  run_nmap "$ATTACKER" nmap-ssh-Pn "$SSH_IP" -Pn --max-retries 1 --host-timeout "$HOST_TIMEOUT"
  N=$(count_open "$OUT_HOST/nmap-ssh-Pn.gnmap")
  NOTE=""; grep -qi 'host timeout' "$OUT_HOST/nmap-ssh-Pn.stdout" 2>/dev/null && NOTE=" (nmap dừng do quá ${HOST_TIMEOUT}, chưa quét hết)"
  if [ "$N" -eq 0 ]; then S="ĐẠT"; else S="LỆCH"; fi
  rec N10 "nmap -Pn vào ssh (thêm --max-retries 1, --host-timeout $HOST_TIMEOUT)" "không thấy cổng 22 hay cổng nào mở" "cổng mở: $N$NOTE" "$S"
else
  rec N10 "nmap -Pn vào ssh" "không thấy cổng mở" "container $SSH chưa chạy" "BỎ QUA"
fi

# ---------- N4-N5. Bề mặt còn lại: router và controller ----------
step "N4. nmap vào router"
run_nmap "$ATTACKER" nmap-router "$ROUTER_IP"
rec N4 "Cổng router lộ ra" "chỉ các cổng đã khai báo ($ROUTER_EDGE_PORT, $ROUTER_LINK_PORT)" "$(list_open "$OUT_HOST/nmap-router.gnmap")" "INFO"

step "N5. nmap vào controller"
run_nmap "$ATTACKER" nmap-controller "$CTRL_IP"
rec N5 "Cổng controller lộ ra" "chỉ các cổng đã khai báo ($CTRL_API_PORT, $CTRL_PLANE_PORT)" "$(list_open "$OUT_HOST/nmap-controller.gnmap")" "INFO"

# ---------- N6. TLS tới router khi không có chứng chỉ client ----------
step "N6. Kết nối TLS tới router mà không có chứng chỉ client (kịch bản 7)"
docker exec -i "$ATTACKER" bash -s -- "$ROUTER_IP" "$ROUTER_EDGE_PORT" > "$OUT_HOST/tls-router.txt" 2>&1 <<'EOS' || true
ip="$1"; port="$2"
echo "### 1. Bắt tay TLS, KHÔNG xuất trình chứng chỉ client"
timeout 10 openssl s_client -connect "$ip:$port" -brief </dev/null 2>&1 | head -n 25
echo
echo "### 2. Chứng chỉ server của router"
timeout 10 openssl s_client -connect "$ip:$port" </dev/null 2>/dev/null | openssl x509 -noout -subject -issuer -dates 2>&1
echo
echo "### 3. Gửi một yêu cầu HTTP chữ rõ qua kênh TLS"
printf 'GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n' \
  | timeout 10 openssl s_client -connect "$ip:$port" -quiet 2>/dev/null | head -c 4096 > /tmp/tls-resp.bin || true
echo "số byte phản hồi: $(wc -c < /tmp/tls-resp.bin)"
if grep -aq '^HTTP/1' /tmp/tls-resp.bin; then echo "KẾT QUẢ: có phản hồi HTTP"; else echo "KẾT QUẢ: không có phản hồi HTTP"; fi
rm -f /tmp/tls-resp.bin
EOS
HS="$(grep -Ei 'Protocol version|Ciphersuite|Verification' "$OUT_HOST/tls-router.txt" 2>/dev/null | head -n 3 | tr '\n' ';' | sed 's/;$//')"
if grep -q 'KẾT QUẢ: không có phản hồi HTTP' "$OUT_HOST/tls-router.txt"; then S="ĐẠT"; else S="LỆCH"; fi
rec N6 "Router khi không có chứng chỉ client" "cổng mở nhưng không dùng được như dịch vụ web" "${HS:-(không có thông tin bắt tay)}; phản hồi HTTP: $([ "$S" = "ĐẠT" ] && echo 'không có' || echo 'CÓ')" "$S"

# ---------- N7. API controller không xác thực ----------
step "N7. Gọi API controller khi chưa đăng nhập"
docker exec -i "$ATTACKER" bash -s -- "$CTRL_IP" "$CTRL_API_PORT" > "$OUT_HOST/controller-api.txt" 2>&1 <<'EOS' || true
ip="$1"; port="$2"
code() { curl -sk -m 8 -o /dev/null -w '%{http_code}' "$@" || true; }
echo "GET /edge/client/v1/version        (công khai)    : HTTP $(code "https://$ip:$port/edge/client/v1/version")"
echo "GET /edge/client/v1/services       (cần phiên)    : HTTP $(code "https://$ip:$port/edge/client/v1/services")"
echo "GET /edge/management/v1/identities (cần admin)    : HTTP $(code "https://$ip:$port/edge/management/v1/identities")"
echo "GET http:// (chữ rõ) tới cổng TLS                 : HTTP $(code "http://$ip:$port/")"
EOS
code_of() { grep -F "$1" "$OUT_HOST/controller-api.txt" 2>/dev/null | grep -o 'HTTP [0-9]*' | head -n 1 | cut -d' ' -f2; }
C_SVC="$(code_of '/edge/client/v1/services')"; C_ID="$(code_of '/edge/management/v1/identities')"; C_VER="$(code_of '/edge/client/v1/version')"
case "${C_SVC:-000}:${C_ID:-000}" in
  40[13]:40[13]) S="ĐẠT" ;;
  *) S="LỆCH" ;;
esac
rec N7 "API controller khi chưa đăng nhập" "services và identities bị từ chối (401/403)" "services=${C_SVC:-?}, identities=${C_ID:-?}, version=${C_VER:-?} (endpoint version công khai: lộ phiên bản)" "$S"

# ---------- N8. Đối chứng: kẻ đã ở sẵn trong mạng của web ----------
if [ "$INSIDER_UP" -eq 1 ]; then
  step "N8. Đối chứng: nmap từ container insider (cùng $APP_NET với web)"
  run_nmap "$INSIDER" nmap-web-insider "$WEB_IP"
  N=$(count_open "$OUT_HOST/nmap-web-insider.gnmap")
  if [ "$N" -ge 1 ]; then S="ĐẠT"; else S="LỆCH"; fi
  rec N8 "ĐỐI CHỨNG: nmap từ insider vào web" "vẫn thấy cổng 80 (Ziti không che dịch vụ khỏi kẻ cùng mạng với server)" "cổng mở: $N $(list_open "$OUT_HOST/nmap-web-insider.gnmap")" "$S"
  if [ "$SSH_UP" -eq 1 ]; then
    run_nmap "$INSIDER" nmap-ssh-insider "$SSH_IP"
    N=$(count_open "$OUT_HOST/nmap-ssh-insider.gnmap")
    if [ "$N" -ge 1 ]; then S="ĐẠT"; else S="LỆCH"; fi
    rec N8b "ĐỐI CHỨNG: nmap từ insider vào ssh" "vẫn thấy cổng 22" "cổng mở: $N $(list_open "$OUT_HOST/nmap-ssh-insider.gnmap")" "$S"
  fi
else
  rec N8 "ĐỐI CHỨNG: nmap từ insider vào web" "vẫn thấy cổng 80" "container $INSIDER chưa chạy. Bật: docker compose -f docker-compose.ziti-apps.yml --profile control up -d insider" "BỎ QUA"
fi

# ---------- N9. Bắt gói tin (tùy chọn) ----------
if [ "$SNIFF_SECS" -gt 0 ]; then
  step "N9. Bắt gói tin ở tunneler trong ${SNIFF_SECS}s"
  if [ "$TUNNELER_UP" -ne 1 ]; then
    rec N9 "Nghe lén đường tunneler → router" "chỉ thấy TLS" "container $TUNNELER chưa chạy" "BỎ QUA"
  else
    PCAP_CTR="$OUT_CTR/sniff-tunneler.pcap"
    echo ">>> TRONG ${SNIFF_SECS} GIÂY TỚI, hãy truy cập dịch vụ qua overlay từ máy client có quyền, ví dụ:"
    echo ">>>     curl http://web.ziti      (chạy vài lần)"
    # Container tạm dùng chung network namespace với tunneler và chung volume /evidence với attacker.
    docker run --rm --name zt-ziti-sniff --net "container:$TUNNELER" --volumes-from "$ATTACKER" \
      --cap-add NET_RAW --cap-add NET_ADMIN "$KALI_IMAGE" \
      sh -c "timeout $SNIFF_SECS tcpdump -i any -n -U -w $PCAP_CTR tcp 2>/dev/null; true" || true

    TOTAL=$(docker exec "$ATTACKER" sh -c "tcpdump -nn -r $PCAP_CTR 'tcp port $ROUTER_EDGE_PORT' 2>/dev/null | wc -l" | tr -d ' \r')
    TLSAPP=$(docker exec "$ATTACKER" sh -c "tcpdump -nn -r $PCAP_CTR 'tcp port $ROUTER_EDGE_PORT and tcp[((tcp[12]&0xf0)>>2):2] = 0x1703' 2>/dev/null | wc -l" | tr -d ' \r')
    PLAIN=$(docker exec "$ATTACKER" sh -c "tcpdump -nn -A -r $PCAP_CTR 'tcp port $ROUTER_EDGE_PORT' 2>/dev/null | grep -aEc 'HTTP/1\\.[01]|GET /|<html|Dịch vụ nội bộ' || true" | tr -d ' \r')
    LOCAL=$(docker exec "$ATTACKER" sh -c "tcpdump -nn -A -r $PCAP_CTR 'tcp port 80 and host $WEB_IP' 2>/dev/null | grep -aEc 'HTTP/1\\.[01]|GET /' || true" | tr -d ' \r')
    if [ "${TOTAL:-0}" -eq 0 ]; then
      rec N9 "Nghe lén đường tunneler → router (cổng $ROUTER_EDGE_PORT)" "chỉ thấy TLS, không đọc được nội dung" "không bắt được gói nào, chưa có ai truy cập web.ziti trong lúc bắt" "BỎ QUA"
    else
      if [ "${PLAIN:-0}" -eq 0 ]; then S="ĐẠT"; else S="LỆCH"; fi
      rec N9 "Nghe lén đường tunneler → router (cổng $ROUTER_EDGE_PORT)" "chỉ thấy TLS, không đọc được nội dung" "$TOTAL gói, $TLSAPP gói TLS application data, dấu hiệu HTTP chữ rõ: ${PLAIN:-0}" "$S"
      rec N9b "Đoạn nội bộ tunneler → web (cổng 80)" "HTTP chữ rõ, vì nằm trong $APP_NET (cần ghi vào phần hạn chế của báo cáo)" "dòng HTTP chữ rõ: ${LOCAL:-0}" "INFO"
    fi
  fi
fi

# ---------- Hoàn tất ----------
docker exec "$ATTACKER" chown -R "$(id -u):$(id -g)" "/evidence/ziti" >/dev/null 2>&1 || true

step "Tổng hợp RESULT.md"
{
  echo "# Kết quả kiểm thử tấn công mạng (có Ziti)"
  echo
  echo "Tạo bởi scripts/40-attack-network.sh lúc $(date -u '+%Y-%m-%d %H:%M:%S') UTC. Chế độ: $([ "$QUICK" -eq 1 ] && echo 'nhanh' || echo 'đầy đủ -p-')."
  echo
  echo "| Mã | Nội dung | Kỳ vọng | Thực tế | Kết quả |"
  echo "|---|---|---|---|---|"
  # Dấu "|" trong nội dung (vd "ssl|unknown" của nmap) sẽ làm vỡ cột bảng Markdown, nên thoát nó.
  esc() { printf '%s' "$1" | sed 's/|/\\|/g'; }
  while IFS=$'\t' read -r id desc exp act res; do
    printf '| %s | %s | %s | %s | %s |\n' "$id" "$(esc "$desc")" "$(esc "$exp")" "$(esc "$act")" "$res"
  done < "$RES"
  echo
  echo "Ý nghĩa cột Kết quả: ĐẠT = đúng kỳ vọng, LỆCH = khác kỳ vọng (cần xem lại cấu hình hoặc giải thích trong báo cáo), INFO = chỉ ghi nhận, BỎ QUA = thiếu điều kiện chạy."
  echo
  echo "## Lưu ý khi dùng làm bằng chứng"
  echo "- Nếu chưa có policy và client truy cập được web.ziti, việc nmap không thấy web chỉ phản ánh Docker tách mạng, chưa phải bằng chứng dark service."
  echo "- Router và controller vẫn phải lắng nghe cổng (xem N4, N5): bề mặt tấn công thu hẹp, không bằng không."
  echo "- Đối chứng N8 cho thấy ranh giới của Ziti: nó bảo vệ đường vào qua mạng, không che dịch vụ khỏi kẻ đã ở cùng mạng với server."
  echo
  echo "## Tệp bằng chứng"
  echo "nmap-*.nmap/.gnmap/.xml (kết quả quét), nmap-*.stdout (đầu ra gốc), tls-router.txt, controller-api.txt, environment.txt, và sniff-tunneler.pcap nếu dùng --sniff (mở bằng Wireshark)."
} > "$OUT_HOST/RESULT.md"
rm -f "$RES"

echo
echo "Xong. Xem $OUT_HOST/RESULT.md"
if grep -q '| LỆCH |' "$OUT_HOST/RESULT.md"; then
  echo "Có mục LỆCH so với kỳ vọng, hãy xem bảng trong RESULT.md."
  exit 1
fi

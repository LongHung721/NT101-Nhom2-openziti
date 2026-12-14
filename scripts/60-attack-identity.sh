#!/usr/bin/env bash
# GIAI ĐOẠN 5 (phần danh tính): tấn công/kiểm thử ở tầng identity của OpenZiti.
#
# Dùng:
#   ./scripts/60-attack-identity.sh                # chạy các kịch bản
#   ./scripts/60-attack-identity.sh --label NAME   # ghi vào evidence/ziti/identity-NAME/
#
# Điều kiện: lõi Ziti đang chạy (zt-controller) và container attacker (zt-ziti-attacker) đã lên.
# KHÔNG cần tunneler/client: script tự tạo các identity dùng-một-lần tên "idtest-*", enroll bằng
# CLI trong container controller, rồi gọi thẳng Edge Client API từ container attacker bằng chứng
# chỉ thư của identity (mTLS), đúng như một tunneler sẽ làm. Không đụng tới client-01/02, admin-01.
# Chạy lại nhiều lần được: đầu và cuối mỗi lần chạy đều xóa mọi identity "idtest-*".
#
# Kịch bản:
#   I1  enroll lần đầu bằng JWT hợp lệ                  -> thành công (điều kiện tiên quyết)
#   I2  dùng lại JWT đã enroll (replay)                  -> bị từ chối
#   I3  JWT bị sửa chữ ký                                -> bị từ chối
#   I4  chuỗi rác thay JWT                               -> bị từ chối
#   I5  identity có role "clients": xác thực OK, thấy web-service, KHÔNG thấy ssh-service
#   I6  xác thực không có chứng thư                      -> bị từ chối
#   I7  xác thực bằng chứng thư tự ký (không do CA của controller cấp) -> bị từ chối
#   I8  identity không role: xác thực OK nhưng không thấy dịch vụ nào (default deny)
#   I9  thu hồi: gỡ role "clients" -> mất quyền thấy web-service
#   I10 xóa identity -> chứng thư cũ không còn xác thực được
#
# Chưa có: JWT hết hạn (cần tạo enrollment với thời hạn ngắn). Ghi vào phần hạn chế của báo cáo.
#
# CHƯA chạy trên Docker thật. Cú pháp lệnh `ziti edge ...` có thể lệch theo phiên bản; nếu điều kiện
# tiên quyết (I1, đăng nhập, tạo identity) hỏng, script dừng với mã 3 và in lỗi gốc, KHÔNG báo LỆCH.
# Script không in và không ghi JWT/khóa riêng ra evidence.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL="*"

CONTROLLER="${CONTROLLER:-zt-controller}"
ZITI="${ZITI_BIN:-/var/openziti/ziti-bin/ziti}"   # `ziti` không nằm trong PATH của container quickstart
ATTACKER="${ATTACKER:-zt-ziti-attacker}"
API="${CTRL_API:-https://ziti-edge-controller:1280}"
WORK=/tmp/idtest                      # thư mục tạm TRONG container controller / attacker

LABEL=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --label) LABEL="-${2:?thiếu tên}"; shift 2 ;;
    *) echo "Tham số lạ: $1" >&2; exit 2 ;;
  esac
done
OUT="evidence/ziti/identity${LABEL}"; mkdir -p "$OUT"
LOG="$OUT/commands.log"; : > "$LOG"

envval() { [[ -f .env ]] && grep -E "^$1=" .env | tail -1 | cut -d= -f2- | tr -d '\r"' || true; }
ZITI_USER="${ZITI_USER:-$(envval ZITI_USER)}"; ZITI_USER="${ZITI_USER:-admin}"
ZITI_PWD="${ZITI_PWD:-$(envval ZITI_PWD)}"
[[ -n "$ZITI_PWD" ]] || { echo "[x] Không có ZITI_PWD trong .env" >&2; exit 3; }

die() { echo "[x] $*" >&2; exit 3; }
for c in "$CONTROLLER" "$ATTACKER"; do
  [[ "$(docker inspect -f '{{.State.Running}}' "$c" 2>/dev/null)" == true ]] || die "container $c không chạy"
done

# ---------- tiện ích ----------
zc() { docker exec "$CONTROLLER" "$@"; }                       # chạy trong controller
za() { docker exec "$ATTACKER" "$@"; }                         # chạy trong attacker
logrun() { printf '$ %s\n' "$*" >> "$LOG"; }

NAMES=(idtest-replay idtest-tamper idtest-web idtest-none idtest-revoke)

cleanup() {
  for n in "${NAMES[@]}"; do zc "$ZITI" edge delete identity "$n" >/dev/null 2>&1 || true; done
  zc rm -rf "$WORK" >/dev/null 2>&1 || true
  za rm -rf "$WORK" >/dev/null 2>&1 || true
}
trap cleanup EXIT

zlogin() {
  docker exec -e ZITI_PWD="$ZITI_PWD" -e ZITI_USER="$ZITI_USER" "$CONTROLLER" sh -c \
    "'$ZITI' edge login '$API' -u \"\$ZITI_USER\" -p \"\$ZITI_PWD\" -y" >>"$LOG" 2>&1
}

# Lệnh CLI hỏng cú pháp (khác với "bị từ chối vì lý do bảo mật") thì dừng, tránh báo ĐẠT giả.
cli_misuse() { grep -qiE 'unknown (flag|command|shorthand)|accepts [0-9]+ arg|required flag|jwt file does not exist' <<<"$1"; }

# Enroll: in thông điệp lỗi (rút gọn) ra stdout, trả mã thoát của lệnh.
enroll() { # $1=file jwt trong controller  $2=file json đầu ra
  local out rc=0
  logrun "ziti edge enroll <jwt> -o <out>"
  out="$(zc "$ZITI" edge enroll "$1" -o "$2" 2>&1)" || rc=$?
  printf '%s\n' "$out" | sed 's/eyJ[A-Za-z0-9._-]*/<jwt>/g' >> "$LOG"
  cli_misuse "$out" && die "Cú pháp 'ziti edge enroll' không đúng với phiên bản này. Xem $LOG"
  LAST_MSG="$(printf '%s' "$out" | grep -v '^\s*$' | tail -1 | cut -c1-120)"
  return "$rc"
}

create_identity() { # $1=tên  $2=role (có thể rỗng)
  local n="$1" r="${2:-}" out
  logrun "ziti edge create identity $n ${r:+-a $r} -o $WORK/$n.jwt"
  if [[ -n "$r" ]]; then
    out="$(zc "$ZITI" edge create identity "$n" -a "$r" -o "$WORK/$n.jwt" 2>&1)" || die "tạo identity $n lỗi: $out"
  else
    out="$(zc "$ZITI" edge create identity "$n" -o "$WORK/$n.jwt" 2>&1)" || die "tạo identity $n lỗi: $out"
  fi
  printf '%s\n' "$out" | sed 's/eyJ[A-Za-z0-9._-]*/<jwt>/g' >> "$LOG"
}

# Lấy chứng thư/khóa PEM từ file identity JSON (trong controller) sang attacker, không in ra màn hình.
# JSON dạng {"id":{"key":"pem:-----BEGIN ...\n...","cert":"pem:...","ca":"pem:..."}}
stage_creds() { # $1=tên identity -> tạo $WORK/$1.crt và $WORK/$1.key trong attacker
  local n="$1"
  # Bước 1: chép nguyên file identity JSON sang attacker (qua stdin, có -i)
  zc cat "$WORK/$n.json" \
    | docker exec -i "$ATTACKER" sh -c 'mkdir -p "$1" && cat > "$1/$2.json"' sh "$WORK" "$n" \
    || die "Không chép được file identity của $n sang attacker"
  # Bước 2: trích cert và key ngay trong attacker (không còn đường ống dài ở phía host)
  docker exec "$ATTACKER" sh -c '
    d="$1"; n="$2"
    for k in cert:crt key:key; do
      kind=${k%%:*}; ext=${k##*:}
      tr -d "\n" < "$d/$n.json" \
        | sed -E "s/.*\"$kind\" *: *\"pem:([^\"]*)\".*/\1/" \
        | sed "s/\\\\n/\n/g" > "$d/$n.$ext"
    done
    head -1 "$d/$n.crt" | grep -q "BEGIN CERTIFICATE" && head -1 "$d/$n.key" | grep -q BEGIN
  ' sh "$WORK" "$n" \
    || die "Không trích được chứng thư/khóa của $n từ file identity (định dạng JSON khác dự kiến)"
}

# Xác thực mTLS bằng cert+key; in ra "<mã HTTP> <web:0/1> <ssh:0/1>".
probe() { # $1=file crt  $2=file key (trong attacker)
  za sh -c '
    crt="$1"; key="$2"; api="$3"
    code=$(curl -sk -m 10 --cert "$crt" --key "$key" -X POST -H "content-type: application/json" \
      -d "{}" -o /tmp/idtest.auth -w "%{http_code}" "$api/edge/client/v1/authenticate?method=cert" 2>/dev/null) || code=000
    web=0; ssh=0
    if [ "$code" = 200 ]; then
      tok=$(tr -d "\n" </tmp/idtest.auth | sed -E "s/.*\"token\" *: *\"([^\"]*)\".*/\1/")
      curl -sk -m 10 -H "zt-session: $tok" "$api/edge/client/v1/services?limit=100" -o /tmp/idtest.svc 2>/dev/null || true
      grep -Eq "\"name\" *: *\"web-service\"" /tmp/idtest.svc && web=1
      grep -Eq "\"name\" *: *\"ssh-service\"" /tmp/idtest.svc && ssh=1
    fi
    rm -f /tmp/idtest.auth /tmp/idtest.svc
    echo "$code $web $ssh"' sh "$1" "$2" "$API"
}

ROWS=(); FAIL=0
esc() { printf '%s' "$1" | sed 's/|/\\|/g'; }
row() { # id mô_tả kỳ_vọng kết_quả trạng_thái
  ROWS+=("| $1 | $(esc "$2") | $(esc "$3") | $(esc "$4") | $5 |")
  printf '  [%s] %s: %s -> %s\n' "$5" "$1" "$2" "$4"
  [[ "$5" == "LỆCH" ]] && FAIL=1 || true
}
expect() { # id mô_tả kỳ_vọng kết_quả điều_kiện_đúng(0/1)
  if [[ "$5" == 1 ]]; then row "$1" "$2" "$3" "$4" "ĐẠT"; else row "$1" "$2" "$3" "$4" "LỆCH"; fi
}

# ---------- chuẩn bị ----------
echo "[i] Đăng nhập controller và dọn rác của lần chạy trước..."
zlogin || die "Đăng nhập controller thất bại. Xem $LOG"
for n in "${NAMES[@]}"; do zc "$ZITI" edge delete identity "$n" >/dev/null 2>&1 || true; done
zc sh -c "rm -rf $WORK && mkdir -p $WORK" ; za sh -c "rm -rf $WORK && mkdir -p $WORK"
zc "$ZITI" edge list services 2>>"$LOG" | grep -q web-service \
  || die "Chưa có web-service: chạy controller-init (20-ziti-policy.sh) trước."

create_identity idtest-replay ""
create_identity idtest-tamper ""
create_identity idtest-web    "clients"
create_identity idtest-none   ""
create_identity idtest-revoke "clients"

echo "[i] Chạy kịch bản..."
# I1 + I2: enroll hợp lệ rồi replay
zc cp "$WORK/idtest-replay.jwt" "$WORK/idtest-replay.keep.jwt"
if enroll "$WORK/idtest-replay.jwt" "$WORK/idtest-replay.json"; then
  row I1 "enroll lần đầu bằng JWT hợp lệ" "thành công" "thành công" "ĐẠT"
else
  die "I1 thất bại (điều kiện tiên quyết): $LAST_MSG. Xem $LOG"
fi
rm_json="$WORK/idtest-replay-2.json"
if enroll "$WORK/idtest-replay.keep.jwt" "$rm_json"; then rc=0; else rc=1; fi
expect I2 "dùng lại JWT đã enroll (replay)" "bị từ chối" "$([[ $rc == 1 ]] && echo "bị từ chối: $LAST_MSG" || echo "ENROLL ĐƯỢC LẦN 2")" "$rc"

# I3: JWT bị sửa chữ ký (đổi 4 ký tự cuối)
zc sh -c "f=$WORK/idtest-tamper.jwt; s=\$(tr -d '\n' <\$f); printf '%s' \"\${s%????}AAAA\" > $WORK/tamper.jwt"
if enroll "$WORK/tamper.jwt" "$WORK/tamper.json"; then rc=0; else rc=1; fi
expect I3 "JWT bị sửa chữ ký" "bị từ chối" "$([[ $rc == 1 ]] && echo "bị từ chối: $LAST_MSG" || echo "ENROLL ĐƯỢC")" "$rc"

# I4: chuỗi rác
zc sh -c "printf 'khong.phai.jwt' > $WORK/garbage.jwt"
if enroll "$WORK/garbage.jwt" "$WORK/garbage.json"; then rc=0; else rc=1; fi
expect I4 "chuỗi rác thay JWT" "bị từ chối" "$([[ $rc == 1 ]] && echo "bị từ chối: $LAST_MSG" || echo "ENROLL ĐƯỢC")" "$rc"

# I5: identity có role clients
enroll "$WORK/idtest-web.jwt" "$WORK/idtest-web.json" || die "enroll idtest-web lỗi: $LAST_MSG"
stage_creds idtest-web
read -r code web ssh <<<"$(probe $WORK/idtest-web.crt $WORK/idtest-web.key)"
ok=0; [[ "$code" == 200 && "$web" == 1 && "$ssh" == 0 ]] && ok=1
expect I5 "role clients: xác thực, thấy web-service, không thấy ssh-service" "HTTP 200, web=1, ssh=0" "HTTP $code, web=$web, ssh=$ssh" "$ok"

# I6: không chứng thư
code6="$(za sh -c "curl -sk -m 10 -X POST -H 'content-type: application/json' -d '{}' -o /dev/null -w '%{http_code}' '$API/edge/client/v1/authenticate?method=cert'" 2>/dev/null || true)"
ok=0; [[ "$code6" != 200 ]] && ok=1
expect I6 "xác thực không có chứng thư" "không phải 200" "HTTP ${code6:-000}" "$ok"

# I7: chứng thư tự ký
za sh -c "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
  -subj /CN=idtest-web -keyout $WORK/fake.key -out $WORK/fake.crt" >>"$LOG" 2>&1 || die "Không tạo được chứng thư giả"
read -r code _ _ <<<"$(probe $WORK/fake.crt $WORK/fake.key)"
ok=0; [[ "$code" != 200 ]] && ok=1
expect I7 "chứng thư tự ký, trùng CN với identity thật" "không phải 200" "HTTP $code" "$ok"

# I8: identity không role
enroll "$WORK/idtest-none.jwt" "$WORK/idtest-none.json" || die "enroll idtest-none lỗi: $LAST_MSG"
stage_creds idtest-none
read -r code web ssh <<<"$(probe $WORK/idtest-none.crt $WORK/idtest-none.key)"
ok=0; [[ "$code" == 200 && "$web" == 0 && "$ssh" == 0 ]] && ok=1
expect I8 "identity không role (default deny)" "HTTP 200, web=0, ssh=0" "HTTP $code, web=$web, ssh=$ssh" "$ok"

# I9: thu hồi quyền bằng cách gỡ role
enroll "$WORK/idtest-revoke.jwt" "$WORK/idtest-revoke.json" || die "enroll idtest-revoke lỗi: $LAST_MSG"
stage_creds idtest-revoke
read -r code web ssh <<<"$(probe $WORK/idtest-revoke.crt $WORK/idtest-revoke.key)"
[[ "$code" == 200 && "$web" == 1 ]] || die "Trước khi thu hồi, idtest-revoke phải thấy web-service (HTTP $code web=$web). Kiểm tra policy web-dial."
logrun "ziti edge update identity idtest-revoke --role-attributes ''"
zc "$ZITI" edge update identity idtest-revoke --role-attributes "" >>"$LOG" 2>&1 || die "Gỡ role lỗi. Xem $LOG"
for _ in 1 2 3 4 5; do
  read -r code web ssh <<<"$(probe $WORK/idtest-revoke.crt $WORK/idtest-revoke.key)"
  [[ "$web" == 0 ]] && break; sleep 2
done
ok=0; [[ "$web" == 0 ]] && ok=1
expect I9 "gỡ role clients rồi xác thực lại bằng cùng chứng thư" "mất quyền: web=0" "HTTP $code, web=$web" "$ok"

# I10: xóa identity
logrun "ziti edge delete identity idtest-revoke"
zc "$ZITI" edge delete identity idtest-revoke >>"$LOG" 2>&1 || die "Xóa identity lỗi. Xem $LOG"
for _ in 1 2 3 4 5; do
  read -r code web ssh <<<"$(probe $WORK/idtest-revoke.crt $WORK/idtest-revoke.key)"
  [[ "$code" != 200 ]] && break; sleep 2
done
ok=0; [[ "$code" != 200 ]] && ok=1
expect I10 "xóa identity rồi dùng lại chứng thư cũ" "không phải 200" "HTTP $code" "$ok"

# ---------- ghi kết quả ----------
{
  echo "# Kịch bản tấn công identity $(date -u +%Y-%m-%dT%H:%M:%SZ)"; echo
  echo "Controller: $API. Các identity thử: idtest-* (đã xóa sau khi chạy)."; echo
  echo "| ID | Kịch bản | Kỳ vọng | Kết quả | Trạng thái |"; echo "|---|---|---|---|---|"
  printf '%s\n' "${ROWS[@]}"
  echo
  echo "Ghi chú: I5–I10 gọi Edge Client API bằng mTLS (curl -k vì CA lab tự ký) từ container attacker,"
  echo "tương đương hành vi xác thực của tunneler. Chưa kiểm thử JWT hết hạn."
  echo "Lệnh đã chạy (JWT/khóa đã che): commands.log"
} > "$OUT/RESULT.md"

echo "Ghi vào $OUT/RESULT.md"
exit "$FAIL"

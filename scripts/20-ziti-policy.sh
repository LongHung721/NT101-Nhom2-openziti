#!/usr/bin/env bash
# GIAI ĐOAN 3-4: tao identities, services, configs va policies OpenZiti.
# Tap lenh nay duoc chay trong container zt-controller-init.
set -euo pipefail

ZITI_CTRL_ADDRESS="${ZITI_CTRL_EDGE_ADVERTISED_ADDRESS:-ziti-edge-controller}"
ZITI_CTRL_PORT="${ZITI_CTRL_EDGE_ADVERTISED_PORT:-1280}"
ZITI_USER="${ZITI_USER:-admin}"
ZITI_PWD="${ZITI_PWD:?ZITI_PWD chua duoc dat}"

step() { printf '\n==> %s\n' "$*"; }

step "Dang nhap Edge Management API"
ziti edge login "https://${ZITI_CTRL_ADDRESS}:${ZITI_CTRL_PORT}" \
  -u "$ZITI_USER" \
  -p "$ZITI_PWD" \
  -y

exists_identity() {
  ziti edge list identities 2>/dev/null | grep -Fq "$1"
}

exists_config() {
  ziti edge list configs 2>/dev/null | grep -Fq "$1"
}

exists_service() {
  ziti edge list services 2>/dev/null | grep -Fq "$1"
}

exists_policy() {
  ziti edge list service-policies 2>/dev/null | grep -Fq "$1"
}

exists_edge_router_policy() {
  ziti edge list edge-router-policies 2>/dev/null | grep -Fq "$1"
}

exists_service_edge_router_policy() {
  ziti edge list service-edge-router-policies 2>/dev/null | grep -Fq "$1"
}

# Thu muc luu file JWT (duoc mount tu ./identities tren may host).
JWT_DIR="${JWT_DIR:-/identities}"

create_identity() {
  local name="$1"
  local attributes="${2:-}"
  local jwt="$JWT_DIR/$name.jwt"

  if exists_identity "$name"; then
    # JWT chi lay duoc luc TAO identity. Neu thieu file thi khong tu tao lai duoc.
    if [ -f "$jwt" ]; then
      echo "Identity da ton tai va da co JWT: $name"
    else
      echo "CANH BAO: identity '$name' da ton tai nhung khong co file $jwt"
      echo "          (co the da enroll, hoac tao tu lan chay cu). Neu can JWT moi:"
      echo "          xoa identity trong ZAC (hoac: ziti edge delete identity $name) roi chay lai script."
    fi
    return 0
  fi

  mkdir -p "$JWT_DIR"
  if [ -n "$attributes" ]; then
    ziti edge create identity "$name" --role-attributes "$attributes" -o "$jwt"
  else
    ziti edge create identity "$name" -o "$jwt"
  fi
  chmod a+r "$jwt"   # file do root trong container tao ra; de user tren host doc duoc
}

step "1/5 Tao identities"
create_identity "client-01" "clients"
create_identity "client-02"
create_identity "web-server" "servers"
create_identity "ssh-server" "ssh-servers"
# Nguoi dung duy nhat duoc Dial ssh-service: de chung minh service ssh dung duoc,
# va de doi chung voi client-01 (co quyen web nhung KHONG co quyen ssh).
create_identity "admin-01" "admins"

step "2/5 Tao intercept va host configs"
if exists_config "web.intercept"; then
  echo "Config da ton tai: web.intercept"
else
  ziti edge create config "web.intercept" intercept.v1 \
    '{"protocols":["tcp"],"addresses":["web.ziti"],"portRanges":[{"low":80,"high":80}]}'
fi

if exists_config "web.host"; then
  echo "Config da ton tai: web.host"
else
  ziti edge create config "web.host" host.v1 \
    '{"protocol":"tcp","address":"zt-web","port":80}'
fi

if exists_config "ssh.intercept"; then
  echo "Config da ton tai: ssh.intercept"
else
  ziti edge create config "ssh.intercept" intercept.v1 \
    '{"protocols":["tcp"],"addresses":["ssh.ziti"],"portRanges":[{"low":22,"high":22}]}'
fi

if exists_config "ssh.host"; then
  echo "Config da ton tai: ssh.host"
else
  ziti edge create config "ssh.host" host.v1 \
    '{"protocol":"tcp","address":"zt-ssh","port":22}'
fi

step "3/5 Tao services"
if exists_service "web-service"; then
  echo "Service da ton tai: web-service"
else
  ziti edge create service "web-service" --configs "web.intercept,web.host"
fi

if exists_service "ssh-service"; then
  echo "Service da ton tai: ssh-service"
else
  ziti edge create service "ssh-service" --configs "ssh.intercept,ssh.host"
fi

step "4/5 Tao service policies"
if exists_policy "web-dial"; then
  echo "Policy da ton tai: web-dial"
else
  ziti edge create service-policy "web-dial" Dial \
    --identity-roles "#clients" \
    --service-roles "@web-service"
fi

if exists_policy "web-bind"; then
  echo "Policy da ton tai: web-bind"
else
  ziti edge create service-policy "web-bind" Bind \
    --identity-roles "#servers" \
    --service-roles "@web-service"
fi

if exists_policy "ssh-dial"; then
  echo "Policy da ton tai: ssh-dial"
else
  ziti edge create service-policy "ssh-dial" Dial \
    --identity-roles "#admins" \
    --service-roles "@ssh-service"
fi

if exists_policy "ssh-bind"; then
  echo "Policy da ton tai: ssh-bind"
else
  ziti edge create service-policy "ssh-bind" Bind \
    --identity-roles "#ssh-servers" \
    --service-roles "@ssh-service"
fi

step "5/5 Tao edge router policies"
if exists_edge_router_policy "all-routers"; then
  echo "Policy da ton tai: all-routers"
else
  ziti edge create edge-router-policy "all-routers" \
    --edge-router-roles "#all" \
    --identity-roles "#all"
fi

if exists_service_edge_router_policy "all-svc"; then
  echo "Policy da ton tai: all-svc"
else
  ziti edge create service-edge-router-policy "all-svc" \
    --edge-router-roles "#all" \
    --service-roles "#all"
fi

step "Hoan tat. Xac minh:"
ziti edge list identities
ziti edge list services
ziti edge list service-policies
ziti edge list edge-router-policies
ziti edge list service-edge-router-policies

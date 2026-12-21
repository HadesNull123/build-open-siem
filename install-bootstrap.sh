#!/usr/bin/env bash
# Build Open SIEM: cài máy chủ chung (bootstrap) bằng Docker trong một lệnh.
#
#   sudo ./install-bootstrap.sh                       # trong thư mục mã nguồn đã clone
#   sudo ./install-bootstrap.sh --preset medium --url https://10.0.0.5:8443
#
# Script sẽ: cài Docker nếu thiếu, build image, khởi tạo cụm (CA, mật khẩu cài đặt, tài khoản web
# ngẫu nhiên), chạy container, mở khoá rồi in thông tin đăng nhập MỘT LẦN ra màn hình.
# Không mật khẩu nào được ghi ra đĩa: máy chủ chỉ giữ bản băm, secret trong DB được mã hoá bằng
# vault passphrase, mà passphrase chỉ nằm trong bộ nhớ của container.
#
# Tuỳ chọn:
#   --url URL          địa chỉ các node dùng để gọi máy chủ (mặc định https://<IP chính>:<port>)
#   --port N           cổng HTTPS trên máy này (mặc định 8443)
#   --name NAME        tên cụm (mặc định siem)
#   --preset P         lab | small | medium | large (mặc định small)
#   --plan FILE        kế hoạch cụm tự soạn (plan.json) thay cho --preset
#   --admin-user U     tự đặt tên đăng nhập quản trị (mặc định sinh ngẫu nhiên)
#   --test-mode        bật vai trò selftest để thử luồng cài
#   --src DIR          thư mục mã nguồn (mặc định: thư mục chứa script này, hoặc clone từ --repo)
#   --repo URL --ref R nơi lấy mã nguồn khi chạy script đứng một mình (curl | bash)
#   --reinit           xoá dữ liệu cũ và khởi tạo lại từ đầu
#   --unlock           chỉ mở khoá container đang chạy (sau khi máy khởi động lại)
#   --uninstall        dừng container, xoá volume dữ liệu và image (sau khi đã xuất bàn giao)
set -Eeuo pipefail
umask 077

PORT=8443 URL="" NAME="siem" PRESET="small" PLAN="" ADMIN_USER="" TEST_MODE=0 REINIT=0 ACTION=install
SRC="" REPO="${SIEM_REPO:-https://github.com/HadesNull123/build-open-siem.git}" REF="${SIEM_REF:-main}"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --url) URL="$2"; shift 2 ;;
    --port) PORT="$2"; shift 2 ;;
    --name) NAME="$2"; shift 2 ;;
    --preset) PRESET="$2"; shift 2 ;;
    --plan) PLAN="$2"; shift 2 ;;
    --admin-user) ADMIN_USER="$2"; shift 2 ;;
    --test-mode) TEST_MODE=1; shift ;;
    --src) SRC="$2"; shift 2 ;;
    --repo) REPO="$2"; shift 2 ;;
    --ref) REF="$2"; shift 2 ;;
    --reinit) REINIT=1; shift ;;
    --unlock) ACTION=unlock; shift ;;
    --uninstall) ACTION=uninstall; shift ;;
    -h|--help) sed -n '2,26p' "$0"; exit 0 ;;
    *) echo "Tuỳ chọn không hợp lệ: $1" >&2; exit 2 ;;
  esac
done

say() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
die() { printf '\033[1;31mLỗi:\033[0m %s\n' "$*" >&2; exit 1; }
[[ "$(id -u)" == 0 ]] || die "Cần chạy bằng root (sudo)"
[[ "$PRESET" =~ ^(lab|small|medium|large)$ ]] || die "--preset phải là lab, small, medium hoặc large"
[[ "$PORT" =~ ^[0-9]+$ ]] || die "--port phải là số"
if [[ -n "$PLAN" ]]; then [[ -r "$PLAN" ]] || die "Không đọc được $PLAN"; PLAN="$(realpath "$PLAN")"; fi

# ------------------------------------------------------------------ Docker
install_docker() {
  if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then return; fi
  command -v apt-get >/dev/null 2>&1 || die "Không có apt-get: hãy cài Docker Engine và Docker Compose v2 trước"
  say "Cài Docker (docker.io + docker-compose-v2 từ kho của hệ điều hành)"
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  command -v docker >/dev/null 2>&1 || apt-get install -y -qq docker.io >/dev/null
  docker compose version >/dev/null 2>&1 \
    || apt-get install -y -qq docker-compose-v2 >/dev/null 2>&1 \
    || apt-get install -y -qq docker-compose-plugin >/dev/null 2>&1 \
    || die "Không cài được Docker Compose v2. Xem https://docs.docker.com/engine/install/"
  command -v systemctl >/dev/null 2>&1 && systemctl enable --now docker >/dev/null 2>&1 || true
  docker info >/dev/null 2>&1 || die "Docker daemon chưa chạy"
}

# ------------------------------------------------------------------ mã nguồn
find_src() {
  if [[ -z "$SRC" ]]; then
    local here; here="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || true)"
    if [[ -n "$here" && -f "$here/Dockerfile" && -d "$here/server" ]]; then SRC="$here"; fi
  fi
  if [[ -z "$SRC" ]]; then
    SRC=/opt/build-open-siem
    command -v git >/dev/null 2>&1 || { apt-get update -qq && apt-get install -y -qq git >/dev/null; }
    if [[ -d "$SRC/.git" ]]; then
      say "Cập nhật mã nguồn ở $SRC"; git -C "$SRC" fetch -q --tags origin && git -C "$SRC" checkout -q "$REF"
    else
      say "Tải mã nguồn từ $REPO ($REF)"; git clone -q --branch "$REF" "$REPO" "$SRC"
    fi
  fi
  [[ -f "$SRC/docker-compose.yml" ]] || die "Không thấy docker-compose.yml trong $SRC"
}

dc() { docker compose --project-directory "$SRC" -f "$SRC/docker-compose.yml" "$@"; }

wait_healthy() {
  local _i
  for _i in $(seq 1 60); do
    if dc exec -T bootstrap python -c "import ssl,urllib.request as u; c=ssl.create_default_context(); c.check_hostname=False; c.verify_mode=ssl.CERT_NONE; u.urlopen('https://127.0.0.1:8443/healthz', context=c, timeout=3)" >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  return 1
}

wait_locked() {
  local _i
  for _i in $(seq 1 60); do
    [[ "$(docker inspect -f '{{.State.Running}}' siem-bootstrap 2>/dev/null)" == true ]] && return 0
    sleep 1
  done
  die "Container siem-bootstrap không chạy: docker logs siem-bootstrap"
}

detect_ip() {
  ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i=1;i<=NF;i++) if ($i=="src") {print $(i+1); exit}}'
}

export SIEM_PORT="$PORT"

case "$ACTION" in
  unlock)
    find_src; wait_locked
    say "Nhập vault passphrase (đã in lúc cài) để mở khoá"
    dc exec bootstrap siemctl unlock
    exit 0 ;;
  uninstall)
    find_src
    read -r -p "Xoá container, volume dữ liệu và image của máy chủ chung? Gõ 'xoa' để xác nhận: " ok
    [[ "$ok" == xoa ]] || die "Huỷ"
    dc down -v --rmi local
    say "Đã xoá. Máy chủ chung không còn dữ liệu nào của cụm."
    exit 0 ;;
esac

install_docker
find_src
say "Build image máy chủ chung"
dc build -q bootstrap

if dc run --rm -T --entrypoint test bootstrap -f /var/lib/siem-bootstrap/plan.json 2>/dev/null; then
  if [[ "$REINIT" == 1 ]]; then
    say "Xoá dữ liệu cũ (--reinit)"
    dc down -v
  else
    say "Cụm đã được khởi tạo trước đó: chỉ khởi động lại và mở khoá"
    dc up -d bootstrap
    wait_locked
    dc exec bootstrap siemctl unlock
    wait_healthy && say "Máy chủ chung đang chạy" || die "Máy chủ chưa phản hồi: docker logs siem-bootstrap"
    exit 0
  fi
fi

[[ -n "$URL" ]] || { ip_addr="$(detect_ip)"; [[ -n "$ip_addr" ]] || die "Không đoán được IP, dùng --url"; URL="https://${ip_addr}:${PORT}"; }
[[ "$URL" =~ ^https://[^/]+$ ]] || die "--url phải có dạng https://IP-hoặc-tên:cổng"

# Passphrase sinh ngẫu nhiên, chỉ nằm trong biến của shell này và trong bộ nhớ container.
PASS="$(head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 32)"
init_args=(init --yes --url "$URL" --name "$NAME" --passphrase-file -)
run_args=(--rm -T)
if [[ -n "$PLAN" ]]; then
  init_args+=(--plan /run/plan.json); run_args+=(-v "$PLAN:/run/plan.json:ro")
else
  init_args+=(--preset "$PRESET")
fi
[[ -n "$ADMIN_USER" ]] && init_args+=(--admin-user "$ADMIN_USER")
[[ "$TEST_MODE" == 1 ]] && init_args+=(--test-mode)

say "Khởi tạo cụm '$NAME' (${PLAN:-$PRESET}) tại $URL"
# --rm: container khởi tạo bị xoá ngay cùng nhật ký của nó, nên mật khẩu in ra không nằm lại trong log Docker.
printf '%s' "$PASS" | dc run "${run_args[@]}" bootstrap "${init_args[@]}"

say "Khởi động container và mở khoá"
dc up -d bootstrap
wait_locked
printf '%s' "$PASS" | dc exec -T bootstrap siemctl unlock --passphrase-file -
wait_healthy || die "Máy chủ chưa phản hồi: docker logs siem-bootstrap"

cat <<MSG

========================================================================
Máy chủ chung đang chạy trong Docker (container siem-bootstrap).
Trang web:  ${URL}/login   (đăng nhập bằng tài khoản quản trị in ở trên)

VAULT PASSPHRASE (chỉ hiện một lần, lưu vào trình quản lý mật khẩu):
    ${PASS}
Cần passphrase này mỗi khi container khởi động lại:
    sudo $SRC/install-bootstrap.sh --unlock
và khi xuất gói bàn giao:
    docker exec -it siem-bootstrap siemctl export --out /var/lib/siem-bootstrap/exports/handover.tar.gz.enc
    docker cp siem-bootstrap:/var/lib/siem-bootstrap/exports ./siem-handover
Xong việc thì xoá sạch:  sudo $SRC/install-bootstrap.sh --uninstall
========================================================================
MSG
unset PASS

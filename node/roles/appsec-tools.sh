#!/usr/bin/env bash
# Công cụ kiểm thử bảo mật ứng dụng dùng trong CI hoặc chạy tay, đều đóng gói bằng container:
#   Semgrep CE (LGPL-2.1, quét mã nguồn), OWASP ZAP (Apache 2.0, quét web động), Nuclei (MIT, quét theo template).
# Chỉ quét hệ thống bạn được phép kiểm thử.
# shellcheck disable=SC2034
STEPS=(docker pull wrappers)
s_docker() { install_docker; }
s_pull() { docker pull -q "$SEMGREP_IMAGE"; docker pull -q "$ZAP_IMAGE"; docker pull -q "$NUCLEI_IMAGE"; }
s_wrappers() {
  printf '#!/bin/sh\nexec docker run --rm -v "$PWD:/src" -w /src %s semgrep "$@"\n' "$SEMGREP_IMAGE" >/usr/local/bin/semgrep
  printf '#!/bin/sh\nexec docker run --rm -v "$PWD:/zap/wrk:rw" %s "$@"\n' "$ZAP_IMAGE" >/usr/local/bin/zap
  printf '#!/bin/sh\nexec docker run --rm -v "$HOME/.nuclei:/root" %s "$@"\n' "$NUCLEI_IMAGE" >/usr/local/bin/nuclei
  chmod 755 /usr/local/bin/semgrep /usr/local/bin/zap /usr/local/bin/nuclei
}
role_health() {
  hc "Semgrep chạy được" semgrep --version
  hc "OWASP ZAP có sẵn" zap zap.sh -version
  hc "Nuclei chạy được" nuclei -version
  integration "Semgrep/ZAP/Nuclei -> DefectDojo" appsec-tools defectdojo manual \
    "Đẩy kết quả quét vào DefectDojo bằng API import-scan trong pipeline CI"
}

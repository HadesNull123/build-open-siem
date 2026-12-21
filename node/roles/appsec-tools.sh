#!/usr/bin/env bash
# Application security testing tools for CI or manual runs, all packaged as containers:
#   Semgrep CE (LGPL-2.1, source code scanning), OWASP ZAP (Apache 2.0, dynamic web scanning), Nuclei (MIT, template scanning).
# Only scan systems you are allowed to test.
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
  hc "Semgrep runs" semgrep --version
  hc "OWASP ZAP available" zap zap.sh -version
  hc "Nuclei runs" nuclei -version
  integration "Semgrep/ZAP/Nuclei -> DefectDojo" appsec-tools defectdojo manual \
    "Push scan results into DefectDojo with the import-scan API in the CI pipeline"
}

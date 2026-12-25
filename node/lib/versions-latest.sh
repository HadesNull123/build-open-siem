#!/usr/bin/env bash
# Version mode "latest": at install time, use the newest STABLE release of each component
# (pre-releases, RCs and betas are skipped) instead of the versions pinned in versions.env.
#
# The installer default stays "pinned" (versions that were tested). "latest" is UNTESTED: a new release
# can change its configuration format and break an install step or an integration.
#
# The result is saved to $SIEM_STATE/versions-latest.env on the first run, so re-running the installer on
# the same machine reuses the same versions instead of jumping versions half way. A component whose latest
# release cannot be looked up keeps its pinned version, with a warning.
#
# Wazuh stays on the pinned release of the cluster's branch (plan option wazuh_major: 4.14 or 5.0)
# and is not supported by this installer yet.
# shellcheck disable=SC2034

STABLE_RE='^v?[0-9]+(\.[0-9]+){1,3}$'   # plain version numbers only: no -rc, -beta, -alpha

# Tag of the GitHub "latest release". GitHub never marks a pre-release or a draft as latest.
gh_latest_tag() { # gh_latest_tag owner/repo
  local url tag
  url="$(curl -fsS -o /dev/null -w '%{redirect_url}' --max-time 20 "https://github.com/$1/releases/latest" 2>/dev/null)" || return 1
  tag="${url##*/tag/}"
  [[ "$url" == */tag/* && "$tag" =~ $STABLE_RE ]] || return 1
  printf '%s' "$tag"
}

# Newest stable release of a PyPI package (checked again against STABLE_RE).
pypi_latest() { # pypi_latest package
  local v
  v="$(curl -fsS --max-time 20 "https://pypi.org/pypi/$1/json" 2>/dev/null \
       | python3 -c 'import json,sys;print(json.load(sys.stdin)["info"]["version"])' 2>/dev/null)" || return 1
  [[ "$v" =~ $STABLE_RE ]] || return 1
  printf '%s' "$v"
}

# Newest Kafka release on downloads.apache.org (directories such as 4.4.0/)
kafka_latest() {
  curl -fsS --max-time 20 https://downloads.apache.org/kafka/ 2>/dev/null \
    | grep -oE 'href="[0-9]+\.[0-9]+\.[0-9]+/"' | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | sort -V | tail -1
}

# Download URL of the asset of the latest GitHub release whose name matches a regex (no token needed).
gh_latest_asset() { # gh_latest_asset owner/repo regex
  curl -fsS --max-time 20 -H 'Accept: application/vnd.github+json' \
    "https://api.github.com/repos/$1/releases/latest" 2>/dev/null \
    | python3 -c 'import json,re,sys
d=json.load(sys.stdin)
if d.get("prerelease") or d.get("draft"): sys.exit(1)
for a in d.get("assets", []):
    if re.search(sys.argv[1], a["name"]):
        print(a["browser_download_url"]); break
else: sys.exit(1)' "$2"
}

_LATEST_LINES=()
_latest_set() { # _latest_set DISPLAY-NAME PINNED NEW
  if [[ -n "$3" ]]; then
    _LATEST_LINES+=("$1 $3 (pinned $2)")
  else
    _LATEST_LINES+=("$1 kept at $2 (latest release not found)")
    warn "Could not look up the latest release of $1, keeping the pinned $2"
  fi
}

resolve_latest_versions() {
  local cache="$SIEM_STATE/versions-latest.env" v t
  if [[ -s "$cache" ]]; then
    # shellcheck source=/dev/null
    source "$cache"
    say "Using the versions resolved on the previous run ($cache)"
    return 0
  fi
  say "Version mode: latest stable (untested). Looking up releases..."

  v="$(kafka_latest || true)"
  _latest_set "Kafka" "$KAFKA_VERSION" "$v"
  if [[ -n "$v" ]]; then
    KAFKA_VERSION="$v"
    KAFKA_URL="https://downloads.apache.org/kafka/${KAFKA_VERSION}/kafka_${KAFKA_SCALA}-${KAFKA_VERSION}.tgz"
  fi

  t="$(gh_latest_tag openbao/openbao || true)"
  _latest_set "OpenBao" "$OPENBAO_VERSION" "${t#v}"
  if [[ -n "$t" ]]; then
    OPENBAO_VERSION="${t#v}"
    OPENBAO_DEB_URL="https://github.com/openbao/openbao/releases/download/v${OPENBAO_VERSION}/openbao_${OPENBAO_VERSION}_linux_amd64.deb"
  fi

  t="$(gh_latest_tag keycloak/keycloak || true)"
  _latest_set "Keycloak" "${KEYCLOAK_IMAGE##*:}" "${t#v}"
  [[ -n "$t" ]] && KEYCLOAK_IMAGE="quay.io/keycloak/keycloak:${t#v}"

  v="$(gh_latest_asset Velocidex/velociraptor '^velociraptor-v[0-9.]+-linux-amd64-musl(\.gz)?$' || true)"
  t="$(basename "${v:-x}" | sed -nE 's/^velociraptor-v([0-9.]+)-linux-amd64-musl(\.gz)?$/\1/p')"
  _latest_set "Velociraptor" "$VELOCIRAPTOR_VERSION" "$t"
  if [[ -n "$v" && -n "$t" ]]; then VELOCIRAPTOR_URL="$v"; VELOCIRAPTOR_VERSION="$t"; fi

  v="$(gh_latest_asset warp-tech/warpgate 'x86_64-linux$' || true)"
  t="$(basename "${v:-x}" | sed -nE 's/^warpgate-v([0-9.]+)-x86_64-linux$/\1/p')"
  _latest_set "Warpgate" "$WARPGATE_VERSION" "$t"
  if [[ -n "$v" && -n "$t" ]]; then WARPGATE_VERSION="$t"; WARPGATE_URL="$v"; fi

  t="$(gh_latest_tag helm/helm || true)"
  _latest_set "Helm" "$HELM_VERSION" "${t#v}"
  if [[ -n "$t" ]]; then HELM_VERSION="${t#v}"; HELM_URL="https://get.helm.sh/helm-v${HELM_VERSION}-linux-amd64.tar.gz"; fi

  t="$(gh_latest_tag goharbor/harbor || true)"
  _latest_set "Harbor" "$HARBOR_VERSION" "${t#v}"
  if [[ -n "$t" ]]; then
    HARBOR_VERSION="${t#v}"
    # 2.16 and later name the offline installer with an -amd64 suffix (the harbor role also tries the other name)
    HARBOR_URL="https://github.com/goharbor/harbor/releases/download/v${HARBOR_VERSION}/harbor-offline-installer-v${HARBOR_VERSION}-amd64.tgz"
  fi

  t="$(gh_latest_tag vmware-tanzu/velero-plugin-for-aws || true)"
  _latest_set "Velero AWS plugin" "${VELERO_AWS_PLUGIN_IMAGE##*:}" "$t"
  [[ -n "$t" ]] && VELERO_AWS_PLUGIN_IMAGE="velero/velero-plugin-for-aws:$t"

  v="$(pypi_latest prowler || true)"
  _latest_set "Prowler" "$PROWLER_VERSION" "$v"
  [[ -n "$v" ]] && PROWLER_VERSION="$v"
  v="$(pypi_latest opencanary || true)"
  _latest_set "OpenCanary" "$OPENCANARY_VERSION" "$v"
  [[ -n "$v" ]] && OPENCANARY_VERSION="$v"

  # Docker stacks cloned from git: use the tag of the latest release instead of the pinned tag pattern
  local spec name var repo
  for spec in "MISP docker|MISP_DOCKER_TAG|MISP/misp-docker" "Shuffle|SHUFFLE_TAG|Shuffle/Shuffle" \
              "DFIR-IRIS|IRIS_TAG|dfir-iris/iris-web" "NetBox docker|NETBOX_DOCKER_TAG|netbox-community/netbox-docker" \
              "CISO Assistant|CISO_ASSISTANT_TAG|intuitem/ciso-assistant-community" \
              "DefectDojo|DEFECTDOJO_TAG|DefectDojo/django-DefectDojo" "Caldera|CALDERA_TAG|mitre/caldera"; do
    IFS='|' read -r name var repo <<<"$spec"
    t="$(gh_latest_tag "$repo" || true)"
    _latest_set "$name" "${!var}" "$t"
    [[ -n "$t" ]] && printf -v "$var" '%s' "$t"
  done

  _LATEST_LINES+=("Wazuh stays on the pinned release of the branch the cluster runs (plan option wazuh_major)")
  _LATEST_SUMMARY="$(printf '%s; ' "${_LATEST_LINES[@]}")"

  # Save the result so a re-run uses exactly these versions
  install -d -m 0700 "$SIEM_STATE"
  (umask 077
   for var in KAFKA_VERSION KAFKA_URL OPENBAO_VERSION OPENBAO_DEB_URL KEYCLOAK_IMAGE VELOCIRAPTOR_VERSION \
              VELOCIRAPTOR_URL WARPGATE_VERSION WARPGATE_URL HELM_VERSION HELM_URL HARBOR_VERSION HARBOR_URL \
              VELERO_AWS_PLUGIN_IMAGE PROWLER_VERSION OPENCANARY_VERSION MISP_DOCKER_TAG SHUFFLE_TAG IRIS_TAG \
              NETBOX_DOCKER_TAG CISO_ASSISTANT_TAG DEFECTDOJO_TAG CALDERA_TAG _LATEST_SUMMARY; do
     printf '%s=%q\n' "$var" "${!var}"
   done
  ) >"$cache"
  local line
  for line in "${_LATEST_LINES[@]}"; do say "  $line"; done
}

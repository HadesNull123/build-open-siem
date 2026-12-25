#!/usr/bin/env bash
# Installs the security components on a Kubernetes cluster with Helm, from a machine with kubectl access:
#   Falco (eBPF) + Falcosidekick sending events to Wazuh by syslog, Kyverno + the Pod Security policies
#   in Audit mode, Trivy Operator, Velero (if object storage is available), the Wazuh agent as a DaemonSet.
# Optional variables when running install.sh: SIEM_KUBECONFIG, SIEM_K8S_CLUSTER_NAME,
#   SIEM_VELERO_S3_URL SIEM_VELERO_BUCKET SIEM_VELERO_REGION SIEM_VELERO_KEY SIEM_VELERO_SECRET
# shellcheck disable=SC2034,SC2046  # SC2046: cv prints nothing or one --version flag, used unquoted on purpose
STEPS=(kubeconfig helm repos wait_manager falco kyverno trivy kubescape tetragon velero wazuh_agent charts)

kc() { kubectl --kubeconfig "$(cat "$SIEM_STATE/k8s/kubeconfig")" "$@"; }
hm() { helm --kubeconfig "$(cat "$SIEM_STATE/k8s/kubeconfig")" "$@"; }
# --version for a chart when versions.env pins one (HELM_CHART_FALCO=4.x.y ...); empty = newest chart, recorded below
cv() { local v="HELM_CHART_$1"; [[ -n "${!v:-}" ]] && printf -- '--version=%s' "${!v}"; }

s_kubeconfig() {
  local k="${SIEM_KUBECONFIG:-}"
  for c in "$k" /root/.kube/config /etc/rancher/k3s/k3s.yaml /etc/kubernetes/admin.conf; do
    [[ -n "$c" && -s "$c" ]] && { k="$c"; break; }
  done
  [[ -s "$k" ]] || die "kubeconfig not found. Set SIEM_KUBECONFIG=/path/to/file and run again."
  command -v kubectl >/dev/null || die "kubectl is not installed on this machine"
  echo "$k" >"$SIEM_STATE/k8s/kubeconfig"
  kc cluster-info
  echo "${SIEM_K8S_CLUSTER_NAME:-$(kc config current-context)}" >"$SIEM_STATE/k8s/cluster"
}

s_helm() {
  if ! command -v helm >/dev/null || ! helm version --short | grep -q "v${HELM_VERSION%%.*}"; then
    download "$HELM_URL" /tmp/helm.tgz "${HELM_URL}.sha256sum"
    tar xzf /tmp/helm.tgz -C /tmp linux-amd64/helm
    install -m 755 /tmp/linux-amd64/helm /usr/local/bin/helm
    rm -rf /tmp/helm.tgz /tmp/linux-amd64
  fi
  helm version --short
}

s_repos() {
  hm repo add falcosecurity https://falcosecurity.github.io/charts --force-update
  hm repo add kyverno https://kyverno.github.io/kyverno/ --force-update
  hm repo add aqua https://aquasecurity.github.io/helm-charts/ --force-update
  hm repo add vmware-tanzu https://vmware-tanzu.github.io/helm-charts --force-update
  hm repo update
}

s_wait_manager() { kv_wait wazuh/server/wazuh-1/ready 21600; }
mgr() { peers wazuh-server | awk '$1==1{print $3}'; }
# Where Falcosidekick sends: a forwarder (plain syslog 5514, then the Kafka queue) when the plan has forwarders,
# otherwise the Wazuh master on 514
falco_target() {
  local n t
  n="$(planned_count log-pipeline)"
  if [[ "$n" != 0 && -n "$(plan_opt intake_vip)" ]]; then
    echo "$(plan_opt intake_vip) 5514"    # the floating intake address moves to a healthy forwarder
  elif [[ "$n" != 0 ]]; then
    t="$(kv_wait "forwarder/vector-$(( $(cksum <<<"$(cat "$SIEM_STATE/k8s/cluster")" | cut -d' ' -f1) % n + 1 ))/ready" 21600)"
    echo "${t%:*} 5514"
  else
    echo "$(mgr) 514"
  fi
}

s_falco() {
  local cl host port; cl="$(cat "$SIEM_STATE/k8s/cluster")"
  read -r host port < <(falco_target)
  hm upgrade --install falco falcosecurity/falco $(cv FALCO) -n falco --create-namespace --wait --timeout 15m \
    --set driver.kind=modern_ebpf --set tty=true \
    --set falcosidekick.enabled=true --set falcosidekick.webui.enabled=false \
    --set falcosidekick.config.syslog.host="$host" --set falcosidekick.config.syslog.port="$port" \
    --set falcosidekick.config.syslog.protocol=tcp --set falcosidekick.config.syslog.format=json \
    --set falcosidekick.config.syslog.minimumpriority=notice \
    --set-string "falcosidekick.config.customfields=cluster:$cl"
}

s_kyverno() {
  hm upgrade --install kyverno kyverno/kyverno $(cv KYVERNO) -n kyverno --create-namespace --wait --timeout 15m
  # Pod Security Standards at baseline, Audit only at first; switch to Enforce after 2 weeks
  hm upgrade --install kyverno-policies kyverno/kyverno-policies $(cv KYVERNO_POLICIES) -n kyverno --wait \
    --set podSecurityStandard=baseline --set validationFailureAction=Audit
}

s_trivy() {
  hm upgrade --install trivy-operator aqua/trivy-operator $(cv TRIVY_OPERATOR) -n trivy-system --create-namespace --wait --timeout 15m
}

s_kubescape() {
  # Kubescape (CNCF, Apache 2.0): configuration and vulnerability scanning against NSA/CISA, MITRE, CIS
  hm repo add kubescape https://kubescape.github.io/helm-charts/ --force-update >/dev/null
  hm upgrade --install kubescape kubescape/kubescape-operator $(cv KUBESCAPE) -n kubescape --create-namespace --wait --timeout 15m \
    --set clusterName="$(cat "$SIEM_STATE/k8s/cluster")" --set capabilities.continuousScan=enable
}

s_tetragon() {
  # Tetragon (Apache 2.0, optional): eBPF kernel-level observation and enforcement. Enable with SIEM_K8S_TETRAGON=1
  if [[ "${SIEM_K8S_TETRAGON:-0}" != 1 && ! -f "$SIEM_STATE/k8s/tetragon.on" ]]; then
    touch "$SIEM_STATE/k8s/tetragon.skipped"; echo "Skipping Tetragon (optional)"; return 0
  fi
  touch "$SIEM_STATE/k8s/tetragon.on"; rm -f "$SIEM_STATE/k8s/tetragon.skipped"
  hm repo add cilium https://helm.cilium.io --force-update >/dev/null
  hm upgrade --install tetragon cilium/tetragon $(cv TETRAGON) -n kube-system --wait --timeout 15m
}

s_velero() {
  if [[ -n "${SIEM_VELERO_BUCKET:-}" ]]; then
    printf 'SIEM_VELERO_S3_URL=%q\nSIEM_VELERO_BUCKET=%q\nSIEM_VELERO_REGION=%q\nSIEM_VELERO_KEY=%q\nSIEM_VELERO_SECRET=%q\n' \
      "${SIEM_VELERO_S3_URL:-}" "$SIEM_VELERO_BUCKET" "${SIEM_VELERO_REGION:-us-east-1}" \
      "${SIEM_VELERO_KEY:-}" "${SIEM_VELERO_SECRET:-}" >/tmp/velero.env
    secret_put k8s/velero.env /tmp/velero.env; shred -u /tmp/velero.env 2>/dev/null || rm -f /tmp/velero.env
  fi
  local f; f="$(mktemp)"
  if ! secret_get k8s/velero.env >"$f" 2>/dev/null; then
    rm -f "$f"; touch "$SIEM_STATE/k8s/velero.skipped"
    note "Skipping Velero: no object storage (set SIEM_VELERO_* and run again with --force)"; return 0
  fi
  # shellcheck source=/dev/null
  . "$f"; rm -f "$f"
  local v; v="$(mktemp)"; chmod 600 "$v"
  cat >"$v" <<YAML
configuration:
  backupStorageLocation:
    - name: default
      provider: aws
      bucket: "$SIEM_VELERO_BUCKET"
      config:
        region: "$SIEM_VELERO_REGION"
        s3ForcePathStyle: "true"
        s3Url: "$SIEM_VELERO_S3_URL"
  volumeSnapshotLocation: []
credentials:
  useSecret: true
  secretContents:
    cloud: |
      [default]
      aws_access_key_id=$SIEM_VELERO_KEY
      aws_secret_access_key=$SIEM_VELERO_SECRET
initContainers:
  - name: velero-plugin-for-aws
    image: $VELERO_AWS_PLUGIN_IMAGE
    volumeMounts: [{mountPath: /target, name: plugins}]
snapshotsEnabled: false
deployNodeAgent: true
schedules:
  daily:
    schedule: "0 1 * * *"
    template: {ttl: "336h"}
YAML
  hm upgrade --install velero vmware-tanzu/velero $(cv VELERO) -n velero --create-namespace --wait --timeout 15m -f "$v"
  rm -f "$v"; rm -f "$SIEM_STATE/k8s/velero.skipped"
}

s_wazuh_agent() {
  local pw managers master enroll_env
  managers="$(peers wazuh-server | awk '{printf "%s%s", (NR>1?",":""), $3}')"
  master="$(mgr)"
  kc create namespace wazuh-agent --dry-run=client -o yaml | kc apply -f -
  if cluster_wazuh5; then
    # Wazuh 5: the node agents enroll with the master's token (the token carries the manager address and CA pin)
    kv_wait wazuh/tokens_minted 21600 >/dev/null
    pw="$(secret_get "wazuh/enrollment_token/$(peers wazuh-server | awk '$1==1{print $2}')")" || die "No Wazuh 5 enrollment token"
    enroll_env='WAZUH_ENROLLMENT_TOKEN="$PW"'
  else
    pw="$(need_secret common/wazuh_enrollment_password)"
    enroll_env='WAZUH_MANAGER="$MGRS" WAZUH_REGISTRATION_SERVER="$MASTER" WAZUH_REGISTRATION_PASSWORD="$PW"'
  fi
  kc -n wazuh-agent create secret generic wazuh-enroll --from-literal=password="$pw" \
    --dry-run=client -o yaml | kc apply -f -
  # Privileged DaemonSet: enters the node namespaces (nsenter) to install the wazuh-agent package on the node itself;
  # the agent reads node logs, container logs and the control plane audit log (if present).
  kc apply -f - <<YAML
apiVersion: v1
kind: ConfigMap
metadata: {name: wazuh-agent-installer, namespace: wazuh-agent}
data:
  install.sh: |
    set -e
    if [ ! -x /var/ossec/bin/wazuh-control ]; then
      if command -v apt-get >/dev/null; then
        curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --dearmor --yes -o /usr/share/keyrings/wazuh.gpg
        echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] ${WAZUH_APT_REPO} stable main" > /etc/apt/sources.list.d/wazuh.list
        apt-get update -qq
        $enroll_env \
          WAZUH_AGENT_NAME="k8s-\$(hostname -s)" apt-get install -y -qq wazuh-agent=${WAZUH_AGENT_VERSION}
      else
        rpm --import https://packages.wazuh.com/key/GPG-KEY-WAZUH
        printf '[wazuh]\nname=Wazuh\nbaseurl=%s\ngpgcheck=1\nenabled=1\n' "${WAZUH_APT_REPO%/apt/}/yum/" > /etc/yum.repos.d/wazuh.repo
        $enroll_env \
          WAZUH_AGENT_NAME="k8s-\$(hostname -s)" yum install -y wazuh-agent-${WAZUH_AGENT_VERSION}
      fi
      if [ -f /var/log/kubernetes/audit/audit.log ] && ! grep -q kubernetes/audit /var/ossec/etc/ossec.conf; then
        printf '<ossec_config><localfile><log_format>json</log_format><location>/var/log/kubernetes/audit/audit.log</location></localfile></ossec_config>\n' >> /var/ossec/etc/ossec.conf
      fi
      systemctl enable --now wazuh-agent
    fi
---
apiVersion: apps/v1
kind: DaemonSet
metadata: {name: wazuh-agent, namespace: wazuh-agent, labels: {app: wazuh-agent}}
spec:
  selector: {matchLabels: {app: wazuh-agent}}
  template:
    metadata: {labels: {app: wazuh-agent}}
    spec:
      hostPID: true
      tolerations: [{operator: Exists}]
      containers:
        - name: installer
          image: $WAZUH_AGENT_DS_IMAGE
          securityContext: {privileged: true}
          env:
            - {name: MGRS, value: "$managers"}
            - {name: MASTER, value: "$master"}
            - name: PW
              valueFrom: {secretKeyRef: {name: wazuh-enroll, key: password}}
            - name: SCRIPT
              valueFrom: {configMapKeyRef: {name: wazuh-agent-installer, key: install.sh}}
          command: ["/bin/sh", "-c"]
          args: ['nsenter -t 1 -m -u -i -n -p -- /bin/sh -c "\$SCRIPT" && exec sleep infinity']
          readinessProbe:
            exec: {command: ["nsenter", "-t", "1", "-m", "--", "/var/ossec/bin/wazuh-control", "status"]}
            initialDelaySeconds: 30
            periodSeconds: 60
          resources: {requests: {cpu: 10m, memory: 32Mi}, limits: {memory: 128Mi}}
YAML
  kc -n wazuh-agent rollout status ds/wazuh-agent --timeout=15m
}

emit_e2e() {
  # A pod reads /etc/shadow: Falco raises "Sensitive file opened for reading" -> Falcosidekick -> Wazuh
  local n; n="$(e2e_nonce | tr 'A-Z' 'a-z')"
  kc -n default delete pod -l app=siem-e2e --ignore-not-found >/dev/null 2>&1 || true
  kc -n default run "$n" --labels=app=siem-e2e --image=busybox:1.36 --restart=Never -- sh -c 'cat /etc/shadow >/dev/null; sleep 30' >/dev/null 2>&1 || true
  kv_put "e2e/k8s/$(hostname -s)" "$n"
}

s_charts() { # record the exact chart versions installed, for the report and for pinning later
  local list
  list="$(hm list -A -o json | python3 -c 'import json,sys;print(", ".join(f"{r[\"name\"]} {r[\"chart\"]}" for r in json.load(sys.stdin)))')"
  publish_fact k8s_charts "$list"
  note "Helm charts installed: $list (pin them with HELM_CHART_* in versions.env)"
}

role_health() {
  emit_e2e
  hc "Kubernetes cluster reachable" kc get --raw /readyz
  hc "Falco running on every node" kc -n falco rollout status ds/falco --timeout=30s
  hc "Falcosidekick ready" kc -n falco rollout status deploy/falco-falcosidekick --timeout=30s
  hc "Kyverno admission controller ready" kc -n kyverno rollout status deploy/kyverno-admission-controller --timeout=30s
  hc "Trivy Operator ready" kc -n trivy-system rollout status deploy/trivy-operator --timeout=30s
  hc "Kubescape operator ready" kc -n kubescape rollout status deploy/operator --timeout=30s
  if [[ -f "$SIEM_STATE/k8s/tetragon.on" ]]; then
    hc "Tetragon running on every node" kc -n kube-system rollout status ds/tetragon --timeout=30s
  fi
  integration "Trivy Operator / Kubescape -> Wazuh" k8s wazuh-server manual \
    "Scan results live in cluster CRDs (kubectl get vulnerabilityreports -A); view them in Grafana or export them to Wazuh on a schedule"
  if [[ -f "$SIEM_STATE/k8s/velero.skipped" ]]; then
    hc "Velero (skipped: no object storage configured)" true
  else
    hc "Velero ready" kc -n velero rollout status deploy/velero --timeout=30s
  fi
  hc "Wazuh agent DaemonSet ready on every node" kc -n wazuh-agent rollout status ds/wazuh-agent --timeout=30s
}

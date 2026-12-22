# Build Open SIEM

[English](README.md) | [Tiếng Việt](README_vi.md) | [简体中文](README_zh-CN.md) | [日本語](README_ja.md) | **한국어**

**임시 부트스트랩 서버 한 대에서 시작해 일반 VM 위에 완전한 오픈소스 SIEM, XDR, SOC 스택(Wazuh, Kafka, Vector, SeaweedFS, Suricata, Zeek, MISP, Shuffle, DFIR-IRIS, Velociraptor, Keycloak, OpenBao, Falco, Kyverno 외 30개 이상)을 배포합니다. 단계별 설치 마법사, Minimal / Full / Custom 패키지, 모든 로그를 Kafka 큐로 처리, SSH 원격 설치, CIS 하드닝, 선택형 호스트 방화벽, 종단 간 검증, 실시간 토폴로지 맵, 최종 보고서, 그리고 부트스트랩 서버의 안전한 폐기까지 제공합니다.**

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
![Version](https://img.shields.io/badge/version-0.2.1-informational)
![Target OS](https://img.shields.io/badge/target-Ubuntu%2022.04%20%7C%2024.04%20%7C%20Debian%2012-E95420?logo=ubuntu&logoColor=white)
![Bootstrap](https://img.shields.io/badge/bootstrap-FastAPI%20%2B%20SQLite-009688?logo=fastapi&logoColor=white)
![Console](https://img.shields.io/badge/console-Next.js%20%2B%20Tailwind%20%2B%20shadcn%2Fui-000000?logo=nextdotjs&logoColor=white)
![Hardening](https://img.shields.io/badge/hardening-CIS%20L1%2FL2-success)
![Status](https://img.shields.io/badge/status-beta-orange)

---

## 목차

- [왜 만들었나](#왜-만들었나)
- [동작 방식](#동작-방식)
- [기능](#기능)
- [실행 환경](#실행-환경)
- [빠른 시작](#빠른-시작)
- [설치 마법사](#설치-마법사)
- [패키지: Minimal, Full, Custom](#패키지-minimal-full-custom)
- [이미 일부를 운영 중인 경우(브라운필드)](#이미-일부를-운영-중인-경우브라운필드)
- [노드 설치](#노드-설치)
  - [SSH 원격 설치](#ssh-원격-설치)
  - [내보낸 스크립트](#내보낸-스크립트)
  - [호스트 방화벽(선택)](#호스트-방화벽선택)
- [로그 파이프라인: 모든 것은 큐를 거친다](#로그-파이프라인-모든-것은-큐를-거친다)
- [용량과 규모 산정](#용량과-규모-산정)
- [구성 요소와 역할](#구성-요소와-역할)
- [사용하는 오픈소스 소프트웨어](#사용하는-오픈소스-소프트웨어)
- [보안 모델](#보안-모델)
- [OS 하드닝(CIS)](#os-하드닝cis)
- [재시작 후에도 살아나는 서비스](#재시작-후에도-살아나는-서비스)
- [연동과 종단 간 검증](#연동과-종단-간-검증)
- [토폴로지 맵과 보고서](#토폴로지-맵과-보고서)
- [부트스트랩 서버 폐기](#부트스트랩-서버-폐기)
- [웹 콘솔](#웹-콘솔)
- [테스트된 내용](#테스트된-내용)
- [유사 프로젝트와의 비교](#유사-프로젝트와의-비교)
- [스크린샷](#스크린샷)
- [로드맵과 알려진 제한 사항](#로드맵과-알려진-제한-사항)
- [기여, 보안, 라이선스](#기여-보안-라이선스)

전체 아키텍처, 설계 결정, 단계별 도입 계획은 [docs/deployment-plan.md](docs/deployment-plan.md)에 있습니다.

## 왜 만들었나

오픈소스 보안 스택을 구성하는 것 자체는 어렵지 않습니다. 어려운 것은 여러 서버에 걸친 20~40개의 도구를 서로 연결하고, 인증서와 비밀번호를 일관되게 유지하고, 모든 호스트를 하드닝하고, 로그가 실제로 도착하며 조용히 버려지지 않는다는 것을 증명하고, 구축한 내용을 문서화하는 일입니다. 프로젝트는 대개 여기서 멈춥니다. Build Open SIEM은 이를 반복 가능한 절차로 바꿉니다.

1. 명령 하나(Docker)로 작은 **부트스트랩 서버**를 시작합니다. 무작위 웹 로그인 정보가 한 번만 출력됩니다.
2. **설치 마법사**에서 단계별로 클러스터 규모를 정합니다. Wazuh 코어, 로그 큐, 고가용성, 모듈 순서입니다. 이미 운영 중인 것을 알려 주면 다시 설치하지 않고 그것과 연동합니다.
3. 각 머신을 **웹 콘솔에서 SSH로**, 또는 **내려받은 스크립트로**, 또는 머신에서 `curl` 명령 하나로 설치합니다.
4. 부트스트랩 서버는 **만남의 장소**입니다. 인증서, 생성된 시크릿, 다른 서비스의 주소를 나눠 주고, 모든 노드와 모든 연동이 검증될 때까지 기다립니다.
5. 모든 항목이 초록색이 되면 **토폴로지 맵**이 담긴 **배포 보고서**를 작성합니다. 암호화된 **인수인계 패키지**를 받고(OpenBao에도 사본 저장) **부트스트랩 서버를 삭제**합니다. 운영 중인 시스템은 이 서버에 의존하지 않으며, 새 에이전트도 계속 등록할 수 있습니다.

## 동작 방식

```mermaid
flowchart LR
  subgraph B[Bootstrap server - temporary]
    UI[Web console<br/>Next.js, server rendered]
    API[FastAPI API]
    DB[(SQLite: plan, state, events<br/>secrets AES-256-GCM)]
    CA[Internal CA<br/>key encrypted]
  end
  OP[Operator] -- browser: wizard, remote install, map --> UI --> API
  OP -- siemctl --> API
  API -- SSH: upload installer + one-time password --> N
  N[Nodes] -- register, certs, secrets, peers, progress, health --> API
  subgraph Log path
    S[Log sources] --> F[Vector forwarders] --> K[(Kafka siem-logs)] --> C[Queue consumer on each manager] --> M[Wazuh managers] --> I[(Wazuh indexer)]
    F -. raw archive .-> O[(SeaweedFS S3<br/>Object Lock)]
    I -. snapshots .-> O
  end
```

각 노드의 설치 흐름:

```mermaid
sequenceDiagram
  participant N as Node (root)
  participant B as Bootstrap
  N->>B: GET /install.sh (TLS public key pinned)
  N->>B: GET /api/v1/plan (install password)
  N->>N: roles, hardening [Y/n], firewall [y/N], log path
  N->>B: POST /register -> node token, role names
  N->>B: GET bundle (lib + role scripts, sha256 checked)
  loop each role: common, hardening, roles..., hardening-post, firewall
    N->>B: progress per step (live in the console)
    N->>B: certs / secrets / peer addresses when needed
    N->>B: health checks + integration checks
  end
  N->>B: poll cluster state until COMPLETE
  N->>N: save inventory, drop the token: no further dependency
```

## 기능

- 웹 콘솔과 `siemctl design`의 **단계별 설치 마법사**: 코어, 큐, HA, 모듈. 각 단계는 순서대로 잠기며, 한 단계의 잠금을 풀면 이후 단계도 모두 풀립니다. 규모 프리셋은 대수를 미리 채울 뿐이며, 모든 대수는 수정할 수 있습니다.
- **패키지**: **Minimal**(가장 작은 완전한 SIEM), **Full**(모든 도구), **Custom**(도구를 하나씩 선택). 콘솔과 `siemctl tools --package`는 각 패키지가 설치하는 도구를 카테고리별로 정확히 보여 주고, 필요한 머신 수, vCPU, RAM, 디스크도 표시합니다.
- **브라운필드**: 구성 요소마다 "이미 있나요?"를 묻습니다. 주소와 자격 증명을 입력하고 연결을 테스트하면, 상대 측에 적용할 설정(Kafka 토픽, 사용자, ACL, Prometheus 스크레이프 작업, Wazuh 큐 컨슈머 등)을 받을 수 있습니다.
- **모든 로그는 큐를 거칩니다.** 소스 -> Vector 포워더 -> Kafka(RF 3, min ISR 2, 7일) -> 각 Wazuh 매니저의 컨슈머 -> Wazuh. 각 매니저에는 페이서가 있어 Wazuh가 분석할 수 있는 속도보다 빠르게 로그를 받는 일이 없습니다. 큐를 거칠 수 없는 흐름은 이유와 함께 나열되어 있습니다.
- 콘솔 또는 `siemctl remote`에서 **SSH 원격 설치**: 처음 사용할 때 호스트 키를 확인하고 고정, 자격 증명은 메모리에만 보관, 재시도와 재개를 지원하는 일괄 처리, 설치마다 확인 대화 상자.
- **CIS 하드닝 기본 활성화**(`[Y/n]`): 모든 노드와 부트스트랩 호스트에 적용. 모듈별 애플리케이션 하드닝과 함께, 토폴로지로 만드는 **선택형 nftables 허용 목록**(`[y/N]`)이 있으며 SSH 세션을 끊지 않습니다.
- **프로덕션 수준의 서비스**: 재시작 정책이 있는 systemd 유닛, `unless-stopped`와 live restore를 쓰는 Docker 서비스, 로그 순환, 파일 수 제한. 장애나 재부팅 후에도 모두 복구됩니다.
- **도구를 연결한 뒤, 실제로 동작함을 증명합니다**: 합성 이벤트를 모든 흐름에 흘려 보냅니다. 모든 노드와 모든 연동이 통과해야만 클러스터가 `COMPLETE`가 됩니다.
- **토폴로지 맵**: 콘솔에 표시되며, 독립 실행형 SVG로 보고서와 인수인계 패키지에도 들어갑니다.
- **안전한 폐기**: 점검, 암호화된 인수인계 패키지, 시크릿과 CA 키를 OpenBao로 복사, 그리고 모든 파일을 덮어쓰는 삭제.
- **새 콘솔**: Next.js 서버 렌더링, Tailwind CSS, shadcn/ui, 반응형, 다크/라이트 테마, CSRF 보호, 엄격한 보안 헤더.
- **스크립트 내보내기**: 도구별, 그룹별, 올인원. 각 도구의 이름, 용도, 카테고리를 스크립트에 기록합니다.
- **어디서나 실행**: 모든 하이퍼바이저나 클라우드의 일반 VM. 기본 오브젝트 스토어는 SeaweedFS이며, SOC 도구에 가상 IP나 Kubernetes가 필요 없습니다.

## 실행 환경

| 머신 | 지원 | 참고 |
|---|---|---|
| 대상 노드 | **Ubuntu 22.04 LTS, Ubuntu 24.04 LTS, Debian 12**, x86_64, 새로 설치한 시스템 | root로 실행(원격 설치는 sudo 가능한 사용자). 다른 시스템은 `--skip-os-check` 없이는 거부됩니다. 패키지와 이미지를 위해 외부 인터넷 또는 미러가 필요합니다. |
| 부트스트랩 서버 | Docker Engine과 Compose v2가 있는 모든 Linux(Ubuntu와 Debian에서는 스크립트가 설치) | 2 vCPU, 2 GB RAM. 모든 노드에서 TCP 8443으로 접근 가능해야 합니다. 임시로 사용합니다. |
| 배포 위치 | VMware, Proxmox, Hyper-V, KVM, 베어메탈, 모든 클라우드 | 어떤 클라우드 서비스에도 의존하지 않습니다. 관리형 로드 밸런서, 가상 IP, 클라우드 오브젝트 스토어가 필요 없습니다. 에이전트는 모든 매니저 목록을 받고, 포워더는 장비에 등록됩니다. |
| 오브젝트 스토리지 | 기본은 SeaweedFS(설치됨, Object Lock이 있는 S3). 이미 있는 S3, 또는 스냅숏용 NFS 경로도 가능 | NFS 스냅숏은 동작하지만 **삭제로부터 보호되지 않습니다**. 노드에서 root를 얻은 랜섬웨어가 지울 수 있으므로 설치 프로그램이 경고합니다. |

## 빠른 시작

### 1. 부트스트랩 서버 시작(Docker, 명령 하나)

```bash
git clone https://github.com/HadesNull123/build-open-siem.git
cd build-open-siem
sudo ./install-bootstrap.sh --preset small --package minimal     # --url https://10.0.0.5:8443, --no-wizard, --plan my-plan.json
```

스크립트는 Docker와 Compose v2가 없으면 설치하고, 부트스트랩 호스트를 하드닝하고(`[Y/n]`로 묻고 기본값은 예), 이미지를 빌드하고, 클러스터를 초기화하고, 컨테이너를 시작한 뒤 잠금을 해제합니다. 다음 정보를 **한 번만** 출력합니다.

- **웹 콘솔** 주소(`https://<bootstrap>:8443/login`)와 무작위 **admin** 사용자 이름과 비밀번호, 읽기 전용 **viewer** 계정
- 노드에서 입력하는 **설치 비밀번호**(기본 72시간 후 만료)
- **볼트 패스프레이즈**: 비밀번호 관리자에 보관하세요. 재시작 후(`sudo ./install-bootstrap.sh --unlock`)와 인수인계 때 필요합니다.

서버는 이 비밀번호들의 해시만 보관하고, 초기화 컨테이너는 `--rm`으로 시작되므로 값이 Docker 로그에 남지 않습니다. 잃어버렸다면 `docker exec -it siem-bootstrap siemctl reset-password admin|viewer|install`을 실행하세요.

<details>
<summary>Docker 없이(Python venv + systemd)</summary>

```bash
sudo ./server/setup-bootstrap.sh          # creates /opt/build-open-siem venv + siemctl
sudo siemctl init --preset small --package minimal --wizard
sudo siemctl serve                        # asks for the vault passphrase; nothing is decrypted without it
```

</details>

### 2. 마법사에서 계획 완성

콘솔을 열고 **Setup wizard**에서 각 단계를 잠근 뒤 **Apply**를 누릅니다. 계획이 적용되기 전에는 노드가 등록할 수 없습니다. 명령줄에서도 같은 작업을 할 수 있습니다.

```bash
docker exec -it siem-bootstrap siemctl design show
docker exec -it siem-bootstrap siemctl design package full          # or minimal / custom
docker exec -it siem-bootstrap siemctl design counts wazuh-server=2,kafka=3
docker exec -it siem-bootstrap siemctl design lock core              # then queue, ha, modules
docker exec -it siem-bootstrap siemctl design apply
```

### 3. 노드 설치

콘솔의 **Install nodes**(SSH 또는 스크립트 다운로드)에서, 또는 각 머신에서 다음을 실행합니다.

```bash
curl -fsS -k --pinnedpubkey 'sha256//<pin shown in the console>' https://<bootstrap>:8443/install.sh -o /tmp/siem-install.sh
sudo bash /tmp/siem-install.sh
```

`-k`는 이 첫 다운로드에서 CA 이름 확인만 건너뜁니다. `--pinnedpubkey`는 공개 키가 일치하지 않는 서버를 여전히 거부하며, 스크립트는 다른 작업보다 먼저 SHA-256으로 CA를 검증합니다.

### 4. 지켜보고, 검증하고, 인계하고, 삭제

진행 상황은 **Overview**와 **Topology map**에서 확인합니다. 클러스터가 `COMPLETE`가 되면 **Decommission**을 열고 인수인계 패키지를 내려받고, 시크릿을 OpenBao로 복사한 뒤 삭제합니다. 그다음 `sudo ./install-bootstrap.sh --uninstall`로 컨테이너, 볼륨, 이미지를 제거합니다.

## 설치 마법사

마법사는 순서를 강제합니다. 그래서 이후 각 도구의 설정을 생성할 때 필요한 정보가 이미 정해져 있고, 각 단계 안에서는 유연하게 설정할 수 있습니다.

| 단계 | 결정할 내용 | 잠글 수 있는 조건 |
|---|---|---|
| 1. **Wazuh 코어** | 인덱서, 매니저, 대시보드, 또는 "이미 Wazuh가 있음" | 대수가 유효함(인덱서 1대 또는 3대 이상, 매니저와 대시보드 각 1대 이상) |
| 2. **로그 큐와 아카이브** | Kafka 브로커, Vector 포워더, SeaweedFS 노드, 또는 기존 Kafka와 S3 | Kafka 브로커가 1대(랩) 또는 3대 이상이고, 아카이브를 둘 곳이 있음 |
| 3. **고가용성** | 남은 모든 단일 장애 지점: 앞 단계에서 머신을 추가하거나 명시적으로 수용 | 각각이 해결되었거나 수용됨 |
| 4. **모듈** | 패키지(Minimal, Full, Custom), 각 도구의 대수, 호스트 측 도구(에이전트, Sysmon, ClamAV/YARA, GLPI 에이전트, 클라우드 모듈) | 필수 도구가 모두 있음(자동으로 추가됨) |

- 단계는 순서대로 잠급니다. **한 단계의 잠금을 풀면 이후의 모든 단계도 풀립니다**. 이후 단계가 그 단계에 의존하기 때문입니다.
- **프리셋**(`lab`, `small`, `medium`, `large`)은 대수를 미리 채울 뿐입니다. 어떤 대수든 바꿀 수 있고, 예상치도 갱신됩니다.
- **의존성**은 자동으로 해결됩니다. Shuffle, IRIS, MISP를 고르면 필요한 것이 함께 추가되고, 콘솔이 각 도구가 추가된 이유를 알려 줍니다. 함께 쓰면 좋은 도구는 제안만 하며 강제하지 않습니다.
- 계획은 **Apply**를 누를 때 기록됩니다. 그 전에는 어떤 노드도 등록할 수 없습니다.

## 패키지: Minimal, Full, Custom

`siemctl tools --package minimal`(또는 `full`)과 **Tools** 페이지는 모든 도구를 카테고리별로 나열하고, 현재 계획에서 각 도구를 어떻게 다루는지 보여 줍니다.

**Minimal: 가장 작은 완전한 SIEM.** 모든 로그를 수집하고, 큐에 넣고, 분석하고, 저장하고, 한 번만 쓰기 방식으로 아카이브하며, SIEM 자체도 모니터링합니다.

| 카테고리 | 도구 | Minimal에 포함된 이유 |
|---|---|---|
| 핵심 SIEM | Wazuh indexer(OpenSearch) | 경보와 이벤트를 저장합니다. 없으면 아무것도 검색할 수 없습니다 |
| 핵심 SIEM | Wazuh manager | 탐지 엔진: 디코더, 규칙, 에이전트 등록 |
| 핵심 SIEM | Wazuh dashboard | 분석가가 작업하는 콘솔 |
| 로그 파이프라인과 큐 | Apache Kafka | 모든 로그를 7일간 보관하므로 폭주나 매니저 중단에도 데이터를 잃지 않습니다 |
| 로그 파이프라인과 큐 | Vector 포워더 | syslog와 HTTP 로그를 받아 큐에 씁니다 |
| 로그 파이프라인과 큐 | SeaweedFS 오브젝트 스토리지 | 원본 로그 아카이브(Object Lock)와 복구용 인덱서 스냅숏을 보관합니다 |
| SIEM 자체 모니터링 | Prometheus + Grafana | 큐 적체, 로그 소스의 침묵, 디스크 부족, 노드 중단 시 경보를 보냅니다 |
| 각 호스트 | Wazuh agent | 모든 호스트에서 파일 무결성, 설정 점검, 인벤토리, 능동 대응을 제공합니다 |

**Full: 모든 카테고리의 모든 도구**: 네트워크 센서(Suricata + Zeek), DNS RPZ, 메일 보안, 엔드포인트와 DFIR(Velociraptor, Sysmon, ClamAV + YARA), 위협 인텔리전스(MISP), SOAR와 사건 관리(Shuffle, DFIR-IRIS), 취약점과 AppSec(Greenbone, Prowler, Harbor, Dependency-Track, Semgrep, ZAP, Nuclei, DefectDojo), ID와 시크릿(Keycloak, OpenBao, Warpgate, Vaultwarden), 기만(OpenCanary, Canarytokens), 퍼플팀(Caldera, ATT&CK Navigator, Atomic Red Team, GoPhish), 자산과 GRC(GLPI, NetBox, CISO Assistant, Oxidized), Kubernetes 보안(Falco, Kyverno, Trivy Operator, Kubescape, Velero).

**Custom**: Minimal에서 시작해 원하는 도구를 추가하거나 뺍니다. 클러스터 밖의 무언가(미러링된 스위치 포트, 메일 서버, Kubernetes 클러스터, 클라우드 계정)가 필요한 도구는 그렇다고 표시합니다.

패키지별 자원 예상치(`siemctl design show` 기준. 무거운 역할은 전용 VM을 쓰고, 큐 역할은 lab과 small에서 VM을 공유하며, 가벼운 도구는 포트가 겹치지 않게 8 vCPU / 16 GB VM에 모읍니다):

| 규모 | Minimal: VM, vCPU, RAM, 디스크 | Full: VM, vCPU, RAM, 디스크 | 일반적인 규모 |
|---|---|---|---|
| `lab` | VM 4대, 10 vCPU, 26 GB, 0.6 TB | VM 14대, 62 vCPU, 128 GB, 2 TB | 체험용 |
| `small` | VM 8대, 36 vCPU, 108 GB, 5.5 TB | VM 20대, 90 vCPU, 212 GB, 6.9 TB | VM 약 100대, 하루 약 25 GB |
| `medium` | VM 16대, 86 vCPU, 276 GB, 13 TB | VM 32대, 148 vCPU, 394 GB, 14.7 TB | VM 약 500대, 하루 약 100 GB |
| `large` | VM 29대, 168 vCPU, 888 GB, 36 TB | VM 52대, 250 vCPU, 1 TB, 38 TB | VM 약 2,000대, 하루 약 300 GB |

디스크에는 인덱서의 90일치 핫 데이터, Kafka의 7일치, SeaweedFS의 원본 아카이브가 포함됩니다.

## 이미 일부를 운영 중인 경우(브라운필드)

마법사는 구성 요소마다 **"이미 있나요?"**를 묻습니다. 예라면 해당 역할은 설치하지 않습니다. 주소와 자격 증명을 입력하고 **Check connection**을 누르면, 콘솔이 **상대 측에 적용할 설정**을 보여 줍니다. 시크릿은 암호화된 볼트에 들어가며(계획이나 보고서에는 절대 들어가지 않습니다) 필요한 노드에만 전달됩니다.

| 구성 요소 | 단계 | 확인 항목 | 상대 측을 위해 생성되는 설정 |
|---|---|---|---|
| Wazuh(인덱서, 매니저, 대시보드) | core | 1514/1515 도달 가능, API 로그인과 버전, 인덱서 도달 가능, 사용자 CA로 인증서 검증 | 매니저에 큐 컨슈머 설치(`--role wazuh-queue-consumer`), 방화벽 포트, 에이전트 등록 위치 |
| Kafka(TLS 위의 SASL/SCRAM) | queue | 각 브로커에 TLS로 접속, 사용자 CA로 인증서 검증 | 토픽 생성 명령(파티션 12개, RF 3, min ISR 2), SCRAM 사용자, 포워더와 매니저를 지정한 ACL |
| S3 오브젝트 스토리지(MinIO, SeaweedFS, Ceph RGW, 클라우드 S3) | queue | 아카이브 버킷의 Object Lock, 스냅숏 버킷 도달 가능, 키 유효성 | 버킷과 잠금 설정 |
| Prometheus(+ Grafana) | modules | Ready 엔드포인트, Grafana 상태 | 새 노드마다의 스크레이프 작업과 대상 |
| MISP, DFIR-IRIS, Shuffle, Keycloak, OpenBao | modules | 키를 사용한 API, ping, 웹훅 호스트, realm 탐색, 상태와 토큰 | 상대 측에서 만들어야 할 것(사용자, 클라이언트, 마운트) |

기존 도구는 토폴로지 맵에서 보라색으로 표시됩니다. 예: 이미 Wazuh와 Prometheus를 운영 중이라면 둘 다 예라고 답하고, 큐, 포워더, 원하는 모듈만 설치한 뒤 매니저에서 `--role wazuh-queue-consumer`를 실행하고 스크레이프 작업을 Prometheus에 붙여 넣으면 됩니다.

## 노드 설치

방법은 세 가지이며, 모두 같은 등록, 탐색, 검증으로 끝납니다.

| 방법 | 사용하는 경우 |
|---|---|
| **SSH 원격 설치**(콘솔 또는 `siemctl remote`) | 부트스트랩 서버에서 각 머신에 SSH로 접속할 수 있을 때 |
| **내보낸 스크립트**(도구별, 그룹별, 올인원) | 변경 관리가 있는 환경에서 스크립트를 직접 실행할 때 |
| **노드에서 `curl`** | 일회성 머신, 랩 |

설치, 일괄 설치, 재실행, 제거 때마다 확인을 요청합니다(콘솔에서는 대화 상자, `siemctl`에서는 `y/N` 또는 `--yes`).

### SSH 원격 설치

- **admin 전용.** 머신마다 IP, 포트, 사용자, 비밀번호 또는 개인 키(패스프레이즈 포함), sudo 비밀번호(NOPASSWD면 비움), 역할을 지정합니다.
- **호스트 키**: 먼저 가져와 SHA-256 지문으로 보여 줍니다. 확인해서 받아들이거나(최초 사용 시 신뢰), 다른 경로로 확인한 지문을 전달합니다(`--trust SHA256:...`). 키가 바뀌면 거부합니다.
- **자격 증명은 메모리에만** 그 머신의 작업 동안만 존재하며, 데이터베이스, 로그, 대상 머신에 절대 기록되지 않고 작업이 끝나면 폐기됩니다. 재실행할 때는 다시 입력해야 합니다.
- 대상 머신에서는 설치 프로그램과 **일회용 설치 비밀번호**(그 머신 전용)를 SFTP로 `0700` 임시 디렉터리에 올리고 `sudo`로 실행한 뒤 삭제합니다. 키, 계정, sudoers 항목 등 아무것도 남지 않습니다.
- **일괄 설치**는 동시 실행 수 제한, 연결 **재시도**(3회), 머신별 실시간 로그, 실패한 머신을 마지막으로 완료한 단계부터 **재개**하는 기능을 갖습니다.
- 모든 작업은 감사 로그에 기록되며(누가, 어떤 머신에, 어떤 역할을, 결과), 로그의 민감 정보는 가려집니다.

```bash
siemctl remote install --host 10.0.0.21 --user ubuntu --roles wazuh-indexer --key ~/.ssh/id_ed25519 --key-passphrase
siemctl remote install --file machines.txt --concurrency 4 --firewall yes --admin-cidr 10.10.0.0/24
#   machines.txt lines: host[:port] user role1,role2 [key=/path]
siemctl remote jobs
siemctl remote log <job-id>
```

### 내보낸 스크립트

**Install nodes -> Export scripts** 또는 `siemctl export-scripts`에서 만듭니다. 각 스크립트는 설치하는 모든 도구의 이름, 용도, 카테고리로 시작하므로 실행하는 사람이 무엇을 하는지 알 수 있습니다.

| 모드 | 결과 |
|---|---|
| `single` | 선택한 도구마다 독립 실행형 스크립트 하나, `.tar.gz`로 묶음 |
| `combined` | 선택한 도구 묶음을 한 머신에 설치하는 스크립트 하나(포트가 겹치면 거부) |
| `all` | 전체 역할 메뉴가 있는 올인원 스크립트 하나 |
| `--group` | 미리 정의된 시스템: `wazuh-all-in-one`, `identity-access`, `soar-ir`, `network-sensor`, `threat-intel`, `cloud-posture`, `kubernetes-security`, `asset-grc`, `devsecops`, `vuln-management`, `email-security`, `purple-team`, `monitoring` |

```bash
siemctl export-scripts --mode combined --roles kafka,log-pipeline --harden yes --firewall yes --admin-cidr 10.10.0.0/24 --out-dir ./scripts
siemctl export-scripts --mode single --group wazuh-all-in-one --out-dir ./scripts
siemctl export-scripts --mode single --roles openbao --versions latest --out-dir ./scripts
```

유용한 노드 플래그: `--list`, `--role a,b`, `--harden/--no-harden`, `--cis-level 1|2`, `--firewall/--no-firewall`, `--admin-cidr`, `--ssh-key-only`, `--deploy-mode auto|native|docker`, `--ship-logs yes|no`, `--forwarder auto|vector-N|direct`, `--versions pinned|latest`, `--sources a,b`, `--force`, `--no-wait`, `--skip-os-check`, `--verbose`.

**재실행과 업그레이드**: 이미 설치된 노드에서 설치 프로그램을 다시 실행해도 안전합니다. 설치 비밀번호로 다시 등록하고, 이미 끝난 단계는 모두 건너뛰며, 서비스는 계속 실행됩니다. 새 릴리스를 설치된 노드에 적용하려면 `--force`로 다시 실행하세요. 새 스크립트로 모든 단계를 다시 수행합니다(예를 들어 0.2.1은 매니저의 spool을 하루 한 파일에서 단일 파일로 옮기며, 먼저 기존 파일을 끝까지 처리합니다). 이전 릴리스의 부트스트랩 데이터 디렉터리는 새 서버에서 그대로 열립니다.

**버전 모드**: `pinned`(기본값)는 이번 릴리스에서 테스트한 [`node/versions.env`](node/versions.env)의 버전을 설치합니다. `latest`는 설치 시점의 각 구성 요소 최신 안정 버전을 설치합니다(프리릴리스는 설치하지 않음). 테스트되지 않았으므로 콘솔이 경고하고, 보고서에 실제 사용한 버전이 기록됩니다. Wazuh는 4.14 브랜치를 유지합니다.

### 호스트 방화벽(선택)

설치할 때 묻고, **기본값은 꺼짐**입니다(`[y/N]`, `--firewall`). UFW와 Docker 규칙 옆에 놓이는 독립된 nftables 테이블(`inet siem_fw`)이며, 토폴로지로부터 만들어집니다.

| 포트 종류 | 허용하는 출발지 |
|---|---|
| 클러스터 포트(인덱서, Kafka, OpenBao, S3, 메트릭, Wazuh 클러스터) | 클러스터의 머신만 |
| 수집 포트(에이전트 1514/1515, syslog 6514/5514, HTTP 8088, DNS, 허니팟) | 로그 소스 네트워크(`trusted_cidr`)와 클러스터 |
| 관리 포트(웹 UI, SSH) | `--admin-cidr`로 지정한 관리 네트워크와 클러스터 |

**SSH 세션을 끊지 않습니다**. 이미 맺어진 연결은 항상 허용하고, 사용 중인 SSH 포트는 관리 네트워크에서 항상 허용하며, 규칙은 적재 전에 검사하고, 롤백 타이머(`SIEM_FW_ROLLBACK_SECS`, 기본 180초)가 부트스트랩 서버가 노드에 여전히 닿지 않으면 규칙을 제거합니다. Docker가 공개하는 포트는 원래 목적지 포트로 필터링하므로 Docker는 계속 동작합니다. 규칙은 부팅 시 다시 적용되고(`siem-firewall.service`), `siem-firewall-off`로 제거할 수 있습니다. 또 다른 상태 점검이 계획에 없는 수신 대기 포트를 보고합니다.

## 로그 파이프라인: 모든 것은 큐를 거친다

```
log sources ──TLS──> Vector forwarders ──mTLS──> Kafka siem-logs ──mTLS──> queue consumer ──> spool pacer ──> spool file ──> logcollector ──> analysisd ──> indexer
 (syslog 6514/5514,     (disk buffer,               (RF 3, min ISR 2,          (Vector on each    (fixed lines/s,  (one file,     (queue
  HTTP 8088, rsyslog     backup forwarder           12 partitions, 7 days,      manager, 1 GB      stops reading    emptied once   220,000)
  on every node)         per source)                ACLs per client)            disk buffer)       when full)       fully read)
```

- **큐를 거칠 수 있는 모든 소스는 큐를 거칩니다**. `lab`을 포함한 모든 규모에서 그렇습니다. 각 Wazuh 매니저의 Vector 컨슈머(그룹 `siem-managers`)가 토픽을 읽어 줄 단위로 `siem-spool-pacer`에 넘깁니다. 이것은 매니저 spool 파일의 유일한 작성자이며, 초당 최대 `manager_max_eps`줄(기본 4,500)을 추가합니다. Wazuh의 logcollector는 그 파일을 순서대로 읽습니다. 로그가 더 빨리 도착하면 페이서가 읽기를 멈추고, Vector의 1 GB 디스크 버퍼가 차면 Vector가 소비를 멈춥니다. 그래서 밀린 로그는 Wazuh에서 버려지지 않고 Kafka에서 기다립니다. logcollector가 파일을 모두 읽으면(`spool_rotate_mb`, 1 GB를 넘을 때) 페이서가 파일을 비웁니다. 매니저가 3대 이상이면 마스터(`wazuh-1`)는 소비하지 않고 API, 에이전트 등록, 클라우드 모듈을 위해 비워 둡니다.
- **로그 소스마다 예비 포워더가 있습니다**. 노드의 rsyslog는 다음 포워더로 전환하며 디스크 큐를 유지하고, 장비에는 두 개의 포워더 주소를 설정합니다. 가상 IP는 필요 없습니다.
- **경보**: 큐 지연이 `queue_lag_alert_events`(기본 1,000,000)를 넘을 때, 로그 소스가 너무 오래 조용할 때, 포워더나 컨슈머가 중단될 때, 디스크가 찰 때, 매니저에서 분석 누락이 생길 때.
- **아카이브**: 포워더는 모든 원본 이벤트를 SeaweedFS(또는 사용자의 S3)의 **Object Lock** 버킷에도 씁니다(`archive_lock_days`, 기본 90, 한 번만 쓰기). 인덱서는 매일 버전 관리되는 버킷에 스냅숏을 찍습니다.

큐를 **거칠 수 없는** 흐름과 그 이유:

| 흐름 | 경로 | 큐에 넣지 않는 이유 | 대신 보호하는 방법 |
|---|---|---|---|
| Wazuh 에이전트: 파일 무결성, 설정 평가(SCA), 인벤토리, 능동 대응, 등록 | 에이전트 -> 매니저(1514/1515) | 에이전트와 매니저 사이의 Wazuh 고유 프로토콜이며, 로그 줄이 아니라 상태 동기화와 명령입니다 | 에이전트의 로컬 큐(이벤트 50,000개), 모든 매니저의 목록, Wazuh 암호화 |
| 클라우드 모듈(AWS, Azure, GCP, Microsoft 365, MS Graph, GitHub) | `wazuh-1`의 모듈이 가져옴 | 매니저가 자기 속도로 클라우드 API에서 가져오며, 클라우드 측이 이미 로그를 저장합니다(S3, Pub/Sub, Log Analytics) | 클라우드 자체의 보존 기간, 모듈은 마지막 위치부터 재개 |

호스트의 로그 줄(syslog, 애플리케이션 로그, Suricata, Zeek, ClamAV/YARA, OpenCanary 등)은 에이전트가 아니라 rsyslog가 포워더와 큐를 통해 보내므로 두 번 전송되지 않습니다.

## 용량과 규모 산정

샌드박스에서 측정했습니다(공식 Wazuh 4.14.12 이미지, Kafka 4.4.0, Vector 0.51.1, 전체 테스트 환경이 4 vCPU를 공유. 모든 이벤트는 경보를 발생시키는 sshd 줄로, 가장 무거운 경우입니다). 출처: `tests/pipeline-rig.sh`, `tests/pipeline-load-test.sh`.

| 송신 속도, 30초 | 전달 | 송신 후 소진 시간 | Wazuh가 버린 수 |
|---|---|---|---|
| 초당 1,000 이벤트 | 30,000 / 30,000 | 약 10초 | 0 |
| 초당 3,000 이벤트 | 90,000 / 90,000 | 약 10초 | 0 |
| 초당 6,000 이벤트 | 180,000 / 180,000 | 약 11초 | 0 |
| 초당 9,000 이벤트(매니저당 상한 3,000) | 270,000 / 270,000 | 12초 | 0 |

세 가지 발견이 기본값을 결정했습니다.

- **Wazuh는 분석할 수 있는 속도보다 빠르게 받으면 조용히 이벤트를 버립니다.** 매니저당 상한을 너무 높게 잡았을 때(4 vCPU를 공유하는 매니저 두 대에 각각 초당 5,000), 초당 9,000 이벤트 이상에서 analysisd가 약 20 %를 버렸고, 그동안 Kafka에는 지연이 전혀 나타나지 않았습니다. 전용 4 vCPU 매니저는 초당 약 6,500 이벤트를 분석하며(이전에 측정), 기본 상한 **매니저당 초당 4,500 이벤트**는 그 약 70 %입니다. 매니저가 너무 작으면 상태 점검 "analysis engine drops under 0.1 %"가 빨간색이 됩니다.
- **logcollector에는 자체 속도 제한이 없습니다.** `logcollector.max_lines`는 속도 제한이 아닙니다. spool에 쌓인 300,000줄이 초당 약 7,400줄로 읽혔고 analysisd가 그 약 3분의 1을 버렸습니다. 0.2.1부터는 `siem-spool-pacer`가 spool 앞에서 상한을 적용합니다. 초당 최대 `manager_max_eps`줄만 쓰고, 앞서 나가면 Vector에서 읽기를 멈추므로 밀린 로그는 Kafka에서 기다립니다. 같은 300,000줄 폭주가 이제 빠짐없이 도착합니다.
- **logcollector의 기본 큐(1,024줄)는** 초당 수천 이벤트에서 **줄을 버립니다**. 또 logcollector가 시작된 뒤 만들어진 spool 파일은 logcollector가 처음 그 파일을 본 시점의 위치부터 읽힙니다(최대 64초 늦게). 설치 프로그램은 `logcollector.queue_size=220000`과 `only-future-events no`를 설정하고, logcollector가 시작되기 전에 spool 파일을 만들며, 누락 카운터를 점검합니다.

장애 테스트(같은 테스트 환경):

| 테스트 | 결과 |
|---|---|
| 60,000개 이벤트를 소진하는 중 매니저와 그 컨슈머를 60초간 중단 | 60,000 / 60,000 전달, 재시작 후 4초 만에 나머지 처리, 누락 0 |
| 60,000개 이벤트를 보내는 중 Kafka 브로커 하나를 종료 | 브로커가 내려간 상태에서도 60,000 / 60,000 전달(RF 3 중 min ISR 2), 브로커는 동기화 복제본에 다시 합류 |
| 수신 중인 포워더를 종료 | 받아들인 이벤트는 모두 전달(디스크 버퍼 + 확인 응답). 테스트 송신기에는 장애 조치가 없지만 실제 노드는 예비 포워더로 전환합니다 |
| 6514와 Kafka에 인증서 없이, 또는 다른 CA의 인증서로 접속하는 클라이언트 | 모두 거부, 매니저에 아무것도 도달하지 않음(7/7 점검) |

0.2.1 안정성 테스트(같은 테스트 환경, 최소 1회 전달을 고유 이벤트 ID로 집계):

| 테스트 | 결과 |
|---|---|
| 초당 3,000 이벤트로 30분 지속(540만 이벤트) | Wazuh 누락 0, 컨테이너 재시작 없음, 메모리 일정(매니저 약 940 MiB, 컨슈머 약 60 MiB, 포워더 약 45 MiB, Kafka 브로커는 512 MiB 힙 이내). spool 시작 시 유실 문제를 발견해 0.2.1에서 수정 |
| 페이서를 적용해 초당 3,000 이벤트로 10분(180만 이벤트) | 1,800,000 / 1,800,000, 누락 0, 송신 후 6초 만에 소진, 컨테이너 재시작 없음 |
| 300,000개 이벤트를 한꺼번에 폭주 | 300,000 / 300,000, 누락 0, 66초 만에 완료(0.2.1 이전: 약 3분의 1 누락) |
| 100,000개 이벤트 소진 중 매니저와 그 컨슈머를 60초간 강제 종료(SIGKILL) | 100,000 / 100,000, 재시작 후 13초 만에 나머지 처리, 383줄은 두 번 전달 |
| 100,000개 이벤트 소진 중 모든 컨테이너 재시작 | 100,000 / 100,000, 나머지는 5초 만에 처리. 이전의 한 번은 중지 시점에 Wazuh가 처리 중이던 733개 이벤트를 잃었습니다 |
| Docker로 새 부트스트랩, 단계별 마법사, Minimal과 Full 패키지 | 둘 다 적용됨(머신 8대 / 36 vCPU와 머신 20대 / 90 vCPU). 재시작 후 서버는 잠긴 상태로 패스프레이즈를 기다립니다 |
| 0.1.x(13f75aa) 부트스트랩 데이터 디렉터리에서 업그레이드 | 12 / 12 점검 |
| 설치된 노드에서 설치 프로그램 재실행(내보낸 스크립트, 컨테이너) | 두 번의 재실행 모두 종료 코드 0, 끝난 단계는 건너뜀(30개와 8개), Kafka는 계속 실행, 클러스터는 여전히 COMPLETE. 데이터베이스와 서버 로그에 설치 비밀번호나 볼트 패스프레이즈가 없음 |

계획 기준(이벤트당 평균 300바이트, 최대치는 평균의 약 3배):

| 프리셋 | 일일 데이터량 | 평균 속도 | 매니저 | 판정 |
|---|---|---|---|---|
| `small` | 약 25 GB | 초당 약 1,000 | 1 x 초당 4,500 | 최대치 포함 충분 |
| `medium` | 약 100 GB | 초당 약 3,900 | 2 x 초당 4,500 | 충분. 긴 최대치는 Kafka에서 대기 |
| `large` | 약 300 GB | 초당 약 11,600 | **6** x 초당 4,500(초당 27,000) | 평균 대비 여유 있음. 지속적인 최대치는 Kafka에서 대기(7일) |

참고: 매니저의 컨슈머가 이미 Kafka에서 가져간 줄은 매니저가 멈추면 Vector 디스크 버퍼(최대 1 GB)와 spool에서 기다렸다가 복구 후 전달됩니다. 매니저의 디스크가 영구히 손실되면 그 줄도 사라지며, 클러스터에 적체가 없을 때는 몇 초 분량의 트래픽입니다. 페이서 프로세스만 비정상 종료되면 전달 중인 데이터(수십 KB의 소켓 버퍼)를 잃을 수 있습니다. Wazuh가 재시작되면 그 순간 analysisd가 처리 중이던 이벤트를 잃을 수 있습니다. S3의 원본 아카이브에는 모든 이벤트의 사본이 남습니다.

| 프리셋 | 인덱서 | 매니저 | 대시보드 | Kafka | 포워더 | 오브젝트 스토어 | 센서 | 카나리 |
|---|---|---|---|---|---|---|---|---|
| `lab` | 1 | 1 | 1 | 1 | 1 | - | - | - |
| `small` | 3 | 1 | 1 | 3 | 2 | 3 | 1 | 3 |
| `medium` | 5 | 2 | 1 | 3 | 2 | 3 | 2 | 5 |
| `large` | 9 | 6 | 2 | 5 | 4 | 3 | 4 | 8 |

`small`은 VM 한 대를 아끼려고 Wazuh 매니저를 한 대만 둡니다. HA 단계에서 이를 단일 장애 지점으로 표시하므로 두 번째 매니저를 추가하거나 수용하면 됩니다. 모든 대수는 마법사에서 수정할 수 있습니다.

## 구성 요소와 역할

역할은 콘솔과 내보낸 스크립트와 마찬가지로 카테고리별로 묶여 있습니다. 포트가 겹치지 않는 한 여러 역할이 한 머신을 공유할 수 있습니다(충돌하는 조합은 서버가 거부합니다).

| 카테고리 | 역할 | 설치 내용 | 주요 포트 |
|---|---|---|---|
| 핵심 SIEM | `wazuh-indexer`, `wazuh-server`, `wazuh-dashboard` | 공식 설치 도우미로 구성하는 Wazuh 4.14 클러스터 | 9200, 1514/1515/55000, 443 |
| 핵심 SIEM | `wazuh-agent`(모든 호스트) | 매니저 목록과 클러스터 CA를 가진 Wazuh 에이전트 | - |
| 핵심 SIEM | `wazuh-queue-consumer` | 큐 컨슈머 단독. 이미 운영 중인 매니저용 | 9598 |
| 로그 파이프라인과 큐 | `kafka` | Apache Kafka 4.4 KRaft, 상호 TLS, ACL, 토픽 `siem-logs` | 9092, 9093 |
| 로그 파이프라인과 큐 | `log-pipeline` | Vector 포워더(syslog TLS 6514, syslog 5514, HTTP 8088, 디스크 버퍼, S3 아카이브) | 6514, 5514, 8088 |
| 로그 파이프라인과 큐 | `object-store` | SeaweedFS(S3 API, Object Lock), 3노드 복제 | 8333, 9333, 8380, 8388 |
| 로그 파이프라인과 큐 | `log-shipper`(자동) | 포워더로 TLS 전송하는 rsyslog, 예비 포워더와 디스크 큐 포함 | - |
| 클라우드 로그 소스 | `cloud-logs` | `wazuh-1`의 Wazuh 모듈: AWS, Azure, GCP, Microsoft 365, MS Graph, GitHub | - |
| SIEM 자체 모니터링 | `monitoring` | Prometheus(루프백 전용) + Grafana(HTTPS, Keycloak SSO), 큐와 조용한 소스에 대한 경보 규칙 | 3000 |
| 네트워크 센서와 DNS | `sensor`, `dns-rpz`, `mail-security` | Suricata + Zeek, RPZ가 있는 Unbound, Rspamd + ClamAV + parsedmarc | -, 53, 11332-11334 |
| 엔드포인트와 DFIR | `velociraptor`, `sysmon-linux`, `malware-scan` | Velociraptor 서버와 클라이언트, Sysmon for Linux, ClamAV + YARA | 8000, 8889 |
| 위협 인텔리전스 | `misp` | Wazuh에 IOC를 공급하는 MISP(공식 misp-docker) | 443 |
| SOAR와 사건 관리 | `shuffle`, `dfir-iris` | Shuffle SOAR, Wazuh용 API 키가 있는 DFIR-IRIS | 3443, 443 |
| 취약점, 보안 태세, AppSec | `greenbone`, `prowler`, `harbor`, `dependency-track`, `appsec-tools`, `defectdojo` | OpenVAS, 클라우드와 Kubernetes CIS 점검, Trivy가 있는 레지스트리, SBOM, Semgrep·ZAP·Nuclei, 발견 사항 관리 | 9392 (local), 8445, 8081, 8446 |
| ID, 접근, 시크릿 | `keycloak`, `openbao`, `warpgate`, `vaultwarden` | MFA가 있는 SSO, 시크릿(Raft), 녹화가 있는 특권 접근, 팀 비밀번호 보관소 | 8443, 8200, 8888/2222, 8447 |
| 기만 | `opencanary`, `canarytokens` | 허니팟 서비스, 자체 호스팅 카나리 토큰 | 21, 23, 80, 3306 |
| 훈련과 퍼플팀 | `purple-team`, `gophish` | Caldera, ATT&CK Navigator, Atomic Red Team, GoPhish | 8890, 4200, 8091 |
| 자산, 구성, GRC | `glpi`, `glpi-agent`, `netbox`, `ciso-assistant`, `oxidized` | 자산과 인벤토리, IPAM, GRC, 네트워크 설정 백업 | 8090, 8085, 8899 |
| Kubernetes 보안 | `k8s` | 기존 클러스터에 Falco + Falcosidekick, Kyverno, Trivy Operator, Kubescape, Tetragon(선택), Velero, Wazuh 에이전트 DaemonSet | - |
| 항상 적용 | `common`, `hardening`, `hardening-post`, `firewall` | 시간 동기화, node_exporter, CIS 하드닝, 권한 강화, 선택형 nftables | 9100 |

`siemctl tools`는 각 도구에 대한 한 줄 설명과 함께 이 목록을 출력합니다.

## 사용하는 오픈소스 소프트웨어

별도 표시가 없는 한 모든 구성 요소는 작성 시점(2026년 12월)에 오픈소스이며 활발히 유지 관리되고 있습니다. 라이선스는 업스트림 프로젝트의 것이며, Build Open SIEM은 내려받아 설정만 합니다. 일부는 AGPL 또는 GPL이므로 용도에 맞게 조건을 확인하세요.

| 프로젝트 | 여기서의 용도 | 라이선스 | 업스트림 |
|---|---|---|---|
| Wazuh (manager, indexer, dashboard, agent) | SIEM/XDR 핵심 | GPLv2 / Apache-2.0 (indexer) | https://github.com/wazuh/wazuh |
| OpenSearch Anomaly Detection | 머신러닝 이상 탐지(선택) | Apache-2.0 | https://github.com/opensearch-project/anomaly-detection |
| Apache Kafka | Wazuh 앞단의 로그 큐 | Apache-2.0 | https://kafka.apache.org |
| Vector | 포워더와 큐 컨슈머 | MPL-2.0 | https://github.com/vectordotdev/vector |
| SeaweedFS | Object Lock이 있는 S3 오브젝트 스토리지 | Apache-2.0 | https://github.com/seaweedfs/seaweedfs |
| rsyslog | 노드에서 로그 전송 | GPLv3 / ASL 2.0 | https://www.rsyslog.com |
| nftables | 선택형 호스트 방화벽 | GPLv2 | https://netfilter.org/projects/nftables/ |
| Suricata, Zeek | 네트워크 IDS와 프로토콜 로그 | GPLv2, BSD-3 | https://suricata.io, https://zeek.org |
| Falco, Kyverno, Trivy Operator, Kubescape, Tetragon, Velero, Helm | Kubernetes 보안과 백업 | Apache-2.0 | https://falco.org 및 각 프로젝트 |
| Prowler, Greenbone Community Edition | 클라우드 보안 태세, 네트워크 취약점 스캔 | Apache-2.0, AGPL-3.0 / GPLv2 | https://github.com/prowler-cloud/prowler, https://greenbone.github.io/docs/ |
| MISP, Shuffle, DFIR-IRIS, Velociraptor | 위협 인텔리전스, SOAR, 사건, DFIR | AGPL-3.0, AGPL-3.0, LGPL-3.0, AGPL-3.0 | https://www.misp-project.org, https://shuffler.io, https://dfir-iris.org, https://docs.velociraptor.app |
| Keycloak, OpenBao, Warpgate, Vaultwarden | SSO, 시크릿, 특권 접근, 팀 보관소 | Apache-2.0, MPL-2.0, Apache-2.0, AGPL-3.0 | https://www.keycloak.org, https://openbao.org, https://github.com/warp-tech/warpgate, https://github.com/dani-garcia/vaultwarden |
| OpenCanary, Canarytokens | 기만 | BSD-3, GPL-3.0 | https://github.com/thinkst |
| Prometheus, node_exporter, Grafana | SIEM 자체 모니터링 | Apache-2.0, AGPL-3.0 | https://prometheus.io, https://grafana.com/oss/grafana/ |
| GLPI, NetBox, CISO Assistant, Oxidized | 자산, IPAM, GRC, 설정 백업 | GPLv3, Apache-2.0, AGPL-3.0, Apache-2.0 | https://glpi-project.org 및 각 프로젝트 |
| Unbound, Sysmon for Linux, ClamAV, YARA, Rspamd, parsedmarc | DNS RPZ, 호스트 텔레메트리, 악성코드, 메일 | BSD-3, MIT (EULA), GPLv2, BSD-3, Apache-2.0, Apache-2.0 | 각 프로젝트 |
| Harbor, Dependency-Track, Syft, Semgrep CE, OWASP ZAP, Nuclei, DefectDojo | 공급망과 AppSec | Apache-2.0, Apache-2.0, Apache-2.0, LGPL-2.1, Apache-2.0, MIT, BSD-3 | 각 프로젝트 |
| MITRE Caldera, ATT&CK Navigator, Atomic Red Team, GoPhish | 퍼플팀(GoPhish: **마지막 릴리스 2022년, 유지 관리 적음**) | Apache-2.0, Apache-2.0, MIT, MIT | 각 프로젝트 |
| Lynis, UFW, auditd, fail2ban, AppArmor, unattended-upgrades | OS 하드닝과 감사 | GPL 계열 | 배포판 저장소 |
| Docker Engine + Compose | 컨테이너화된 역할의 런타임 | Apache-2.0 | https://docs.docker.com/engine/ |
| FastAPI, Uvicorn, cryptography, paramiko, SQLite | 부트스트랩 서버 | MIT / BSD / Apache-2.0 / LGPL / public domain | https://fastapi.tiangolo.com |
| Next.js, React, Tailwind CSS, shadcn/ui, lucide | 웹 콘솔 | MIT | https://nextjs.org, https://ui.shadcn.com |

일부러 **쓰지 않는** 것: HashiCorp Vault(2023년부터 BSL, OpenBao로 대체), MinIO 커뮤니티 에디션(2025년 말부터 유지 관리 모드, SeaweedFS로 대체), Teleport v16 이상(대기업은 상용 라이선스 필요, Warpgate로 대체), Bitnami 이미지(무료 이미지가 2025년에 철회됨), TheHive 5(더 이상 오픈소스가 아님).

## 보안 모델

| 관심사 | Build Open SIEM의 대응 |
|---|---|
| 최초 사용 시의 신뢰 | `install.sh`는 부트스트랩 서버의 TLS **공개 키를 고정**한 채 내려받고, 이후 스크립트에 포함된 SHA-256으로 내부 CA를 검증합니다. |
| 누가 설치할 수 있는가 | **설치 비밀번호**(약 124비트)는 PBKDF2 해시로만 저장되며, 만료 기간(기본 72시간)과 반복 실패 시 잠금이 있습니다. 원격 설치는 **머신마다 일회용 비밀번호**를 쓰며 메모리에만 보관합니다. |
| 노드 식별 | 각 노드는 등록 후 고유한 무작위 토큰(SHA-256으로 저장)을 받으며, 노드가 끝나면 **폐기**됩니다. |
| 부트스트랩 서버에 저장된 시크릿 | 모든 시크릿은 **AES-256-GCM으로 암호화**되며, 키는 **디스크에 기록되지 않는 볼트 패스프레이즈**에서 scrypt로 유도됩니다. CA 키와 TLS 키는 암호화된 PKCS#8입니다. 원격 설치용 SSH 자격 증명은 저장하지 않습니다. |
| 로그와 데이터베이스 | 이벤트 메시지는 저장 전에 **가려지며**, 테스트는 데이터베이스와 로그에 비밀번호가 나타나지 않는지 확인합니다. |
| 시크릿 배포 | 노드는 자기 역할의 시크릿과 연동을 위해 공유되는 짧고 명시적인 목록만 읽을 수 있습니다. 노드는 root만 읽을 수 있는 사본을 `/etc/siem-installer/secrets/`에 보관합니다. |
| 웹 콘솔 | TLS, 로그인 페이지, **무작위 사용자 이름과 비밀번호**를 가진 admin과 읽기 전용 viewer. 세션은 서버 메모리에(`HttpOnly`, `Secure`, `SameSite=Strict`, 8시간). 모든 변경에 **CSRF 이중 제출 토큰**. Content-Security-Policy, `X-Frame-Options: SAMEORIGIN`, 제3자 스크립트나 글꼴 없음. Next.js 서버는 127.0.0.1에서만 수신하며, FastAPI가 유일한 진입점으로 로그인하지 않은 방문자에게는 로그인 페이지만 제공합니다. |
| 부트스트랩 컨테이너 | 비특권 사용자, 읽기 전용 루트 파일 시스템, capability 없음, `no-new-privileges`. **잠긴 상태**로 시작하며, 볼트 패스프레이즈는 `siemctl unlock`으로 한 번 읽으면 삭제되는 tmpfs 파일을 통해 전달됩니다. |
| 내부 트래픽 | 내부 CA의 인증서 사용: 클라이언트별 ACL이 있는 Kafka mTLS, 포워더(6514는 클라이언트 인증서 필수), 컨슈머, OpenBao, Keycloak, Grafana, SeaweedFS. |
| 에이전트 등록 | 매니저는 1515에서 내부 CA의 인증서를 제시하고 등록 비밀번호를 요구합니다. 에이전트는 비밀번호를 보내기 전에 그 인증서를 검증합니다. 부트스트랩 서버를 삭제한 뒤 테스트함: 올바른 CA와 비밀번호는 등록되고, 잘못된 비밀번호나 다른 CA는 거부됩니다. |
| 설치 후 | 노드는 인벤토리를 보관하고 토큰을 버립니다. 어떤 서비스 설정도 부트스트랩 서버를 참조하지 않습니다. 폐기 절차가 시크릿을 넘기고 서버를 지웁니다. |
| 노드의 최소 권한 | 서비스는 전용 시스템 사용자로 실행됩니다. `hardening-post`가 설정과 키를 `0600/0640`으로 맞추고 계획에 없는 수신 포트를 보고합니다. 이미지가 허용하는 범위에서 컨테이너는 `no-new-privileges`와 capability 제거로 실행됩니다. |

## OS 하드닝(CIS)

모든 노드와 부트스트랩 호스트에서 기본으로 켜져 있습니다(`[Y/n]`, 건너뛰려면 `--no-harden`). `hardening` 역할은 어떤 구성 요소보다 **먼저**, `hardening-post`는 **나중에** 실행됩니다. 통제 항목은 CIS Ubuntu Linux Benchmark의 각 절을 따릅니다(`/var/lib/siem-installer/hardening/controls.tsv`에 기록).

| CIS 절 | 통제 |
|---|---|
| 1.1.1 | 거의 쓰지 않는 파일 시스템 모듈 비활성화(Level 2에서는 usb-storage 포함) |
| 1.2 | 자동 보안 업데이트 |
| 1.3 | AppArmor 설치 및 강제 모드 |
| 1.5, 3.3 | 커널과 네트워크 sysctl |
| 2.x | 불필요한 서비스와 클라이언트 제거 |
| 4.x | UFW 기본 인바운드 거부, SSH는 항상 허용, 역할 포트는 신뢰된 CIDR에서만 |
| 5.1 | SSH: 강력한 암호, MaxAuthTries 4, 유휴 시간 초과, 배너, X11 금지, root는 키로만 |
| 5.4, 7.1 | 비밀번호 만료, `umask 027`, 계정 파일 권한 |
| 6.2, 6.3 | auditd 규칙(Level 2에서는 변경 불가) |

**잠금 방지**: 사용 중인 SSH 포트는 항상 허용되고, 다시 적재하기 전에 `sshd -t`를 통과해야 하며, 비밀번호 로그인은 이미 키가 있을 때 `--ssh-key-only`를 지정해야만 비활성화됩니다. **Docker 프로필**: CIS Docker Benchmark 항목과 공개 포트용 `DOCKER-USER` 체인. **되돌리기**: `/usr/local/sbin/siem-hardening-undo`. **점수**: 적용 전후의 Lynis 점수를 콘솔과 보고서에 표시합니다.

**모듈별 애플리케이션 하드닝**의 예: Prometheus는 루프백 전용과 30일 보존, Grafana는 HTTPS와 보안 쿠키와 SSO, 인덱서 메모리 잠금, Kafka는 클라이언트별 ACL과 모든 구간 TLS, Vector는 클라이언트 인증서 필수, Keycloak 리디렉션 URI는 HTTPS만, 서비스는 각자의 사용자와 엄격한 파일 권한으로 실행.

## 재시작 후에도 살아나는 서비스

- systemd 유닛에는 `Restart=on-failure`, `RestartSec=5s`, 시작 횟수 제한 보호, 최소 65,536의 `LimitNOFILE`이 설정되고, 유닛 파일은 `0644`입니다.
- Docker에는 로그 순환과 `live-restore`가 설정되고, 모든 Compose 서비스에 systemd 유닛과 `restart: unless-stopped`가 있습니다.
- 방화벽 규칙은 부팅 시 다시 적재됩니다. `--no-wait`로 설치한 노드에는 클러스터가 완료되면 마무리하는 타이머(`siem-finish.timer`)가 붙습니다.
- systemd 컨테이너에서 테스트함: 서비스 `kill -9`와 재부팅 모두 전부 복구(10/10 점검).

## 연동과 종단 간 검증

도구를 설정하는 것만으로는 충분하지 않습니다. 해가 없는 합성 테스트 이벤트를 주입해 각 흐름을 따라갑니다. 결과는 **verified**, **failed**, **pending**, **manual**(사람의 작업 필요) 중 하나로 표시되며, failed나 pending이 하나도 없을 때만 클러스터가 `COMPLETE`가 됩니다.

| 흐름 | 검증 방법 |
|---|---|
| 노드 -> 포워더 -> Kafka -> 매니저 -> 인덱서 | 고유한 `SIEM-E2E-TEST` 논스를 노드에서 기록하고, 그것이 `alerts.json`과 `wazuh-alerts-*`에 나타나야 합니다 |
| Wazuh -> DFIR-IRIS | 같은 논스가 IRIS 경보로 나타나야 합니다 |
| MISP -> Wazuh | 미리 넣은 TEST-NET-2 IOC가 CDB 목록에 나타나야 합니다 |
| Falco -> Wazuh | `/etc/shadow`를 읽는 파드가 Wazuh에 Falco 경보를 일으켜야 합니다 |
| Suricata -> Wazuh | testmynids.org로의 요청이 IDS 경보를 일으켜야 합니다 |
| OpenCanary -> Wazuh | 논스 사용자 이름으로 카나리에 로그인하면 경보가 발생합니다 |
| 노드 -> Kafka(mTLS) | 다른 노드에서 논스를 생산하고 다시 읽어 옵니다 |
| 아카이브 -> S3 | 아카이브 버킷의 객체는 보존 기간이 끝나기 전에 삭제할 수 없습니다 |
| Keycloak -> Grafana SSO, Velociraptor 클라이언트, node_exporter -> Prometheus | 탐색이 동작하고, 클라이언트가 등록되며, 모든 대상이 살아 있습니다 |
| Shuffle 워크플로, Wazuh 대시보드의 OIDC, Canarytokens와 parsedmarc | **manual**로 표시하고 구체적인 다음 단계를 안내합니다 |

## 토폴로지 맵과 보고서

**토폴로지 맵**(콘솔과 `siemctl map`): 소스, 수집, 큐, 탐지, 저장, 콘솔을 열로 배치하고 모듈은 아래에 두며, 모든 흐름을 포트와 함께 표시합니다. 각 상자는 계획, 설치, 정상 머신 수를 보여 주며, 기존 구성 요소는 보라색입니다. 상자를 클릭하면 머신과 연결을 볼 수 있습니다.

**배포 보고서**(Markdown과 HTML, 시크릿 없음): 노드, OS, 역할, 배포 모드, 하드닝과 Lynis 점수, 포트, URL, 버전, 상태 점검, 모든 연동 결과, 인라인 SVG로 된 토폴로지 맵. 오프라인에서도 열리며(CDN이나 스크립트 없음) 인수인계 패키지에 들어 있습니다.

## 부트스트랩 서버 폐기

부트스트랩 서버는 임시입니다. **Decommission**(콘솔) 또는 `siemctl decommission check|package|openbao|wipe`로 의존성이나 빈틈을 남기지 않고 제거합니다.

1. **점검**: 클러스터가 완료됨, 모든 노드가 마무리됨(토큰 폐기, 실행 중 서버 호출 없음), 진행 중인 원격 설치가 없음, 유효한 노드 토큰이 남아 있지 않음, 패키지를 내려받음, 보고서가 있음, 계획에 OpenBao가 있으면 시크릿이 OpenBao에 있음.
2. **인수인계 패키지**: 암호화된 아카이브(AES-256, PBKDF2 600,000회, 사용자 패스프레이즈)로, 모든 시크릿, CA 인증서와 키, 발급된 인증서, 인벤토리, 계획, 이벤트 로그, 보고서, 맵이 들어 있습니다.
3. **OpenBao**: 같은 시크릿과 CA 키를 OpenBao(KV v2, `<mount>/siem/...` 아래)로 복사합니다. 클러스터 자체의 것이든 기존 것이든 됩니다.
4. **삭제**: 확인을 위해 클러스터 이름을 입력하면 모든 파일을 무작위 데이터로 덮어쓴 뒤 지우고 서버가 멈춥니다. 그다음 `sudo ./install-bootstrap.sh --uninstall`을 실행합니다.

이후 새 에이전트는 패키지(또는 OpenBao)의 등록 비밀번호와 CA로 매니저에 직접 등록합니다. 테스트함: 삭제 후 새 에이전트가 등록했고 패키지의 CA로 매니저를 검증했습니다. 잘못된 비밀번호와 다른 CA는 거부되었습니다.

## 웹 콘솔

Next.js(서버 렌더링)와 Tailwind CSS, shadcn/ui로 만들어 부트스트랩 이미지에 포함하고 FastAPI 뒤에서 제공합니다. 페이지: **Overview**, **Setup wizard**, **Install nodes**(SSH와 스크립트 내보내기), **Tools**, **Topology map**, **Report**, **Decommission**. 반응형(휴대폰, 태블릿, 데스크톱), 다크/라이트 테마, 외부 글꼴이나 스크립트 없음, 새로 고침 없이 실시간 진행 상황 표시.

## 테스트된 내용

샌드박스: 4 vCPU, Docker, 공식 업스트림 이미지. 실제 VM은 없습니다. 테스트 스크립트는 [`tests/`](tests/)에 있습니다.

| 테스트 | 스크립트 | 결과 |
|---|---|---|
| 마법사, 패키지, 의존성, 브라운필드, 원격 설치 보호, 토폴로지, 폐기 보호, CSRF, DB에 시크릿 없음 | `api-wizard-test.py` | 44/44 통과 |
| 모든 내보내기 모드, 그룹, 옵션: `bash -n`, ShellCheck, 자리 표시자 채움, 번들 완전성, 시크릿 없음 | `export-matrix-test.py` | 내보내기 93회, 스크립트 97개, 93/93 통과 |
| 실제 sshd 컨테이너를 대상으로 한 SSH 원격 설치: 호스트 키 고정, 잘못된 키 거부, 비밀번호와 키 인증, sudo, 일괄, 재시도, 재개, 대상에 흔적 없음, DB와 로그에 자격 증명 없음 | `remote-install-test.py` | 21/21 통과 |
| 방화벽: 토폴로지 기반 규칙, SSH 유지, 롤백 타이머, Docker 포트, 부팅 시 다시 적재, 끄기 스위치 | `firewall-test.sh` | 25/25 통과 |
| 서비스 복원력: `kill -9`, 재부팅, 방화벽 다시 적재, Compose 유닛 | `service-resilience-test.sh` | 10/10 통과 |
| 큐 파이프라인 부하 증가와 장애(매니저, 브로커, 포워더) | `pipeline-rig.sh`, `pipeline-load-test.sh` | [용량과 규모 산정](#용량과-규모-산정) 참조: 이벤트 유실 0 |
| 6514와 Kafka에 인증서 없이 또는 다른 CA로 접속하는 클라이언트 | `cert-reject-test.sh` | 7/7 통과 |
| 실제 Kafka, Wazuh 매니저, Prometheus, SeaweedFS S3를 대상으로 한 브라운필드 점검(정상과 실패 사례) | `brownfield-test.py` | 12/12 통과 |
| 폐기: 완료된 클러스터, 인수인계, 삭제, 이후 부트스트랩 서버 없이 새 에이전트 등록 | `decommission-test.py` | 9/9 통과 |
| 공식 이미지에서의 Wazuh 설정(클라우드 모듈, 에이전트 CA 점검, ISM 보존, 스냅숏) | `wazuh-images-check.sh` | 통과(이전 릴리스) |
| 정적 점검: 모든 스크립트에 ShellCheck, pyflakes, 콘솔의 TypeScript 빌드 | - | 문제 없음 |

샌드박스에서 테스트하지 않은 것(실제 VM, 커널 접근, 또는 샌드박스가 막는 호스트가 필요): 실제 Ubuntu와 Debian VM에 모든 역할을 패키지로 완전 설치, Kubernetes, Suricata/Zeek 패킷 캡처, 3~6단계 도구의 대부분. 안정성 테스트는 전용 매니저가 아닌 4 vCPU 샌드박스에서 실행했습니다. systemd가 있는 실제 머신의 재부팅, 인덱서 노드 손실, 스냅숏 복원은 테스트하지 않았습니다. 이들은 **베타**로 보고 먼저 랩에서 시험해 보세요. issue와 pull request로 랩 결과를 공유해 주시면 큰 도움이 됩니다.

## 유사 프로젝트와의 비교

| 프로젝트 | 무엇인가 | 관계 |
|---|---|---|
| [Wazuh installation assistant](https://documentation.wazuh.com/current/user-manual/reference/installation-utilities/installation-assistant.html) | `config.yml`로 Wazuh를 설치하는 공식 스크립트 | **재사용**: Build Open SIEM은 각 Wazuh 노드에서 이를 실행하고, `config.yml`과 인증서를 중앙에서 생성합니다. |
| [Security Onion 2.4](https://docs.securityonion.net/en/2.4/release-notes.html) | Elastic 스택 기반, 자체 ISO로 설치하는 완전한 NSM/SOC 배포판 | 훌륭한 어플라이언스입니다. Build Open SIEM은 표준 Ubuntu/Debian VM에 Wazuh를 중심으로 분야별 최고의 도구를 설치하며, 큐, OpenSearch 스토리지, 많은 비 NSM 도구를 갖춥니다. |
| [SELKS / Clear NDR Community](https://github.com/StamusNetworks/SELKS) | Suricata 기반 NDR 배포판 | `sensor` 역할과만 겹칩니다. |
| 커뮤니티의 "SOC stack" 저장소 | 단일 호스트 Docker Compose 랩 | Build Open SIEM은 다중 노드 프로덕션 구성, 큐, 하드닝, 검증, 인수인계를 목표로 합니다. |

## 스크린샷

| | |
|---|---|
| ![Overview](docs/screenshots/01-overview.png) 개요: 역할, 머신, 설치 명령, 이벤트 로그 | ![Setup wizard](docs/screenshots/02-wizard.png) 단계별 설치 마법사 |
| ![Tools](docs/screenshots/03-tools-packages.png) 카테고리별 도구(Minimal 패키지 표시) | ![Remote install](docs/screenshots/04-remote-install.png) SSH 원격 설치 |
| ![Topology map](docs/screenshots/05-topology-map.png) 토폴로지 맵 | ![Decommission](docs/screenshots/07-decommission.png) 폐기 점검 |
| ![Report](docs/screenshots/06-report.png) 배포 보고서 | ![Dark theme](docs/screenshots/08-overview-dark.png) 다크 테마 |
| ![Mobile](docs/screenshots/10-mobile-overview.png) 휴대폰 | ![Login](docs/screenshots/00-login.png) 로그인 |
| ![Kafka node](docs/screenshots/terminal-node-kafka.png) 터미널에서 노드 설치 | ![Docker bootstrap](docs/screenshots/terminal-docker-bootstrap.png) `install-bootstrap.sh` 출력(비밀번호 가림) |

배포 보고서 예시는 [docs/sample-report/](docs/sample-report/deployment-report.md)에 있습니다.

## 로드맵과 알려진 제한 사항

- Wazuh 5.0 지원(새 설치 경로, Filebeat 없음). 이번 릴리스는 유지 관리 중인 4.14 브랜치를 대상으로 합니다.
- RHEL/Rocky 지원, 에어갭 환경용 미러.
- 모든 역할에 대한 실제 VM CI(Vagrant 또는 클라우드).
- `large`용 전용 클러스터 관리 인덱서 노드와 핫/웜 계층.
- Shuffle 워크플로 자동 생성, Wazuh 대시보드, Warpgate, MISP용 OIDC.
- GoPhish는 완전성을 위해 포함했지만 업스트림은 2022년 이후 릴리스가 없습니다.

## 기여, 보안, 라이선스

- 기여: [CONTRIBUTING.md](CONTRIBUTING.md)와 [행동 강령](CODE_OF_CONDUCT.md)을 참고하세요.
- 취약점: [SECURITY.md](SECURITY.md)를 따라 주세요. 공개 issue로 올리지 마세요.
- 변경 사항: [CHANGELOG.md](CHANGELOG.md).
- 라이선스: [Apache-2.0](LICENSE). 설치 프로그램은 설치하는 도구의 코드를 포함하거나 수정하지 않으며, 각 도구는 고유의 라이선스를 유지합니다.

**키워드**: 오픈소스 SIEM, SOC 자동화, Wazuh 클러스터 설치 프로그램, Kafka 로그 큐, XDR, 위협 탐지, 사고 대응, DFIR, 위협 인텔리전스, Suricata, Zeek, Falco, Kubernetes 보안, CIS 벤치마크 하드닝, DevSecOps, 원격 설치, 홈랩에서 프로덕션까지.

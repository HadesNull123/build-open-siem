# Build Open SIEM

[English](README.md) | [Tiếng Việt](README_vi.md) | **简体中文** | [日本語](README_ja.md) | [한국어](README_ko.md)

**从一台临时的引导服务器出发，在普通虚拟机上部署完整的开源 SIEM、XDR 与 SOC 技术栈（Wazuh、Kafka、Vector、SeaweedFS、Suricata、Zeek、MISP、Shuffle、DFIR-IRIS、Velociraptor、Keycloak、OpenBao、Falco、Kyverno 以及 30 多种其他工具）：分阶段的安装向导、Minimal / Full / Custom 套餐、所有日志经过 Kafka 队列、通过 SSH 远程安装、CIS 加固、可选的主机防火墙、端到端验证、实时拓扑图、最终报告，以及安全地下线引导服务器。**

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
![Version](https://img.shields.io/badge/version-0.2.1-informational)
![Target OS](https://img.shields.io/badge/target-Ubuntu%2022.04%20%7C%2024.04%20%7C%20Debian%2012-E95420?logo=ubuntu&logoColor=white)
![Bootstrap](https://img.shields.io/badge/bootstrap-FastAPI%20%2B%20SQLite-009688?logo=fastapi&logoColor=white)
![Console](https://img.shields.io/badge/console-Next.js%20%2B%20Tailwind%20%2B%20shadcn%2Fui-000000?logo=nextdotjs&logoColor=white)
![Hardening](https://img.shields.io/badge/hardening-CIS%20L1%2FL2-success)
![Status](https://img.shields.io/badge/status-beta-orange)

---

## 目录

- [为什么要做这个项目](#为什么要做这个项目)
- [工作原理](#工作原理)
- [功能](#功能)
- [运行环境](#运行环境)
- [快速开始](#快速开始)
- [安装向导](#安装向导)
- [套餐：Minimal、Full、Custom](#套餐minimalfullcustom)
- [已有部分组件（棕地部署）](#已有部分组件棕地部署)
- [安装节点](#安装节点)
  - [通过 SSH 远程安装](#通过-ssh-远程安装)
  - [导出的脚本](#导出的脚本)
  - [主机防火墙（可选）](#主机防火墙可选)
- [日志管道：一切都经过队列](#日志管道一切都经过队列)
- [容量与规模](#容量与规模)
- [组件与角色](#组件与角色)
- [使用的开源软件](#使用的开源软件)
- [安全模型](#安全模型)
- [操作系统加固（CIS）](#操作系统加固cis)
- [重启后仍能恢复的服务](#重启后仍能恢复的服务)
- [集成与端到端验证](#集成与端到端验证)
- [拓扑图与报告](#拓扑图与报告)
- [下线引导服务器](#下线引导服务器)
- [Web 控制台](#web-控制台)
- [已测试的内容](#已测试的内容)
- [与同类项目的比较](#与同类项目的比较)
- [截图](#截图)
- [路线图与已知限制](#路线图与已知限制)
- [贡献、安全与许可证](#贡献安全与许可证)

完整的架构、设计决策和分阶段上线计划见 [docs/deployment-plan.md](docs/deployment-plan.md)。

## 为什么要做这个项目

搭建开源安全技术栈本身并不难。难的是把 20 到 40 个工具在许多服务器之间连接起来，保持证书和密码一致，加固每一台主机，证明日志确实到达且从不被悄悄丢弃，并把建成的东西写成文档，项目往往卡在这里。Build Open SIEM 把这些变成一个可重复的流程：

1. 用一条命令（Docker）启动一台小型**引导服务器**。它只显示一次随机生成的 Web 登录信息。
2. 在**安装向导**中逐阶段确定集群规模：先是 Wazuh 核心，然后是日志队列，然后是高可用，最后是模块。告诉它你已经在运行哪些组件，它会与之集成，而不是重新安装。
3. **从 Web 控制台通过 SSH** 安装每台机器，或者使用**下载的脚本**，或者在机器上运行一条 `curl` 命令。
4. 引导服务器是**汇合点**：它分发证书、生成的密钥和其他服务的地址，并等待每个节点和每项集成都通过验证。
5. 一切变绿后，它会生成一份带**拓扑图**的**部署报告**，你取走加密的**交接包**（并在 OpenBao 中保存一份副本），然后**删除引导服务器**。运行中的系统不依赖它，新的 agent 仍可继续注册。

## 工作原理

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

每个节点上的安装流程：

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

## 功能

- **分阶段安装向导**，位于 Web 控制台和 `siemctl design` 中：核心、队列、高可用、模块。各阶段按顺序锁定；解锁某一阶段会同时解锁其后的所有阶段。规模预设只负责预填数量，每个数量都可以修改。
- **套餐**：**Minimal**（最小的完整 SIEM）、**Full**（全部工具）、**Custom**（逐个挑选工具）。控制台和 `siemctl tools --package` 会按类别列出每个套餐安装的具体工具，以及所需的机器、vCPU、内存和磁盘。
- **棕地部署**：每个组件都会问"已经有了吗？"填写它的地址和凭据，测试连接，然后获取需要在你那边应用的设置（Kafka topic、用户和 ACL；Prometheus 抓取任务；Wazuh 队列消费者……）。
- **所有日志都经过队列。** 日志源 -> Vector 转发器 -> Kafka（RF 3、min ISR 2、保留 7 天）-> 每个 Wazuh manager 上的消费者 -> Wazuh，每个 manager 上还有一个限速器（pacer），确保 Wazuh 收到日志的速度永远不会超过它的分析速度。无法走队列的流程都会列出，并说明原因。
- **通过 SSH 远程安装**，可在控制台或 `siemctl remote` 中进行：首次使用时检查并固定主机密钥，凭据只保存在内存中，支持批量、重试和断点续装，每次安装都有确认对话框。
- **默认开启 CIS 加固**（`[Y/n]`），覆盖每个节点和引导主机；按模块进行应用层加固；还有一个根据拓扑生成的**可选 nftables 白名单**（`[y/N]`），它不会切断你的 SSH 会话。
- **生产级服务**：带重启策略的 systemd 单元，使用 `unless-stopped` 和 live restore 的 Docker 服务，日志轮转，文件数限制；崩溃或重启后一切都会恢复。
- **工具先互相连接，再证明确实可用**：用合成事件走通每一条流程。只有当每个节点和每项集成都通过时，集群才是 `COMPLETE`。
- **拓扑图**：在控制台中显示，并以独立 SVG 的形式放入报告和交接包。
- **安全下线**：检查、加密交接包、把密钥和 CA 私钥复制到 OpenBao，然后执行覆盖每个文件的擦除。
- **全新控制台**：Next.js 服务端渲染、Tailwind CSS、shadcn/ui，响应式，深色与浅色主题，CSRF 防护，严格的安全响应头。
- **脚本导出**：可按单个工具、按组或全合一导出，脚本中写明每个工具的名称、用途和类别。
- **随处可运行**：任何虚拟化平台或云上的普通虚拟机；默认对象存储为 SeaweedFS；SOC 工具不需要虚拟 IP，也不需要 Kubernetes。

## 运行环境

| 机器 | 支持 | 说明 |
|---|---|---|
| 目标节点 | **Ubuntu 22.04 LTS、Ubuntu 24.04 LTS、Debian 12**，x86_64，全新安装 | 以 root 运行（远程安装时可用带 sudo 的用户）。其他系统会被拒绝，除非使用 `--skip-os-check`。需要能访问互联网或镜像源以获取软件包和镜像。 |
| 引导服务器 | 任何装有 Docker Engine 和 Compose v2 的 Linux（脚本会在 Ubuntu 和 Debian 上自动安装） | 2 vCPU、2 GB 内存。所有节点都要能通过 TCP 8443 访问它。临时使用。 |
| 部署位置 | VMware、Proxmox、Hyper-V、KVM、物理机或任何云 | 不依赖任何云服务：没有托管负载均衡器，没有虚拟 IP，没有云对象存储。agent 的列表中包含所有 manager；转发器地址写在设备上。 |
| 对象存储 | 默认使用 SeaweedFS（会安装，S3 接口，带 Object Lock）；也可使用你已有的任何 S3；或用 NFS 路径存放快照 | NFS 快照可以使用，但**无法防删除**：安装器会发出警告，因为在节点上拿到 root 的勒索软件可以删除它们。 |

## 快速开始

### 1. 启动引导服务器（Docker，一条命令）

```bash
git clone https://github.com/HadesNull123/build-open-siem.git
cd build-open-siem
sudo ./install-bootstrap.sh --preset small --package minimal     # --url https://10.0.0.5:8443, --no-wizard, --plan my-plan.json
```

如果缺少 Docker 和 Compose v2，脚本会先安装它们，然后加固引导主机（询问 `[Y/n]`，默认是），构建镜像，初始化集群，启动容器并解锁。它只显示**一次**：

- **Web 控制台**地址（`https://<bootstrap>:8443/login`），以及随机生成的 **admin** 用户名和密码，外加一个只读的 **viewer** 账户；
- 在节点上输入的**安装密码**（默认 72 小时后过期）；
- **保险库口令（vault passphrase）**：请保存在密码管理器中。重启后（`sudo ./install-bootstrap.sh --unlock`）和交接时都需要它。

服务器只保存这些密码的哈希值，初始化容器以 `--rm` 启动，所以这些值不会留在 Docker 日志里。丢失了？运行 `docker exec -it siem-bootstrap siemctl reset-password admin|viewer|install`。

<details>
<summary>不使用 Docker（Python venv + systemd）</summary>

```bash
sudo ./server/setup-bootstrap.sh          # creates /opt/build-open-siem venv + siemctl
sudo siemctl init --preset small --package minimal --wizard
sudo siemctl serve                        # asks for the vault passphrase; nothing is decrypted without it
```

</details>

### 2. 在向导中完成规划

打开控制台，进入 **Setup wizard**：逐个锁定各阶段，然后点击 **Apply**。规划应用之前，节点无法注册。命令行中的等价操作：

```bash
docker exec -it siem-bootstrap siemctl design show
docker exec -it siem-bootstrap siemctl design package full          # or minimal / custom
docker exec -it siem-bootstrap siemctl design counts wazuh-server=2,kafka=3
docker exec -it siem-bootstrap siemctl design lock core              # then queue, ha, modules
docker exec -it siem-bootstrap siemctl design apply
```

### 3. 安装节点

在控制台的 **Install nodes** 中操作（通过 SSH，或下载脚本），或在每台机器上运行：

```bash
curl -fsS -k --pinnedpubkey 'sha256//<pin shown in the console>' https://<bootstrap>:8443/install.sh -o /tmp/siem-install.sh
sudo bash /tmp/siem-install.sh
```

`-k` 只是在第一次下载时跳过 CA 名称检查；`--pinnedpubkey` 仍会拒绝公钥不匹配的任何服务器，随后脚本会先用 SHA-256 校验 CA，再做其他事情。

### 4. 观察、验证、交接、删除

在 **Overview** 和 **Topology map** 中查看进度。集群变为 `COMPLETE` 后，打开 **Decommission**：下载交接包，把密钥复制到 OpenBao，然后擦除。最后运行 `sudo ./install-bootstrap.sh --uninstall` 删除容器、卷和镜像。

## 安装向导

向导强制规定顺序，这样在生成后续每个工具的配置时，所需信息都已确定；同时每个阶段内部保持灵活：

| 阶段 | 你要决定什么 | 何时可以锁定 |
|---|---|---|
| 1. **Wazuh 核心** | Indexer、manager、dashboard；或者"我已经有 Wazuh" | 数量有效（1 个或至少 3 个 indexer，至少 1 个 manager 和 1 个 dashboard） |
| 2. **日志队列与归档** | Kafka broker、Vector 转发器、SeaweedFS 节点；或者你已有的 Kafka 和 S3 | Kafka 有 1 个（实验）或 3 个及以上 broker；归档有存放位置 |
| 3. **高可用** | 剩下的每个单点故障：在前面的阶段增加一台机器，或明确接受它 | 每一个都已解决或已接受 |
| 4. **模块** | 套餐（Minimal、Full、Custom）、每个工具的数量、主机端工具（agent、Sysmon、ClamAV/YARA、GLPI agent、云模块） | 必需的工具都已存在（会自动替你添加） |

- 各阶段按顺序锁定。**解锁一个阶段会解锁其后的所有阶段**，因为它们依赖于它。
- **预设**（`lab`、`small`、`medium`、`large`）只负责预填数量。任何数量都可以修改，估算会随之更新。
- **依赖关系**会自动解决：选择 Shuffle、IRIS 或 MISP 会带上它们需要的组件；控制台会说明每个工具为何被加入。配合使用效果更好的工具只会被建议，不会被强制。
- 点击 **Apply** 时才写入规划。在此之前，任何节点都无法注册。

## 套餐：Minimal、Full、Custom

`siemctl tools --package minimal`（或 `full`）以及 **Tools** 页面会按类别列出每个工具，以及当前规划如何处理它。

**Minimal：最小的完整 SIEM。** 每条日志都会被收集、排队、分析、存储、以一次写入方式归档，SIEM 本身也受到监控。

| 类别 | 工具 | 为什么在 Minimal 中 |
|---|---|---|
| 核心 SIEM | Wazuh indexer（OpenSearch） | 存储告警和事件；没有它就什么都搜不到 |
| 核心 SIEM | Wazuh manager | 检测引擎：解码器、规则、agent 注册 |
| 核心 SIEM | Wazuh dashboard | 分析人员工作的控制台 |
| 日志管道与队列 | Apache Kafka | 保留每条日志 7 天，因此突发流量或 manager 宕机都不会丢数据 |
| 日志管道与队列 | Vector 转发器 | 接收 syslog 和 HTTP 日志并写入队列 |
| 日志管道与队列 | SeaweedFS 对象存储 | 保存原始日志归档（Object Lock）和用于恢复的 indexer 快照 |
| SIEM 自身监控 | Prometheus + Grafana | 当队列积压、某个日志源沉默、磁盘写满或节点宕机时发出告警 |
| 在你的主机上 | Wazuh agent | 在每台主机上提供文件完整性、配置检查、资产清单和主动响应 |

**Full：每个类别的全部工具**：网络传感器（Suricata + Zeek）、DNS RPZ、邮件安全、终端与 DFIR（Velociraptor、Sysmon、ClamAV + YARA）、威胁情报（MISP）、SOAR 与案件管理（Shuffle、DFIR-IRIS）、漏洞与应用安全（Greenbone、Prowler、Harbor、Dependency-Track、Semgrep、ZAP、Nuclei、DefectDojo）、身份与密钥（Keycloak、OpenBao、Warpgate、Vaultwarden）、欺骗防御（OpenCanary、Canarytokens）、紫队（Caldera、ATT&CK Navigator、Atomic Red Team、GoPhish）、资产与 GRC（GLPI、NetBox、CISO Assistant、Oxidized）、Kubernetes 安全（Falco、Kyverno、Trivy Operator、Kubescape、Velero）。

**Custom**：从 Minimal 开始，增删任何工具。需要集群之外条件的工具（镜像交换机端口、邮件服务器、Kubernetes 集群、云账号）会明确说明。

各套餐的资源估算（来自 `siemctl design show`；重型角色各自占用一台虚拟机，队列角色在 lab 和 small 中共享虚拟机，轻量工具打包放在 8 vCPU / 16 GB 的虚拟机上且端口不冲突）：

| 规模 | Minimal：虚拟机、vCPU、内存、磁盘 | Full：虚拟机、vCPU、内存、磁盘 | 典型规模 |
|---|---|---|---|
| `lab` | 4 台虚拟机，10 vCPU，26 GB，0.6 TB | 14 台虚拟机，62 vCPU，128 GB，2 TB | 试用 |
| `small` | 8 台虚拟机，36 vCPU，108 GB，5.5 TB | 20 台虚拟机，90 vCPU，212 GB，6.9 TB | 约 100 台虚拟机，约 25 GB/天 |
| `medium` | 16 台虚拟机，86 vCPU，276 GB，13 TB | 32 台虚拟机，148 vCPU，394 GB，14.7 TB | 约 500 台虚拟机，约 100 GB/天 |
| `large` | 29 台虚拟机，168 vCPU，888 GB，36 TB | 52 台虚拟机，250 vCPU，1 TB，38 TB | 约 2,000 台虚拟机，约 300 GB/天 |

磁盘包括 indexer 中 90 天的热数据、Kafka 中 7 天的数据，以及 SeaweedFS 中的原始归档。

## 已有部分组件（棕地部署）

向导会对每个组件询问**"已经有了吗？"**。如果有，就不安装该角色；你提供它的地址和凭据，点击 **Check connection**，控制台会显示**需要在你那边应用的设置**。密钥会进入加密保险库（绝不会写入规划或报告），并交给需要它们的节点。

| 组件 | 阶段 | 检查内容 | 为你生成的设置 |
|---|---|---|---|
| Wazuh（indexer、manager、dashboard） | core | 1514/1515 可达，API 登录与版本，indexer 可达，证书由你的 CA 验证 | 在你的 manager 上安装队列消费者（`--role wazuh-queue-consumer`）、防火墙端口、agent 注册位置 |
| Kafka（基于 TLS 的 SASL/SCRAM） | queue | 通过 TLS 访问每个 broker，证书由你的 CA 验证 | 创建 topic 的命令（12 个分区、RF 3、min ISR 2）、SCRAM 用户、指定转发器和 manager 的 ACL |
| S3 对象存储（MinIO、SeaweedFS、Ceph RGW、云 S3） | queue | 归档 bucket 启用了 Object Lock，快照 bucket 可达，密钥可用 | bucket 和锁定设置 |
| Prometheus（+ Grafana） | modules | Ready 端点、Grafana 健康状态 | 每个新节点的抓取任务和目标 |
| MISP、DFIR-IRIS、Shuffle、Keycloak、OpenBao | modules | 使用密钥访问 API、ping、webhook 主机、realm 发现、健康状态和 token | 需要在你那边创建的内容（用户、客户端、挂载点） |

你已有的工具在拓扑图上以紫色显示。示例：你已经在运行 Wazuh 和 Prometheus。对两者都回答"是"，只安装队列、转发器和你需要的模块，在你的 manager 上运行 `--role wazuh-queue-consumer`，并把抓取任务粘贴到你的 Prometheus 中。

## 安装节点

有三种方式，最终都走同样的注册、发现和验证流程：

| 方式 | 适用场景 |
|---|---|
| **通过 SSH 远程安装**（控制台或 `siemctl remote`） | 你能从引导服务器通过 SSH 访问这些机器 |
| **导出的脚本**（按单个工具、按组或全合一） | 有变更管控的环境；由你自己运行脚本 |
| **在节点上运行 `curl`** | 零散机器、实验环境 |

每次安装、批量安装、重新运行或卸载都需要确认（控制台中是对话框；`siemctl` 中是 `y/N`，或使用 `--yes`）。

### 通过 SSH 远程安装

- **仅限 admin。** 为每台机器填写 IP、端口、用户、密码或私钥（含口令）、sudo 密码（若为 NOPASSWD 则留空）以及角色。
- **主机密钥**：先获取并以 SHA-256 指纹显示；你确认它（首次使用时信任），或传入你通过其他渠道核实过的指纹（`--trust SHA256:...`）。密钥发生变化会被拒绝。
- **凭据只存在于内存中**，仅在该机器的任务期间有效，绝不会写入数据库、日志或目标机器，任务结束即丢弃。重新运行时会再次询问。
- 在目标机器上：安装器和一个**一次性安装密码**（只对这台机器有效）通过 SFTP 上传到权限为 `0700` 的临时目录，用 `sudo` 运行后删除。不留下任何东西：没有密钥、没有账户、没有 sudoers 条目。
- **批量安装**带并发上限，连接**重试**（3 次），每台机器的实时日志，以及从最后完成的步骤**续装**失败的机器。
- 每个操作都记入审计日志（谁、哪台机器、哪些角色、结果）；日志中的敏感信息会被脱敏。

```bash
siemctl remote install --host 10.0.0.21 --user ubuntu --roles wazuh-indexer --key ~/.ssh/id_ed25519 --key-passphrase
siemctl remote install --file machines.txt --concurrency 4 --firewall yes --admin-cidr 10.10.0.0/24
#   machines.txt lines: host[:port] user role1,role2 [key=/path]
siemctl remote jobs
siemctl remote log <job-id>
```

### 导出的脚本

在 **Install nodes -> Export scripts** 中或用 `siemctl export-scripts` 导出。每个脚本开头都写明它所安装的每个工具的名称、用途和类别，让运行它的人知道它会做什么。

| 模式 | 结果 |
|---|---|
| `single` | 每个选中的工具一个独立脚本，打包成 `.tar.gz` |
| `combined` | 一个脚本，在一台机器上安装选定的一组工具（端口冲突时会被拒绝） |
| `all` | 一个包含完整角色菜单的全合一脚本 |
| `--group` | 预定义系统：`wazuh-all-in-one`、`identity-access`、`soar-ir`、`network-sensor`、`threat-intel`、`cloud-posture`、`kubernetes-security`、`asset-grc`、`devsecops`、`vuln-management`、`email-security`、`purple-team`、`monitoring` |

```bash
siemctl export-scripts --mode combined --roles kafka,log-pipeline --harden yes --firewall yes --admin-cidr 10.10.0.0/24 --out-dir ./scripts
siemctl export-scripts --mode single --group wazuh-all-in-one --out-dir ./scripts
siemctl export-scripts --mode single --roles openbao --versions latest --out-dir ./scripts
```

常用的节点参数：`--list`、`--role a,b`、`--harden/--no-harden`、`--cis-level 1|2`、`--firewall/--no-firewall`、`--admin-cidr`、`--ssh-key-only`、`--deploy-mode auto|native|docker`、`--ship-logs yes|no`、`--forwarder auto|vector-N|direct`、`--versions pinned|latest`、`--sources a,b`、`--force`、`--no-wait`、`--skip-os-check`、`--verbose`。

**重新运行与升级**：在已安装的节点上再次运行安装器是安全的：它会用安装密码重新注册，跳过所有已完成的步骤，服务保持运行。要把新版本应用到已安装的节点，请加 `--force` 重新运行，它会用新脚本重做每一步（例如 0.2.1 会把 manager 从每天一个 spool 文件改为单个文件，并先把旧文件处理完）。旧版本的引导服务器数据目录可以直接被新服务器打开。

**版本模式**：`pinned`（默认）安装 [`node/versions.env`](node/versions.env) 中本版本测试过的版本。`latest` 在安装时安装每个组件最新的稳定版（绝不安装预发布版）；它未经测试，控制台会发出警告，报告中会列出实际使用的版本。Wazuh 保持在 4.14 分支。

### 主机防火墙（可选）

安装时询问，**默认关闭**（`[y/N]`，`--firewall`）。它是一张独立的 nftables 表（`inet siem_fw`），与 UFW 和 Docker 的规则并存，根据拓扑生成：

| 端口类别 | 允许来源 |
|---|---|
| 集群端口（indexer、Kafka、OpenBao、S3、指标、Wazuh 集群） | 仅集群内的机器 |
| 接入端口（agent 1514/1515、syslog 6514/5514、HTTP 8088、DNS、蜜罐） | 日志源网络（`trusted_cidr`）和集群 |
| 管理端口（Web 界面、SSH） | 用 `--admin-cidr` 指定的管理网络，以及集群 |

它**不会切断你的 SSH 会话**：已建立的连接始终被接受，正在使用的 SSH 端口始终允许来自管理网络的访问，规则在加载前会先检查，并且有一个回滚计时器（`SIEM_FW_ROLLBACK_SECS`，默认 180 秒），除非引导服务器仍能访问该节点，否则会自动移除规则。Docker 发布的端口按其原始目标端口过滤，因此 Docker 能继续正常工作。规则在开机时恢复（`siem-firewall.service`）；`siem-firewall-off` 可移除它们。另有一项健康检查会报告规划之外的任何监听端口。

## 日志管道：一切都经过队列

```
log sources ──TLS──> Vector forwarders ──mTLS──> Kafka siem-logs ──mTLS──> queue consumer ──> spool pacer ──> spool file ──> logcollector ──> analysisd ──> indexer
 (syslog 6514/5514,     (disk buffer,               (RF 3, min ISR 2,          (Vector on each    (fixed lines/s,  (one file,     (queue
  HTTP 8088, rsyslog     backup forwarder           12 partitions, 7 days,      manager, 1 GB      stops reading    emptied once   220,000)
  on every node)         per source)                ACLs per client)            disk buffer)       when full)       fully read)
```

- **所有可以走队列的日志源都走队列**，在每个规模中都是如此，包括 `lab`。每个 Wazuh manager 上的 Vector 消费者（消费组 `siem-managers`）读取该 topic，并把日志行交给 `siem-spool-pacer`。它是 manager spool 文件的唯一写入者，每秒最多追加 `manager_max_eps` 行（默认 4,500）。Wazuh 的 logcollector 按顺序读取该文件。当日志到达得更快时，pacer 停止读取，Vector 的 1 GB 磁盘缓冲被填满，Vector 停止消费，于是积压的日志留在 Kafka 中等待，而不是被 Wazuh 丢弃。logcollector 读完整个文件后（超过 `spool_rotate_mb`，即 1 GB 时），pacer 会清空该文件。当有 3 个或更多 manager 时，主节点（`wazuh-1`）不参与消费，以便专门处理 API、agent 注册和云模块。
- **每个日志源都有一个备用转发器**：节点上的 rsyslog 会切换到下一个转发器，并保留磁盘队列；设备会配置两个转发器地址。不需要虚拟 IP。
- **告警**：队列延迟超过 `queue_lag_alert_events`（默认 1,000,000）、某个日志源沉默过久、转发器或消费者宕机、磁盘将满、manager 出现分析丢弃。
- **归档**：转发器还会把每条原始事件写入 SeaweedFS（或你的 S3）中启用 **Object Lock** 的 bucket（`archive_lock_days`，默认 90，一次写入）。indexer 每天向一个启用版本控制的 bucket 做快照。

**无法**经过队列的流程及原因：

| 流程 | 路径 | 为什么不走队列 | 改由什么保护 |
|---|---|---|---|
| Wazuh agent：文件完整性、配置评估（SCA）、资产清单、主动响应、注册 | Agent -> managers（1514/1515） | 这是 agent 与 manager 之间的 Wazuh 自有协议；它们是状态同步和命令，不是日志行 | agent 的本地队列（50,000 个事件）、包含所有 manager 的列表、Wazuh 的加密 |
| 云模块（AWS、Azure、GCP、Microsoft 365、MS Graph、GitHub） | 由 `wazuh-1` 上的模块拉取 | manager 按自己的节奏从云 API 拉取；云端本身已存储这些日志（S3、Pub/Sub、Log Analytics） | 云端自身的保留策略；模块从上次的位置继续 |

主机上的日志行（syslog、应用日志、Suricata、Zeek、ClamAV/YARA、OpenCanary……）由 rsyslog 经转发器和队列发送，而不是由 agent 发送，因此不会重复发送。

## 容量与规模

在沙箱中测得（官方 Wazuh 4.14.12 镜像、Kafka 4.4.0、Vector 0.51.1，整个测试环境共享 4 vCPU；每个事件都是一条会触发告警的 sshd 日志，属于最重的情况）。来源：`tests/pipeline-rig.sh`、`tests/pipeline-load-test.sh`。

| 发送速率，30 秒 | 送达 | 发送结束后的排空时间 | Wazuh 丢弃 |
|---|---|---|---|
| 1,000 事件/秒 | 30,000 / 30,000 | 约 10 秒 | 0 |
| 3,000 事件/秒 | 90,000 / 90,000 | 约 10 秒 | 0 |
| 6,000 事件/秒 | 180,000 / 180,000 | 约 11 秒 | 0 |
| 9,000 事件/秒（每个 manager 上限 3,000） | 270,000 / 270,000 | 12 秒 | 0 |

三个发现决定了默认值：

- **当输入速度超过分析速度时，Wazuh 会悄悄丢弃事件。** 当每个 manager 的上限设得过高（两个共享 4 vCPU 的 manager 各 5,000 事件/秒）时，9,000 事件/秒及以上的发送速率使 analysisd 丢弃了约 20 % 的事件，而 Kafka 却没有显示任何延迟。一台独占 4 vCPU 的 manager 大约能分析 6,500 事件/秒（此前测得）；默认上限 **每个 manager 4,500 事件/秒** 约为其 70 %。如果 manager 配置过小，健康检查 "analysis engine drops under 0.1 %" 会变红。
- **logcollector 本身没有速率限制。** `logcollector.max_lines` 并不是速率限制：spool 中积压的 300,000 行以约 7,400 行/秒的速度被读取，analysisd 丢弃了约三分之一。从 0.2.1 起，上限由 `siem-spool-pacer` 在 spool 之前执行：它每秒最多写入 `manager_max_eps` 行，超前时停止从 Vector 读取，于是积压留在 Kafka 中等待。同样 300,000 行的突发流量现在能完整送达。
- **logcollector 的默认队列（1,024 行）会丢行**，在每秒几千个事件时就会发生；而在 logcollector 启动之后才创建的 spool 文件，会从 logcollector 第一次看到它时的位置开始读取（最多晚 64 秒）。安装器设置 `logcollector.queue_size=220000` 和 `only-future-events no`，在 logcollector 启动前创建 spool 文件，并检查丢弃计数。

故障测试（同一测试环境）：

| 测试 | 结果 |
|---|---|
| 在排空 60,000 个事件时，让一个 manager 及其消费者停止 60 秒 | 60,000 / 60,000 送达，重启后 4 秒内处理完剩余部分；0 丢弃 |
| 发送 60,000 个事件时杀掉一个 Kafka broker | 在该 broker 仍处于宕机状态下 60,000 / 60,000 送达（RF 3 中 min ISR 2）；broker 重新加入了同步副本 |
| 转发器在接收时被杀掉 | 它已接收的每个事件都已送达（磁盘缓冲 + 确认机制）；测试发送端没有故障切换，真实节点会切换到备用转发器 |
| 在 6514 和 Kafka 上，没有证书或使用其他 CA 证书的客户端 | 全部被拒绝；没有任何数据到达 manager（7/7 项检查） |

0.2.1 的稳定性测试（同一测试环境，至少一次送达，按唯一事件 ID 计数）：

| 测试 | 结果 |
|---|---|
| 以 3,000 事件/秒持续运行 30 分钟（540 万个事件） | Wazuh 0 丢弃，没有容器重启，内存平稳（manager 约 940 MiB，消费者约 60 MiB，转发器约 45 MiB，Kafka broker 在其 512 MiB 堆以内）；发现了 spool 启动时的丢失问题，已在 0.2.1 中修复 |
| 启用 pacer 后以 3,000 事件/秒持续运行 10 分钟（180 万个事件） | 1,800,000 / 1,800,000，0 丢弃，发送结束 6 秒后排空，没有容器重启 |
| 一次性突发 300,000 个事件 | 300,000 / 300,000，0 丢弃，66 秒完成（0.2.1 之前：约三分之一被丢弃） |
| 在排空 100,000 个事件时，强制杀掉（SIGKILL）一个 manager 及其消费者 60 秒 | 100,000 / 100,000，重启后 13 秒内处理完剩余部分；383 行被重复送达 |
| 在排空 100,000 个事件时重启所有容器 | 100,000 / 100,000，剩余部分 5 秒内完成；更早的一次运行丢失了 733 个 Wazuh 在停止时正在处理的事件 |
| 全新的 Docker 引导服务器，分阶段向导，Minimal 和 Full 套餐 | 两者都成功应用（8 台机器 / 36 vCPU 和 20 台机器 / 90 vCPU）；重启后服务器处于锁定状态，等待输入口令 |
| 从 0.1.x（13f75aa）升级引导服务器数据目录 | 12 / 12 项检查 |
| 在已安装的节点上再次运行安装器（导出的脚本，容器） | 两次重新运行都以 0 退出，跳过已完成的步骤（30 和 8 步），Kafka 保持运行，集群仍为 COMPLETE；数据库和服务器日志中没有安装密码或保险库口令 |

规划参考（每个事件平均 300 字节，峰值约为平均值的 3 倍）：

| 预设 | 每日数据量 | 平均速率 | Manager | 结论 |
|---|---|---|---|---|
| `small` | 约 25 GB | 约 1,000/秒 | 1 x 4,500/秒 | 足够，包括峰值 |
| `medium` | 约 100 GB | 约 3,900/秒 | 2 x 4,500/秒 | 足够；长时间峰值在 Kafka 中等待 |
| `large` | 约 300 GB | 约 11,600/秒 | **6** x 4,500/秒（27,000/秒） | 平均值有余量；持续峰值在 Kafka 中等待（7 天） |

注意：manager 的消费者已从 Kafka 取出的日志行，如果 manager 停止，会在其 Vector 磁盘缓冲（最多 1 GB）和 spool 中等待，在它恢复后送达。如果某个 manager 的磁盘永久丢失，这些日志行也会丢失；在集群没有积压时，这只是几秒钟的流量。仅 pacer 进程崩溃时，可能丢失正在传给它的数据（几十 KB 的 socket 缓冲）。Wazuh 重启时可能丢失 analysisd 当时正在处理的事件。S3 中的原始归档保存着每个事件的副本。

| 预设 | Indexer | Manager | Dashboard | Kafka | 转发器 | 对象存储 | 传感器 | 蜜罐 |
|---|---|---|---|---|---|---|---|---|
| `lab` | 1 | 1 | 1 | 1 | 1 | - | - | - |
| `small` | 3 | 1 | 1 | 3 | 2 | 3 | 1 | 3 |
| `medium` | 5 | 2 | 1 | 3 | 2 | 3 | 2 | 5 |
| `large` | 9 | 6 | 2 | 5 | 4 | 3 | 4 | 8 |

`small` 只保留一个 Wazuh manager 以节省一台虚拟机；高可用阶段会把它列为单点故障，因此你要么增加第二个 manager，要么接受它。所有数量都可以在向导中修改。

## 组件与角色

角色按类别分组，与控制台和导出的脚本一致。只要端口不冲突，多个角色可以共用一台机器（服务器会拒绝冲突的组合）。

| 类别 | 角色 | 安装内容 | 主要端口 |
|---|---|---|---|
| 核心 SIEM | `wazuh-indexer`、`wazuh-server`、`wazuh-dashboard` | 通过官方安装助手部署的 Wazuh 4.14 集群 | 9200, 1514/1515/55000, 443 |
| 核心 SIEM | `wazuh-agent`（每台主机） | 带 manager 列表和集群 CA 的 Wazuh agent | - |
| 核心 SIEM | `wazuh-queue-consumer` | 单独的队列消费者，用于你已在运行的 manager | 9598 |
| 日志管道与队列 | `kafka` | Apache Kafka 4.4 KRaft，双向 TLS，ACL，topic `siem-logs` | 9092, 9093 |
| 日志管道与队列 | `log-pipeline` | Vector 转发器（syslog TLS 6514、syslog 5514、HTTP 8088、磁盘缓冲、S3 归档） | 6514, 5514, 8088 |
| 日志管道与队列 | `object-store` | SeaweedFS（S3 API、Object Lock），3 节点复制 | 8333, 9333, 8380, 8388 |
| 日志管道与队列 | `log-shipper`（自动） | 通过 TLS 发送到转发器的 rsyslog，带备用转发器和磁盘队列 | - |
| 云日志源 | `cloud-logs` | `wazuh-1` 上的 Wazuh 模块：AWS、Azure、GCP、Microsoft 365、MS Graph、GitHub | - |
| SIEM 自身监控 | `monitoring` | Prometheus（仅回环地址）+ Grafana（HTTPS、Keycloak SSO），针对队列和沉默日志源的告警规则 | 3000 |
| 网络传感器与 DNS | `sensor`、`dns-rpz`、`mail-security` | Suricata + Zeek；带 RPZ 的 Unbound；Rspamd + ClamAV + parsedmarc | -, 53, 11332-11334 |
| 终端与 DFIR | `velociraptor`、`sysmon-linux`、`malware-scan` | Velociraptor 服务器和客户端；Sysmon for Linux；ClamAV + YARA | 8000, 8889 |
| 威胁情报 | `misp` | MISP（官方 misp-docker），向 Wazuh 提供 IOC | 443 |
| SOAR 与案件管理 | `shuffle`、`dfir-iris` | Shuffle SOAR；带 Wazuh 用 API 密钥的 DFIR-IRIS | 3443, 443 |
| 漏洞、态势与应用安全 | `greenbone`、`prowler`、`harbor`、`dependency-track`、`appsec-tools`、`defectdojo` | OpenVAS；云和 Kubernetes 的 CIS 检查；带 Trivy 的镜像仓库；SBOM；Semgrep、ZAP、Nuclei；漏洞发现管理 | 9392 (local), 8445, 8081, 8446 |
| 身份、访问与密钥 | `keycloak`、`openbao`、`warpgate`、`vaultwarden` | 带 MFA 的 SSO；密钥管理（Raft）；带录像的特权访问；团队密码库 | 8443, 8200, 8888/2222, 8447 |
| 欺骗防御 | `opencanary`、`canarytokens` | 蜜罐服务；自托管的 canary token | 21, 23, 80, 3306 |
| 演练与紫队 | `purple-team`、`gophish` | Caldera、ATT&CK Navigator、Atomic Red Team；GoPhish | 8890, 4200, 8091 |
| 资产、配置与 GRC | `glpi`、`glpi-agent`、`netbox`、`ciso-assistant`、`oxidized` | 资产与清单；IPAM；GRC；网络配置备份 | 8090, 8085, 8899 |
| Kubernetes 安全 | `k8s` | 在你已有的集群上部署 Falco + Falcosidekick、Kyverno、Trivy Operator、Kubescape、Tetragon（可选）、Velero、Wazuh agent DaemonSet | - |
| 始终安装 | `common`、`hardening`、`hardening-post`、`firewall` | 时间同步、node_exporter、CIS 加固、权限收紧、可选 nftables | 9100 |

`siemctl tools` 会打印这份列表，并为每个工具附一行说明。

## 使用的开源软件

除特别注明外，每个组件在撰写本文时（2026 年 12 月）都是开源且活跃维护的。许可证以上游项目为准；Build Open SIEM 只负责下载和配置它们。其中一些是 AGPL 或 GPL：请根据你的使用方式核对其条款。

| 项目 | 在这里的用途 | 许可证 | 上游 |
|---|---|---|---|
| Wazuh (manager, indexer, dashboard, agent) | SIEM/XDR 核心 | GPLv2 / Apache-2.0 (indexer) | https://github.com/wazuh/wazuh |
| OpenSearch Anomaly Detection | 机器学习异常检测（可选） | Apache-2.0 | https://github.com/opensearch-project/anomaly-detection |
| Apache Kafka | Wazuh 前面的日志队列 | Apache-2.0 | https://kafka.apache.org |
| Vector | 转发器和队列消费者 | MPL-2.0 | https://github.com/vectordotdev/vector |
| SeaweedFS | 带 Object Lock 的 S3 对象存储 | Apache-2.0 | https://github.com/seaweedfs/seaweedfs |
| rsyslog | 从节点发送日志 | GPLv3 / ASL 2.0 | https://www.rsyslog.com |
| nftables | 可选的主机防火墙 | GPLv2 | https://netfilter.org/projects/nftables/ |
| Suricata, Zeek | 网络 IDS 和协议日志 | GPLv2, BSD-3 | https://suricata.io, https://zeek.org |
| Falco, Kyverno, Trivy Operator, Kubescape, Tetragon, Velero, Helm | Kubernetes 安全与备份 | Apache-2.0 | https://falco.org 及各项目 |
| Prowler, Greenbone Community Edition | 云态势、网络漏洞扫描 | Apache-2.0, AGPL-3.0 / GPLv2 | https://github.com/prowler-cloud/prowler, https://greenbone.github.io/docs/ |
| MISP, Shuffle, DFIR-IRIS, Velociraptor | 威胁情报、SOAR、案件、DFIR | AGPL-3.0, AGPL-3.0, LGPL-3.0, AGPL-3.0 | https://www.misp-project.org, https://shuffler.io, https://dfir-iris.org, https://docs.velociraptor.app |
| Keycloak, OpenBao, Warpgate, Vaultwarden | SSO、密钥、特权访问、团队密码库 | Apache-2.0, MPL-2.0, Apache-2.0, AGPL-3.0 | https://www.keycloak.org, https://openbao.org, https://github.com/warp-tech/warpgate, https://github.com/dani-garcia/vaultwarden |
| OpenCanary, Canarytokens | 欺骗防御 | BSD-3, GPL-3.0 | https://github.com/thinkst |
| Prometheus, node_exporter, Grafana | SIEM 自身监控 | Apache-2.0, AGPL-3.0 | https://prometheus.io, https://grafana.com/oss/grafana/ |
| GLPI, NetBox, CISO Assistant, Oxidized | 资产、IPAM、GRC、配置备份 | GPLv3, Apache-2.0, AGPL-3.0, Apache-2.0 | https://glpi-project.org 及各项目 |
| Unbound, Sysmon for Linux, ClamAV, YARA, Rspamd, parsedmarc | DNS RPZ、主机遥测、恶意软件、邮件 | BSD-3, MIT (EULA), GPLv2, BSD-3, Apache-2.0, Apache-2.0 | 各项目 |
| Harbor, Dependency-Track, Syft, Semgrep CE, OWASP ZAP, Nuclei, DefectDojo | 供应链与应用安全 | Apache-2.0, Apache-2.0, Apache-2.0, LGPL-2.1, Apache-2.0, MIT, BSD-3 | 各项目 |
| MITRE Caldera, ATT&CK Navigator, Atomic Red Team, GoPhish | 紫队（GoPhish：**最后一次发布在 2022 年，维护很少**） | Apache-2.0, Apache-2.0, MIT, MIT | 各项目 |
| Lynis, UFW, auditd, fail2ban, AppArmor, unattended-upgrades | 操作系统加固与审计 | GPL 系列 | 发行版软件仓库 |
| Docker Engine + Compose | 容器化角色的运行时 | Apache-2.0 | https://docs.docker.com/engine/ |
| FastAPI, Uvicorn, cryptography, paramiko, SQLite | 引导服务器 | MIT / BSD / Apache-2.0 / LGPL / public domain | https://fastapi.tiangolo.com |
| Next.js, React, Tailwind CSS, shadcn/ui, lucide | Web 控制台 | MIT | https://nextjs.org, https://ui.shadcn.com |

刻意**不**使用的：HashiCorp Vault（自 2023 年起改为 BSL，由 OpenBao 替代）、MinIO 社区版（自 2025 年底进入维护模式，由 SeaweedFS 替代）、Teleport v16+（较大公司需商业许可，由 Warpgate 替代）、Bitnami 镜像（免费镜像已于 2025 年撤下）、TheHive 5（不再开源）。

## 安全模型

| 关注点 | Build Open SIEM 的做法 |
|---|---|
| 首次使用时的信任 | 获取 `install.sh` 时**固定**引导服务器的 TLS **公钥**；随后用脚本中内嵌的 SHA-256 校验内部 CA。 |
| 谁可以安装 | **安装密码**（约 124 位）只以 PBKDF2 哈希形式保存，带有效期（默认 72 小时），多次失败后锁定。远程安装使用**每台机器一个的一次性密码**，只保存在内存中。 |
| 节点身份 | 每个节点注册后获得自己的随机 token（以 SHA-256 保存）；节点完成安装时该 token 被**吊销**。 |
| 引导服务器上的静态密钥 | 每个密钥都用 **AES-256-GCM 加密**，密钥由**从不写入磁盘的保险库口令**通过 scrypt 派生。CA 私钥和 TLS 私钥以加密的 PKCS#8 保存。远程安装用的 SSH 凭据从不保存。 |
| 日志与数据库 | 事件消息在保存前会被**脱敏**；测试会检查数据库和日志中不出现任何密码。 |
| 密钥分发 | 节点只能读取自身角色的密钥，以及为集成而共享的一份简短明确的列表。节点在 `/etc/siem-installer/secrets/` 中保存一份仅 root 可读的副本。 |
| Web 控制台 | TLS、登录页、admin 和只读 viewer，使用**随机用户名和密码**；会话保存在服务器内存中（`HttpOnly`、`Secure`、`SameSite=Strict`、8 小时）；每次修改都使用 **CSRF 双重提交 token**；Content-Security-Policy、`X-Frame-Options: SAMEORIGIN`，没有第三方脚本或字体。Next.js 服务器只监听 127.0.0.1；FastAPI 是唯一入口，对未登录访客只提供登录页。 |
| 引导服务器容器 | 非特权用户，只读根文件系统，无 capabilities，`no-new-privileges`。启动时处于**锁定**状态：保险库口令通过 `siemctl unlock` 经由一个只读一次即删除的 tmpfs 文件传入。 |
| 内部流量 | 使用内部 CA 签发的证书：Kafka mTLS 与按客户端的 ACL、转发器（6514 要求客户端证书）、消费者、OpenBao、Keycloak、Grafana、SeaweedFS。 |
| Agent 注册 | manager 在 1515 端口出示内部 CA 签发的证书，并要求注册密码；agent 在发送密码前先验证该证书。已在擦除引导服务器后测试：正确的 CA 和密码可以注册，错误的密码或其他 CA 会被拒绝。 |
| 安装完成后 | 节点保存一份清单并丢弃自己的 token。没有任何服务配置引用引导服务器。下线流程交接密钥并擦除服务器。 |
| 节点上的最小权限 | 服务以专用系统用户运行；`hardening-post` 把配置和密钥设为 `0600/0640`，并报告规划之外的监听端口。在镜像允许时，容器以 `no-new-privileges` 运行并去掉 capabilities。 |

## 操作系统加固（CIS）

在每个节点和引导主机上默认开启（`[Y/n]`；用 `--no-harden` 跳过）。`hardening` 角色在任何组件**之前**运行，`hardening-post` 在**之后**运行。控制项遵循 CIS Ubuntu Linux Benchmark 的各章节（记录在 `/var/lib/siem-installer/hardening/controls.tsv`）。

| CIS 章节 | 控制项 |
|---|---|
| 1.1.1 | 禁用很少使用的文件系统模块（Level 2 时包括 usb-storage） |
| 1.2 | 自动安全更新 |
| 1.3 | 安装 AppArmor 并处于强制模式 |
| 1.5, 3.3 | 内核与网络 sysctl |
| 2.x | 移除不需要的服务和客户端 |
| 4.x | UFW 默认拒绝入站；始终允许 SSH；角色端口只对受信任的 CIDR 开放 |
| 5.1 | SSH：强加密算法、MaxAuthTries 4、空闲超时、登录横幅、禁用 X11、root 只能用密钥登录 |
| 5.4, 7.1 | 密码有效期、`umask 027`、账户文件权限 |
| 6.2, 6.3 | auditd 规则（Level 2 时不可变） |

**防止把自己锁在外面**：正在使用的 SSH 端口始终允许，重新加载前必须通过 `sshd -t`，只有在已存在密钥时才会用 `--ssh-key-only` 禁用密码登录。**Docker 配置**：CIS Docker Benchmark 条目，以及针对已发布端口的 `DOCKER-USER` 链。**撤销**：`/usr/local/sbin/siem-hardening-undo`。**评分**：加固前后的 Lynis 分数，显示在控制台和报告中。

**按模块的应用层加固**，例如：Prometheus 只监听回环地址并保留 30 天；Grafana 使用 HTTPS、安全 cookie 和 SSO；indexer 锁定内存；Kafka 按客户端设置 ACL 并全程 TLS；Vector 要求客户端证书；Keycloak 的重定向 URI 只允许 HTTPS；服务以各自的用户运行并使用严格的文件权限。

## 重启后仍能恢复的服务

- systemd 单元带有 `Restart=on-failure`、`RestartSec=5s`、启动次数限制保护，以及至少 65,536 的 `LimitNOFILE`；单元文件权限为 `0644`。
- Docker 配置了日志轮转和 `live-restore`；每个 Compose 服务都有一个 systemd 单元和 `restart: unless-stopped`。
- 防火墙规则在开机时重新加载。用 `--no-wait` 安装的节点会获得一个计时器（`siem-finish.timer`），在集群完成时为它们收尾。
- 已在 systemd 容器中测试：对服务执行 `kill -9` 和重启机器，都能让一切恢复（10/10 项检查）。

## 集成与端到端验证

只配置工具是不够的：系统会注入无害的合成测试事件，并在每条流程中跟踪它们。结果显示为 **verified**、**failed**、**pending** 或 **manual**（需要人工步骤）；只有当没有任何 failed 或 pending 时，集群才是 `COMPLETE`。

| 流程 | 验证方式 |
|---|---|
| 节点 -> 转发器 -> Kafka -> manager -> indexer | 在节点上记录一个唯一的 `SIEM-E2E-TEST` 随机值，它必须出现在 `alerts.json` 和 `wazuh-alerts-*` 中 |
| Wazuh -> DFIR-IRIS | 同一个随机值必须作为 IRIS 告警出现 |
| MISP -> Wazuh | 预置的 TEST-NET-2 IOC 必须出现在 CDB 列表中 |
| Falco -> Wazuh | 读取 `/etc/shadow` 的 pod 必须在 Wazuh 中触发 Falco 告警 |
| Suricata -> Wazuh | 对 testmynids.org 的请求必须触发 IDS 告警 |
| OpenCanary -> Wazuh | 用随机值用户名登录蜜罐会触发告警 |
| 节点 -> Kafka（mTLS） | 从另一个节点生产并读回一个随机值 |
| 归档 -> S3 | 归档 bucket 中的对象在保留期结束前无法删除 |
| Keycloak -> Grafana SSO、Velociraptor 客户端、node_exporter -> Prometheus | 发现正常，客户端已注册，每个目标都在线 |
| Shuffle 工作流、Wazuh dashboard 的 OIDC、Canarytokens 和 parsedmarc | 标记为 **manual**，并给出具体的后续步骤 |

## 拓扑图与报告

**拓扑图**（控制台和 `siemctl map`）：日志源、接入、队列、检测、存储和控制台分列显示，模块在下方，每条流程都标出端口。每个方框显示计划、已安装和健康的机器数量；你已有的组件以紫色显示。点击方框可查看其机器和连接。

**部署报告**（Markdown 和 HTML，不含密钥）：节点、操作系统、角色、部署模式、加固与 Lynis 分数、端口、URL、版本、健康检查、每项集成的结果，以及以内联 SVG 形式嵌入的拓扑图。它可离线使用（没有 CDN，没有脚本），并包含在交接包中。

## 下线引导服务器

引导服务器是临时的。**Decommission**（控制台）或 `siemctl decommission check|package|openbao|wipe` 会移除它，不留下依赖或漏洞：

1. **检查**：集群已完成；每个节点都已收尾（token 已吊销，运行时不再调用服务器）；没有正在进行的远程安装；没有仍然有效的节点 token；交接包已下载；报告已存在；如果规划中有 OpenBao，密钥已存入 OpenBao。
2. **交接包**：一个加密归档（AES-256，PBKDF2 600,000 轮，使用你的口令），包含每个密钥、CA 证书和私钥、已签发的证书、清单、规划、事件日志、报告和拓扑图。
3. **OpenBao**：把同样的密钥和 CA 私钥复制到你的 OpenBao（KV v2，位于 `<mount>/siem/...`），可以是集群自己的，也可以是已有的。
4. **擦除**：输入集群名称以确认；每个文件都会被随机数据覆盖后删除，服务器随之停止。然后运行 `sudo ./install-bootstrap.sh --uninstall`。

此后，新的 agent 使用交接包（或 OpenBao）中的注册密码和 CA 直接向 manager 注册。已测试：擦除后，一个新 agent 成功注册，并用交接包中的 CA 验证了 manager；错误的密码和其他 CA 被拒绝。

## Web 控制台

Next.js（服务端渲染）配合 Tailwind CSS 和 shadcn/ui，构建进引导服务器镜像，由 FastAPI 在前面提供服务。页面：**Overview**、**Setup wizard**、**Install nodes**（SSH 和脚本导出）、**Tools**、**Topology map**、**Report**、**Decommission**。响应式（手机、平板、桌面），深色与浅色主题，没有外部字体或脚本，无需刷新即可查看实时进度。

## 已测试的内容

沙箱：4 vCPU、Docker、官方上游镜像；没有真实虚拟机。测试脚本位于 [`tests/`](tests/)。

| 测试 | 脚本 | 结果 |
|---|---|---|
| 向导、套餐、依赖、棕地部署、远程安装防护、拓扑、下线防护、CSRF、数据库中无密钥 | `api-wizard-test.py` | 44/44 通过 |
| 每种导出模式、组和选项：`bash -n`、ShellCheck、占位符已填充、包完整、无密钥 | `export-matrix-test.py` | 93 次导出，97 个脚本，93/93 通过 |
| 针对真实 sshd 容器的 SSH 远程安装：主机密钥固定、拒绝错误密钥、密码和密钥认证、sudo、批量、重试、续装、目标上不留痕迹、数据库和日志中无凭据 | `remote-install-test.py` | 21/21 通过 |
| 防火墙：根据拓扑生成规则、保持 SSH、回滚计时器、Docker 端口、开机重载、关闭开关 | `firewall-test.sh` | 25/25 通过 |
| 服务韧性：`kill -9`、重启、防火墙重载、Compose 单元 | `service-resilience-test.sh` | 10/10 通过 |
| 队列管道的负载递增和故障（manager、broker、转发器） | `pipeline-rig.sh`, `pipeline-load-test.sh` | 见 [容量与规模](#容量与规模)：0 个事件丢失 |
| 在 6514 和 Kafka 上没有证书或使用其他 CA 的客户端 | `cert-reject-test.sh` | 7/7 通过 |
| 针对真实 Kafka、Wazuh manager、Prometheus 和 SeaweedFS S3 的棕地检查（正反两种情况） | `brownfield-test.py` | 12/12 通过 |
| 下线：完整集群、交接、擦除，然后一个新 agent 在没有引导服务器的情况下注册 | `decommission-test.py` | 9/9 通过 |
| 使用官方镜像的 Wazuh 配置（云模块、agent CA 检查、ISM 保留策略、快照） | `wazuh-images-check.sh` | 通过（早期版本） |
| 静态检查：对每个脚本运行 ShellCheck、pyflakes、控制台的 TypeScript 构建 | - | 无问题 |

未在沙箱中测试（需要真实虚拟机、内核访问权限或沙箱屏蔽的主机）：在真实 Ubuntu 和 Debian 虚拟机上完整安装每个角色、Kubernetes、Suricata/Zeek 抓包，以及大部分第 3 到第 6 阶段的工具。稳定性测试运行在 4 vCPU 的沙箱上，而不是独占的 manager 上；带 systemd 的真实机器重启、丢失一个 indexer 节点以及快照恢复均未测试。请把它们视为 **beta**，先在实验环境中试用。非常欢迎通过 issue 和 pull request 分享实验结果。

## 与同类项目的比较

| 项目 | 是什么 | 关系 |
|---|---|---|
| [Wazuh installation assistant](https://documentation.wazuh.com/current/user-manual/reference/installation-utilities/installation-assistant.html) | 根据 `config.yml` 安装 Wazuh 的官方脚本 | **复用**：Build Open SIEM 在每个 Wazuh 节点上调用它，并集中生成 `config.yml` 和证书。 |
| [Security Onion 2.4](https://docs.securityonion.net/en/2.4/release-notes.html) | 基于 Elastic 技术栈、使用自有 ISO 的完整 NSM/SOC 发行版 | 很好的一体机方案；Build Open SIEM 则在标准 Ubuntu/Debian 虚拟机上围绕 Wazuh 安装各领域最佳工具，带队列、OpenSearch 存储以及许多非 NSM 工具。 |
| [SELKS / Clear NDR Community](https://github.com/StamusNetworks/SELKS) | 基于 Suricata 的 NDR 发行版 | 只与 `sensor` 角色有重叠。 |
| 社区的 "SOC stack" 仓库 | 单主机 Docker Compose 实验环境 | Build Open SIEM 面向多节点生产布局、队列、加固、验证和交接。 |

## 截图

| | |
|---|---|
| ![Overview](docs/screenshots/01-overview.png) 概览：角色、机器、安装命令、事件日志 | ![Setup wizard](docs/screenshots/02-wizard.png) 分阶段的安装向导 |
| ![Tools](docs/screenshots/03-tools-packages.png) 按类别列出的工具，标出 Minimal 套餐 | ![Remote install](docs/screenshots/04-remote-install.png) 通过 SSH 远程安装 |
| ![Topology map](docs/screenshots/05-topology-map.png) 拓扑图 | ![Decommission](docs/screenshots/07-decommission.png) 下线检查 |
| ![Report](docs/screenshots/06-report.png) 部署报告 | ![Dark theme](docs/screenshots/08-overview-dark.png) 深色主题 |
| ![Mobile](docs/screenshots/10-mobile-overview.png) 手机 | ![Login](docs/screenshots/00-login.png) 登录 |
| ![Kafka node](docs/screenshots/terminal-node-kafka.png) 在终端中安装节点 | ![Docker bootstrap](docs/screenshots/terminal-docker-bootstrap.png) `install-bootstrap.sh` 的输出（密码已遮盖） |

部署报告示例见 [docs/sample-report/](docs/sample-report/deployment-report.md)。

## 路线图与已知限制

- 支持 Wazuh 5.0（新的安装路径，不再使用 Filebeat）。本版本面向仍在维护的 4.14 分支。
- 支持 RHEL/Rocky；离线镜像源。
- 为每个角色提供真实虚拟机 CI（Vagrant 或云）。
- 为 `large` 提供专用的集群管理 indexer 节点和冷热分层。
- 自动创建 Shuffle 工作流；为 Wazuh dashboard、Warpgate 和 MISP 提供 OIDC。
- 为求完整收录了 GoPhish，但其上游自 2022 年以来没有发布新版本。

## 贡献、安全与许可证

- 贡献：请参阅 [CONTRIBUTING.md](CONTRIBUTING.md) 和 [行为准则](CODE_OF_CONDUCT.md)。
- 漏洞：请遵循 [SECURITY.md](SECURITY.md)；不要为漏洞开公开 issue。
- 变更：[CHANGELOG.md](CHANGELOG.md)。
- 许可证：[Apache-2.0](LICENSE)。安装器不包含也不修改它所安装工具的代码；每个工具保留各自的许可证。

**关键词**：开源 SIEM、SOC 自动化、Wazuh 集群安装器、Kafka 日志队列、XDR、威胁检测、事件响应、DFIR、威胁情报、Suricata、Zeek、Falco、Kubernetes 安全、CIS 基准加固、DevSecOps、远程安装、从家庭实验室到生产环境。

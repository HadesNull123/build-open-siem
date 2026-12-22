# Build Open SIEM

[English](README.md) | [Tiếng Việt](README_vi.md) | [简体中文](README_zh-CN.md) | **日本語** | [한국어](README_ko.md)

**一時的なブートストラップサーバー 1 台から、普通の VM 上に完全なオープンソースの SIEM・XDR・SOC スタック（Wazuh、Kafka、Vector、SeaweedFS、Suricata、Zeek、MISP、Shuffle、DFIR-IRIS、Velociraptor、Keycloak、OpenBao、Falco、Kyverno ほか 30 以上）を構築します。段階的なセットアップウィザード、Minimal / Full / Custom パッケージ、すべてのログを Kafka キュー経由で処理、SSH によるリモートインストール、CIS ハードニング、任意のホストファイアウォール、エンドツーエンドの検証、ライブのトポロジーマップ、最終レポート、そしてブートストラップサーバーの安全な撤去までを備えています。**

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
![Version](https://img.shields.io/badge/version-0.2.1-informational)
![Target OS](https://img.shields.io/badge/target-Ubuntu%2022.04%20%7C%2024.04%20%7C%20Debian%2012-E95420?logo=ubuntu&logoColor=white)
![Bootstrap](https://img.shields.io/badge/bootstrap-FastAPI%20%2B%20SQLite-009688?logo=fastapi&logoColor=white)
![Console](https://img.shields.io/badge/console-Next.js%20%2B%20Tailwind%20%2B%20shadcn%2Fui-000000?logo=nextdotjs&logoColor=white)
![Hardening](https://img.shields.io/badge/hardening-CIS%20L1%2FL2-success)
![Status](https://img.shields.io/badge/status-beta-orange)

---

## 目次

- [このプロジェクトの目的](#このプロジェクトの目的)
- [仕組み](#仕組み)
- [機能](#機能)
- [動作環境](#動作環境)
- [クイックスタート](#クイックスタート)
- [セットアップウィザード](#セットアップウィザード)
- [パッケージ：Minimal、Full、Custom](#パッケージminimalfullcustom)
- [既存の環境がある場合（ブラウンフィールド）](#既存の環境がある場合ブラウンフィールド)
- [ノードのインストール](#ノードのインストール)
  - [SSH によるリモートインストール](#ssh-によるリモートインストール)
  - [エクスポートしたスクリプト](#エクスポートしたスクリプト)
  - [ホストファイアウォール（任意）](#ホストファイアウォール任意)
- [ログパイプライン：すべてをキュー経由で](#ログパイプラインすべてをキュー経由で)
- [容量とサイジング](#容量とサイジング)
- [コンポーネントとロール](#コンポーネントとロール)
- [使用しているオープンソースソフトウェア](#使用しているオープンソースソフトウェア)
- [セキュリティモデル](#セキュリティモデル)
- [OS ハードニング（CIS）](#os-ハードニングcis)
- [再起動後も復旧するサービス](#再起動後も復旧するサービス)
- [連携とエンドツーエンド検証](#連携とエンドツーエンド検証)
- [トポロジーマップとレポート](#トポロジーマップとレポート)
- [ブートストラップサーバーの撤去](#ブートストラップサーバーの撤去)
- [Web コンソール](#web-コンソール)
- [テスト済みの内容](#テスト済みの内容)
- [類似プロジェクトとの比較](#類似プロジェクトとの比較)
- [スクリーンショット](#スクリーンショット)
- [ロードマップと既知の制限](#ロードマップと既知の制限)
- [コントリビューション、セキュリティ、ライセンス](#コントリビューションセキュリティライセンス)

アーキテクチャ全体、設計上の判断、段階的な展開計画は [docs/deployment-plan.md](docs/deployment-plan.md) にあります。

## このプロジェクトの目的

オープンソースのセキュリティスタックを組むこと自体は難しくありません。難しいのは、多数のサーバーにまたがる 20〜40 のツールをつなぎ、証明書とパスワードの整合性を保ち、すべてのホストをハードニングし、ログが確実に届いて黙って捨てられていないことを証明し、構築したものを文書化することです。多くのプロジェクトはここで止まります。Build Open SIEM はこれを再現可能な手順にします。

1. コマンド 1 つ（Docker）で小さな**ブートストラップサーバー**を起動します。ランダムな Web ログイン情報が一度だけ表示されます。
2. **セットアップウィザード**で、段階ごとにクラスターの規模を決めます。Wazuh コア、ログキュー、高可用性、モジュールの順です。すでに運用しているものを伝えれば、再インストールせずにそれと連携します。
3. 各マシンを **Web コンソールから SSH で**、または**ダウンロードしたスクリプト**で、あるいはマシン上で `curl` コマンドを 1 つ実行してインストールします。
4. ブートストラップサーバーは**待ち合わせ場所**です。証明書、生成されたシークレット、他サービスのアドレスを配布し、すべてのノードとすべての連携が検証されるまで待ちます。
5. すべてが緑になると、**トポロジーマップ**付きの**デプロイレポート**を書き出します。暗号化された**引き継ぎパッケージ**を受け取り（OpenBao にもコピー）、**ブートストラップサーバーを削除**します。稼働中のシステムはこれに依存せず、新しいエージェントの登録も続けられます。

## 仕組み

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

各ノードでのインストールの流れ：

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

## 機能

- **段階的なセットアップウィザード**を Web コンソールと `siemctl design` で提供：コア、キュー、HA、モジュール。各段階は順番にロックされ、ある段階のロックを解除するとそれ以降の段階もすべて解除されます。規模のプリセットは台数を事前入力するだけで、すべての台数は変更できます。
- **パッケージ**：**Minimal**（最小の完全な SIEM）、**Full**（すべてのツール）、**Custom**（ツールを個別に選択）。コンソールと `siemctl tools --package` で、各パッケージがインストールするツールをカテゴリ別に正確に表示し、必要なマシン数、vCPU、RAM、ディスクも示します。
- **ブラウンフィールド**：コンポーネントごとに「すでにありますか？」と尋ねます。アドレスと認証情報を入力して接続をテストすると、相手側で適用する設定（Kafka のトピック、ユーザー、ACL、Prometheus のスクレイプジョブ、Wazuh のキューコンシューマーなど）が得られます。
- **すべてのログをキュー経由で。** ソース -> Vector フォワーダー -> Kafka（RF 3、min ISR 2、7 日間）-> 各 Wazuh マネージャー上のコンシューマー -> Wazuh。各マネージャーにはペーサーがあり、Wazuh に分析能力を超える速度でログが流れ込むことはありません。キューに載せられないフローは理由とともに列挙しています。
- **SSH によるリモートインストール**をコンソールまたは `siemctl remote` から：ホスト鍵を確認して初回利用時に固定、認証情報はメモリ上のみ、リトライと再開に対応したバッチ処理、インストールごとの確認ダイアログ。
- **CIS ハードニングを既定で有効**（`[Y/n]`）：すべてのノードとブートストラップホストが対象。モジュールごとのアプリケーションハードニングに加え、トポロジーから作る**任意の nftables 許可リスト**（`[y/N]`）があり、SSH セッションを切ることはありません。
- **本番向けのサービス**：再起動ポリシー付きの systemd ユニット、`unless-stopped` とライブリストアを使う Docker サービス、ログローテーション、ファイル数制限。クラッシュや再起動の後もすべて復帰します。
- **ツールを連携させ、動作を証明します**：合成イベントをすべてのフローに流します。すべてのノードとすべての連携が合格したときだけ、クラスターは `COMPLETE` になります。
- **トポロジーマップ**をコンソールに表示し、自己完結した SVG としてレポートと引き継ぎパッケージにも含めます。
- **安全な撤去**：チェック、暗号化された引き継ぎパッケージ、シークレットと CA 鍵の OpenBao へのコピー、そしてすべてのファイルを上書きするワイプ。
- **新しいコンソール**：Next.js のサーバーレンダリング、Tailwind CSS、shadcn/ui、レスポンシブ、ダーク・ライトテーマ、CSRF 対策、厳格なセキュリティヘッダー。
- **スクリプトのエクスポート**：ツール単位、グループ単位、オールインワン。各ツールの名前・目的・カテゴリをスクリプト内に記載します。
- **どこでも動作**：任意のハイパーバイザーやクラウド上の普通の VM。既定のオブジェクトストアは SeaweedFS。SOC ツールに仮想 IP も Kubernetes も不要です。

## 動作環境

| マシン | 対応 | 備考 |
|---|---|---|
| 対象ノード | **Ubuntu 22.04 LTS、Ubuntu 24.04 LTS、Debian 12**、x86_64、新規インストール | root で実行（リモートインストールでは sudo 可能なユーザー）。それ以外のシステムは `--skip-os-check` がない限り拒否されます。パッケージとイメージのために外部インターネットまたはミラーが必要です。 |
| ブートストラップサーバー | Docker Engine と Compose v2 がある任意の Linux（Ubuntu と Debian ではスクリプトがインストール） | 2 vCPU、2 GB RAM。すべてのノードから TCP 8443 で到達可能であること。一時的に使用。 |
| 設置場所 | VMware、Proxmox、Hyper-V、KVM、ベアメタル、任意のクラウド | クラウドサービスには一切依存しません。マネージドロードバランサーも仮想 IP もクラウドのオブジェクトストアも不要です。エージェントにはすべてのマネージャーのリストが渡され、フォワーダーは機器側に登録します。 |
| オブジェクトストレージ | 既定は SeaweedFS（インストールされ、Object Lock 付き S3）。既存の任意の S3、またはスナップショット用の NFS パスも可 | NFS スナップショットは使えますが**削除からは守れません**。ノードで root を得たランサムウェアが削除できるため、インストーラーが警告します。 |

## クイックスタート

### 1. ブートストラップサーバーを起動する（Docker、コマンド 1 つ）

```bash
git clone https://github.com/HadesNull123/build-open-siem.git
cd build-open-siem
sudo ./install-bootstrap.sh --preset small --package minimal     # --url https://10.0.0.5:8443, --no-wizard, --plan my-plan.json
```

スクリプトは Docker と Compose v2 がなければインストールし、ブートストラップホストをハードニングし（`[Y/n]` で確認、既定は yes）、イメージをビルドし、クラスターを初期化し、コンテナーを起動してアンロックします。次の情報が**一度だけ**表示されます。

- **Web コンソール**のアドレス（`https://<bootstrap>:8443/login`）と、ランダムな **admin** のユーザー名とパスワード、読み取り専用の **viewer** アカウント
- ノードで入力する**インストールパスワード**（既定で 72 時間後に失効）
- **ボールトのパスフレーズ**：パスワードマネージャーに保管してください。再起動後（`sudo ./install-bootstrap.sh --unlock`）と引き継ぎのときに必要です。

サーバーはこれらのパスワードのハッシュだけを保持し、初期化コンテナーは `--rm` で起動されるので、値が Docker のログに残りません。紛失した場合は `docker exec -it siem-bootstrap siemctl reset-password admin|viewer|install` を実行します。

<details>
<summary>Docker を使わない場合（Python venv + systemd）</summary>

```bash
sudo ./server/setup-bootstrap.sh          # creates /opt/build-open-siem venv + siemctl
sudo siemctl init --preset small --package minimal --wizard
sudo siemctl serve                        # asks for the vault passphrase; nothing is decrypted without it
```

</details>

### 2. ウィザードで計画を仕上げる

コンソールを開き、**Setup wizard** で各段階をロックしてから **Apply** を押します。計画が適用されるまでノードは登録できません。コマンドラインでも同じことができます。

```bash
docker exec -it siem-bootstrap siemctl design show
docker exec -it siem-bootstrap siemctl design package full          # or minimal / custom
docker exec -it siem-bootstrap siemctl design counts wazuh-server=2,kafka=3
docker exec -it siem-bootstrap siemctl design lock core              # then queue, ha, modules
docker exec -it siem-bootstrap siemctl design apply
```

### 3. ノードをインストールする

コンソールの **Install nodes**（SSH、またはスクリプトのダウンロード）から、あるいは各マシンで次を実行します。

```bash
curl -fsS -k --pinnedpubkey 'sha256//<pin shown in the console>' https://<bootstrap>:8443/install.sh -o /tmp/siem-install.sh
sudo bash /tmp/siem-install.sh
```

`-k` はこの最初のダウンロードで CA 名の確認を省略するだけです。`--pinnedpubkey` は公開鍵が一致しないサーバーを引き続き拒否し、スクリプトはほかの処理より先に SHA-256 で CA を検証します。

### 4. 監視、検証、引き継ぎ、削除

進捗は **Overview** と **Topology map** で確認します。クラスターが `COMPLETE` になったら **Decommission** を開き、引き継ぎパッケージをダウンロードし、シークレットを OpenBao にコピーしてからワイプします。その後 `sudo ./install-bootstrap.sh --uninstall` でコンテナー、ボリューム、イメージを削除します。

## セットアップウィザード

ウィザードは順序を強制します。そのため後のツールの設定を生成する時点で必要な情報がすべてそろっており、各段階の中では柔軟に設定できます。

| 段階 | 決めること | ロックできる条件 |
|---|---|---|
| 1. **Wazuh コア** | インデクサー、マネージャー、ダッシュボード、または「Wazuh はすでにある」 | 台数が有効であること（インデクサー 1 台または 3 台以上、マネージャーとダッシュボードが各 1 台以上） |
| 2. **ログキューとアーカイブ** | Kafka ブローカー、Vector フォワーダー、SeaweedFS ノード、または既存の Kafka と S3 | Kafka のブローカーが 1 台（ラボ）または 3 台以上あり、アーカイブの置き場所があること |
| 3. **高可用性** | 残っている単一障害点すべて：前の段階でマシンを追加するか、明示的に受け入れる | それぞれが解消または受け入れ済みであること |
| 4. **モジュール** | パッケージ（Minimal、Full、Custom）、各ツールの台数、ホスト側のツール（エージェント、Sysmon、ClamAV/YARA、GLPI エージェント、クラウドモジュール） | 必須ツールがそろっていること（自動で追加されます） |

- 段階は順番にロックします。**ある段階のロックを解除すると、それ以降の段階もすべて解除されます**。後の段階がその段階に依存しているためです。
- **プリセット**（`lab`、`small`、`medium`、`large`）は台数を事前入力するだけです。どの台数も変更でき、見積もりも更新されます。
- **依存関係**は自動で解決されます。Shuffle、IRIS、MISP を選ぶと必要なものが追加され、コンソールが各ツールの追加理由を示します。一緒に使うと効果的なツールは提案されるだけで、強制はされません。
- 計画は **Apply** を押したときに書き込まれます。それまではどのノードも登録できません。

## パッケージ：Minimal、Full、Custom

`siemctl tools --package minimal`（または `full`）と **Tools** ページは、すべてのツールをカテゴリ別に一覧表示し、現在の計画で各ツールがどう扱われるかを示します。

**Minimal：最小の完全な SIEM。** すべてのログを収集し、キューに入れ、分析し、保存し、追記のみでアーカイブし、SIEM 自体も監視します。

| カテゴリ | ツール | Minimal に含まれる理由 |
|---|---|---|
| コア SIEM | Wazuh indexer（OpenSearch） | アラートとイベントを保存します。これがないと何も検索できません |
| コア SIEM | Wazuh manager | 検知エンジン：デコーダー、ルール、エージェント登録 |
| コア SIEM | Wazuh dashboard | アナリストが作業するコンソール |
| ログパイプラインとキュー | Apache Kafka | すべてのログを 7 日間保持するので、バーストやマネージャー停止でもデータを失いません |
| ログパイプラインとキュー | Vector フォワーダー | syslog と HTTP のログを受信し、キューに書き込みます |
| ログパイプラインとキュー | SeaweedFS オブジェクトストレージ | 生ログのアーカイブ（Object Lock）と、復旧用のインデクサースナップショットを保持します |
| SIEM 自体の監視 | Prometheus + Grafana | キューの滞留、ログソースの途絶、ディスクの逼迫、ノード停止を通知します |
| 各ホスト上 | Wazuh agent | すべてのホストでファイル整合性、設定チェック、インベントリ、アクティブレスポンスを提供します |

**Full：すべてのカテゴリのすべてのツール**：ネットワークセンサー（Suricata + Zeek）、DNS RPZ、メールセキュリティ、エンドポイントと DFIR（Velociraptor、Sysmon、ClamAV + YARA）、脅威インテリジェンス（MISP）、SOAR とケース管理（Shuffle、DFIR-IRIS）、脆弱性と AppSec（Greenbone、Prowler、Harbor、Dependency-Track、Semgrep、ZAP、Nuclei、DefectDojo）、ID とシークレット（Keycloak、OpenBao、Warpgate、Vaultwarden）、デセプション（OpenCanary、Canarytokens）、パープルチーム（Caldera、ATT&CK Navigator、Atomic Red Team、GoPhish）、資産と GRC（GLPI、NetBox、CISO Assistant、Oxidized）、Kubernetes セキュリティ（Falco、Kyverno、Trivy Operator、Kubescape、Velero）。

**Custom**：Minimal から始めて、任意のツールを追加・削除します。クラスター外のもの（ミラーポートを設定したスイッチ、メールサーバー、Kubernetes クラスター、クラウドアカウント）が必要なツールはその旨を表示します。

パッケージごとのリソース見積もり（`siemctl design show` より。重いロールは専用 VM、キュー系ロールは lab と small では VM を共有、軽いツールはポートが衝突しないように 8 vCPU / 16 GB の VM にまとめます）：

| 規模 | Minimal：VM、vCPU、RAM、ディスク | Full：VM、vCPU、RAM、ディスク | 典型的な規模 |
|---|---|---|---|
| `lab` | VM 4 台、10 vCPU、26 GB、0.6 TB | VM 14 台、62 vCPU、128 GB、2 TB | お試し |
| `small` | VM 8 台、36 vCPU、108 GB、5.5 TB | VM 20 台、90 vCPU、212 GB、6.9 TB | 約 100 VM、約 25 GB/日 |
| `medium` | VM 16 台、86 vCPU、276 GB、13 TB | VM 32 台、148 vCPU、394 GB、14.7 TB | 約 500 VM、約 100 GB/日 |
| `large` | VM 29 台、168 vCPU、888 GB、36 TB | VM 52 台、250 vCPU、1 TB、38 TB | 約 2,000 VM、約 300 GB/日 |

ディスクにはインデクサーの 90 日分のホットデータ、Kafka の 7 日分、SeaweedFS の生アーカイブが含まれます。

## 既存の環境がある場合（ブラウンフィールド）

ウィザードはコンポーネントごとに**「すでにありますか？」**と尋ねます。はいの場合、そのロールはインストールされません。アドレスと認証情報を入力して **Check connection** を押すと、コンソールに**相手側で適用する設定**が表示されます。シークレットは暗号化されたボールトに入り（計画やレポートには決して入りません）、必要なノードにだけ渡されます。

| コンポーネント | 段階 | 確認内容 | 相手側向けに生成される設定 |
|---|---|---|---|
| Wazuh（インデクサー、マネージャー、ダッシュボード） | core | 1514/1515 への到達性、API ログインとバージョン、インデクサーへの到達性、あなたの CA による証明書の検証 | マネージャーへのキューコンシューマーのインストール（`--role wazuh-queue-consumer`）、ファイアウォールのポート、エージェントの登録先 |
| Kafka（TLS 上の SASL/SCRAM） | queue | 各ブローカーへの TLS 接続、あなたの CA による証明書の検証 | トピック作成コマンド（12 パーティション、RF 3、min ISR 2）、SCRAM ユーザー、フォワーダーとマネージャーを指定した ACL |
| S3 オブジェクトストレージ（MinIO、SeaweedFS、Ceph RGW、クラウドの S3） | queue | アーカイブ用バケットの Object Lock、スナップショット用バケットへの到達性、キーの有効性 | バケットとロックの設定 |
| Prometheus（+ Grafana） | modules | Ready エンドポイント、Grafana のヘルス | 新しいノードごとのスクレイプジョブとターゲット |
| MISP、DFIR-IRIS、Shuffle、Keycloak、OpenBao | modules | キーを使った API、ping、Webhook ホスト、レルムの検出、ヘルスとトークン | 相手側で作成するもの（ユーザー、クライアント、マウント） |

既存のツールはトポロジーマップ上で紫色に表示されます。例：すでに Wazuh と Prometheus を運用している場合、両方に「はい」と答え、キュー、フォワーダー、必要なモジュールだけをインストールし、マネージャー上で `--role wazuh-queue-consumer` を実行し、スクレイプジョブを Prometheus に貼り付けます。

## ノードのインストール

方法は 3 つあり、どれも同じ登録、検出、検証で終わります。

| 方法 | 使う場面 |
|---|---|
| **SSH によるリモートインストール**（コンソールまたは `siemctl remote`） | ブートストラップサーバーから各マシンに SSH でアクセスできる |
| **エクスポートしたスクリプト**（ツール単位、グループ単位、オールインワン） | 変更管理のある環境で、スクリプトを自分で実行する |
| **ノード上での `curl`** | 単発のマシン、ラボ |

インストール、バッチ、再実行、アンインストールのたびに確認が求められます（コンソールではダイアログ、`siemctl` では `y/N`、または `--yes`）。

### SSH によるリモートインストール

- **admin のみ。** 各マシンについて IP、ポート、ユーザー、パスワードまたは秘密鍵（パスフレーズ付き）、sudo パスワード（NOPASSWD なら空）、ロールを指定します。
- **ホスト鍵**：最初に取得して SHA-256 フィンガープリントで表示します。確認して受け入れる（初回利用時の信頼）か、別経路で確認したものを渡します（`--trust SHA256:...`）。鍵が変わっていれば拒否します。
- **認証情報はメモリ上にだけ**、そのマシンのジョブの間だけ保持されます。データベース、ログ、対象マシンには書き込まれず、ジョブの終了とともに破棄されます。再実行時には改めて入力が必要です。
- 対象マシンでは、インストーラーと**ワンタイムのインストールパスワード**（そのマシン専用）を SFTP で `0700` の一時ディレクトリにアップロードし、`sudo` で実行してから削除します。鍵もアカウントも sudoers のエントリも何も残りません。
- **バッチ**は同時実行数の上限付きで、接続の**リトライ**（3 回）、マシンごとのライブログ、失敗したマシンを最後に完了した手順から**再開**する機能があります。
- すべての操作は監査ログに記録され（誰が、どのマシンに、どのロールを、結果）、ログは機密情報がマスクされます。

```bash
siemctl remote install --host 10.0.0.21 --user ubuntu --roles wazuh-indexer --key ~/.ssh/id_ed25519 --key-passphrase
siemctl remote install --file machines.txt --concurrency 4 --firewall yes --admin-cidr 10.10.0.0/24
#   machines.txt lines: host[:port] user role1,role2 [key=/path]
siemctl remote jobs
siemctl remote log <job-id>
```

### エクスポートしたスクリプト

**Install nodes -> Export scripts** または `siemctl export-scripts` から作成します。各スクリプトの冒頭には、インストールする各ツールの名前、目的、カテゴリが書かれているので、実行する人が内容を把握できます。

| モード | 結果 |
|---|---|
| `single` | 選んだツールごとに自己完結したスクリプトを 1 つ作り、`.tar.gz` にまとめます |
| `combined` | 選んだツール群を 1 台のマシンにインストールするスクリプト 1 つ（ポートが衝突する場合は拒否） |
| `all` | すべてのロールのメニューを持つオールインワンのスクリプト 1 つ |
| `--group` | 定義済みのシステム：`wazuh-all-in-one`、`identity-access`、`soar-ir`、`network-sensor`、`threat-intel`、`cloud-posture`、`kubernetes-security`、`asset-grc`、`devsecops`、`vuln-management`、`email-security`、`purple-team`、`monitoring` |

```bash
siemctl export-scripts --mode combined --roles kafka,log-pipeline --harden yes --firewall yes --admin-cidr 10.10.0.0/24 --out-dir ./scripts
siemctl export-scripts --mode single --group wazuh-all-in-one --out-dir ./scripts
siemctl export-scripts --mode single --roles openbao --versions latest --out-dir ./scripts
```

便利なノード用フラグ：`--list`、`--role a,b`、`--harden/--no-harden`、`--cis-level 1|2`、`--firewall/--no-firewall`、`--admin-cidr`、`--ssh-key-only`、`--deploy-mode auto|native|docker`、`--ship-logs yes|no`、`--forwarder auto|vector-N|direct`、`--versions pinned|latest`、`--sources a,b`、`--force`、`--no-wait`、`--skip-os-check`、`--verbose`。

**再実行とアップグレード**：インストール済みのノードでインストーラーを再実行しても安全です。インストールパスワードで再登録し、完了済みの手順をすべてスキップし、サービスは動いたままです。新しいリリースをインストール済みノードに適用するには `--force` を付けて再実行します。新しいスクリプトですべての手順をやり直します（例えば 0.2.1 では、マネージャーの spool を 1 日 1 ファイルから単一ファイルに移行し、先に古いファイルを処理し切ります）。古いリリースのブートストラップのデータディレクトリは、新しいサーバーでそのまま開けます。

**バージョンモード**：`pinned`（既定）は、このリリースでテストされた [`node/versions.env`](node/versions.env) のバージョンをインストールします。`latest` はインストール時点で各コンポーネントの最新の安定版をインストールします（プレリリースは使いません）。これはテストされておらず、コンソールが警告し、レポートに実際のバージョンが記載されます。Wazuh は 4.14 系のままです。

### ホストファイアウォール（任意）

インストール時に確認され、**既定では無効**です（`[y/N]`、`--firewall`）。UFW や Docker のルールとは別の専用の nftables テーブル（`inet siem_fw`）で、トポロジーから作られます。

| ポートの種類 | 許可する接続元 |
|---|---|
| クラスターのポート（インデクサー、Kafka、OpenBao、S3、メトリクス、Wazuh クラスター） | クラスターのマシンだけ |
| 受信用ポート（エージェント 1514/1515、syslog 6514/5514、HTTP 8088、DNS、ハニーポット） | ログソースのネットワーク（`trusted_cidr`）とクラスター |
| 管理用ポート（Web UI、SSH） | `--admin-cidr` で指定した管理ネットワークとクラスター |

**SSH セッションを切ることはありません**。確立済みの接続は常に受け入れ、使用中の SSH ポートは管理ネットワークから常に許可し、ルールは読み込む前に検査し、ロールバックタイマー（`SIEM_FW_ROLLBACK_SECS`、既定 180 秒）が、ブートストラップサーバーがノードに到達できない限りルールを取り除きます。Docker が公開するポートは元の宛先ポートでフィルタするため、Docker は動き続けます。ルールは起動時に復元され（`siem-firewall.service`）、`siem-firewall-off` で取り除けます。さらに、計画にない待ち受けポートを報告するヘルスチェックがあります。

## ログパイプライン：すべてをキュー経由で

```
log sources ──TLS──> Vector forwarders ──mTLS──> Kafka siem-logs ──mTLS──> queue consumer ──> spool pacer ──> spool file ──> logcollector ──> analysisd ──> indexer
 (syslog 6514/5514,     (disk buffer,               (RF 3, min ISR 2,          (Vector on each    (fixed lines/s,  (one file,     (queue
  HTTP 8088, rsyslog     backup forwarder           12 partitions, 7 days,      manager, 1 GB      stops reading    emptied once   220,000)
  on every node)         per source)                ACLs per client)            disk buffer)       when full)       fully read)
```

- **キューに載せられるソースはすべてキューに載せます**。`lab` を含むすべての規模でそうです。各 Wazuh マネージャーでは Vector のコンシューマー（グループ `siem-managers`）がトピックを読み、行を `siem-spool-pacer` に渡します。これはマネージャーの spool ファイルに書き込む唯一のプロセスで、1 秒あたり最大 `manager_max_eps` 行（既定 4,500）を追記します。Wazuh の logcollector はそのファイルを順番に読みます。ログがそれより速く届くとペーサーは読み込みを止め、Vector の 1 GB のディスクバッファがいっぱいになり、Vector は消費を止めます。その結果、滞留分は Wazuh に捨てられることなく Kafka で待機します。logcollector がファイルを読み切ると（`spool_rotate_mb`、1 GB を超えたとき）、ペーサーがファイルを空にします。マネージャーが 3 台以上ある場合、マスター（`wazuh-1`）は消費を行わず、API、エージェント登録、クラウドモジュールのために空けておきます。
- **ログソースごとに予備のフォワーダーがあります**。ノード上の rsyslog は次のフォワーダーに切り替え、ディスクキューを保持します。機器には 2 つのフォワーダーのアドレスを設定します。仮想 IP は不要です。
- **アラート**：キューの遅延が `queue_lag_alert_events`（既定 1,000,000）を超えた、ログソースが長時間途絶えた、フォワーダーやコンシューマーが停止した、ディスクが逼迫した、マネージャーで分析のドロップが発生した、など。
- **アーカイブ**：フォワーダーはすべての生イベントを SeaweedFS（またはあなたの S3）の **Object Lock** 付きバケットにも書き込みます（`archive_lock_days`、既定 90、追記のみ）。インデクサーは毎日、バージョニングされたバケットにスナップショットを取ります。

キューを**通せない**フローとその理由：

| フロー | 経路 | キューに載せない理由 | 代わりに守る仕組み |
|---|---|---|---|
| Wazuh エージェント：ファイル整合性、設定評価（SCA）、インベントリ、アクティブレスポンス、登録 | エージェント -> マネージャー（1514/1515） | エージェントとマネージャー間の Wazuh 独自プロトコルで、状態同期とコマンドでありログ行ではありません | エージェントのローカルキュー（50,000 イベント）、全マネージャーのリスト、Wazuh の暗号化 |
| クラウドモジュール（AWS、Azure、GCP、Microsoft 365、MS Graph、GitHub） | `wazuh-1` 上のモジュールが取得 | マネージャーが自分のペースでクラウド API から取得します。クラウド側がすでにログを保存しています（S3、Pub/Sub、Log Analytics） | クラウド側の保持期間。モジュールは前回の位置から再開します |

ホスト上のログ行（syslog、アプリケーションログ、Suricata、Zeek、ClamAV/YARA、OpenCanary など）はエージェントではなく rsyslog がフォワーダーとキューを通して送るので、二重に送られることはありません。

## 容量とサイジング

サンドボックスで測定しました（公式 Wazuh 4.14.12 イメージ、Kafka 4.4.0、Vector 0.51.1、テスト環境全体で 4 vCPU を共有。すべてのイベントはアラートを発生させる sshd の行で、最も重いケースです）。出典：`tests/pipeline-rig.sh`、`tests/pipeline-load-test.sh`。

| 送信レート、30 秒 | 配送数 | 送信後の排出時間 | Wazuh による破棄 |
|---|---|---|---|
| 1,000 イベント/秒 | 30,000 / 30,000 | 約 10 秒 | 0 |
| 3,000 イベント/秒 | 90,000 / 90,000 | 約 10 秒 | 0 |
| 6,000 イベント/秒 | 180,000 / 180,000 | 約 11 秒 | 0 |
| 9,000 イベント/秒（マネージャーあたり上限 3,000） | 270,000 / 270,000 | 12 秒 | 0 |

既定値は 3 つの知見から決めました。

- **Wazuh は分析できる速度を超えて流し込まれると、黙ってイベントを捨てます。** マネージャーあたりの上限を高くしすぎると（4 vCPU を共有する 2 台に各 5,000 イベント/秒）、9,000 イベント/秒以上の送信で analysisd が約 20 % のイベントを捨て、その間 Kafka には遅延が一切現れませんでした。専用の 4 vCPU のマネージャーは約 6,500 イベント/秒を分析でき（以前に測定）、既定の上限 **マネージャーあたり 4,500 イベント/秒** はその約 70 % です。マネージャーが小さすぎるとヘルスチェック "analysis engine drops under 0.1 %" が赤になります。
- **logcollector 自体にはレート制限がありません。** `logcollector.max_lines` はレート制限ではありません。spool に溜まった 300,000 行は約 7,400 行/秒で読まれ、analysisd はその約 3 分の 1 を捨てました。0.2.1 からは `siem-spool-pacer` が spool の手前で上限をかけます。1 秒あたり最大 `manager_max_eps` 行だけを書き込み、先行しすぎると Vector からの読み込みを止めるので、滞留分は Kafka で待ちます。同じ 300,000 行のバーストが今は欠けずに届きます。
- **logcollector の既定のキュー（1,024 行）は**毎秒数千イベントで**行を捨てます**。また、logcollector の起動後に作られた spool ファイルは、logcollector が最初にそれを見つけた時点の位置から読まれます（最大 64 秒遅れ）。インストーラーは `logcollector.queue_size=220000` と `only-future-events no` を設定し、logcollector の起動前に spool ファイルを作成し、破棄カウンターを確認します。

障害テスト（同じテスト環境）：

| テスト | 結果 |
|---|---|
| 60,000 イベントの排出中に、マネージャーとそのコンシューマーを 60 秒停止 | 60,000 / 60,000 配送、再起動後 4 秒で残りを処理、破棄 0 |
| 60,000 イベントの送信中に Kafka ブローカーを 1 台停止 | ブローカー停止のまま 60,000 / 60,000 配送（RF 3 のうち min ISR 2）、ブローカーは同期レプリカに復帰 |
| 受信中のフォワーダーを停止 | 受け付けたイベントはすべて配送（ディスクバッファ + 確認応答）。テスト用の送信側にはフェイルオーバーがありませんが、実ノードは予備のフォワーダーに切り替えます |
| 6514 と Kafka に、証明書なし、または別の CA の証明書で接続するクライアント | すべて拒否、マネージャーには何も届かない（7/7 チェック） |

0.2.1 の安定性テスト（同じテスト環境、少なくとも 1 回の配送を一意のイベント ID で集計）：

| テスト | 結果 |
|---|---|
| 3,000 イベント/秒で 30 分間のソーク（540 万イベント） | Wazuh の破棄 0、コンテナーの再起動なし、メモリは横ばい（マネージャー約 940 MiB、コンシューマー約 60 MiB、フォワーダー約 45 MiB、Kafka ブローカーは 512 MiB のヒープ内）。spool 起動時の欠落を発見し、0.2.1 で修正 |
| ペーサー付きで 3,000 イベント/秒を 10 分間（180 万イベント） | 1,800,000 / 1,800,000、破棄 0、送信後 6 秒で排出完了、コンテナーの再起動なし |
| 300,000 イベントを一度に送るバースト | 300,000 / 300,000、破棄 0、66 秒で完了（0.2.1 以前は約 3 分の 1 を破棄） |
| 100,000 イベントの排出中に、マネージャーとそのコンシューマーを 60 秒間強制停止（SIGKILL） | 100,000 / 100,000、再起動後 13 秒で残りを処理、383 行は 2 回配送 |
| 100,000 イベントの排出中にすべてのコンテナーを再起動 | 100,000 / 100,000、残りは 5 秒で処理。以前の 1 回では、停止時に Wazuh が処理中だった 733 イベントが失われました |
| Docker による新規ブートストラップ、段階的ウィザード、Minimal と Full のパッケージ | どちらも適用成功（8 台 / 36 vCPU と 20 台 / 90 vCPU）。再起動後、サーバーはロックされた状態でパスフレーズを待ちます |
| 0.1.x（13f75aa）のブートストラップのデータディレクトリからのアップグレード | 12 / 12 チェック |
| インストール済みノードでのインストーラー再実行（エクスポートしたスクリプト、コンテナー） | 2 回の再実行とも終了コード 0、完了済みの手順をスキップ（30 と 8）、Kafka は稼働を継続、クラスターは COMPLETE のまま。データベースとサーバーログにインストールパスワードもボールトのパスフレーズも含まれない |

計画の目安（1 イベント平均 300 バイト、ピークは平均の約 3 倍）：

| プリセット | 1 日のデータ量 | 平均レート | マネージャー | 判定 |
|---|---|---|---|---|
| `small` | 約 25 GB | 約 1,000/秒 | 1 x 4,500/秒 | ピークも含めて収まる |
| `medium` | 約 100 GB | 約 3,900/秒 | 2 x 4,500/秒 | 収まる。長いピークは Kafka で待機 |
| `large` | 約 300 GB | 約 11,600/秒 | **6** x 4,500/秒（27,000/秒） | 平均に対して余裕あり。継続的なピークは Kafka で待機（7 日間） |

注意：マネージャーのコンシューマーが Kafka からすでに取り出した行は、マネージャーが停止すると Vector のディスクバッファ（最大 1 GB）と spool で待ち、復帰後に配送されます。マネージャーのディスクが完全に失われると、それらの行は失われます。クラスターに滞留がなければ数秒分のトラフィックです。ペーサーのプロセスだけがクラッシュした場合、転送途中のデータ（数十 KB のソケットバッファ）を失う可能性があります。Wazuh の再起動では、その瞬間に analysisd が処理中のイベントを失う可能性があります。S3 の生アーカイブにはすべてのイベントのコピーが残ります。

| プリセット | インデクサー | マネージャー | ダッシュボード | Kafka | フォワーダー | オブジェクトストア | センサー | カナリア |
|---|---|---|---|---|---|---|---|---|
| `lab` | 1 | 1 | 1 | 1 | 1 | - | - | - |
| `small` | 3 | 1 | 1 | 3 | 2 | 3 | 1 | 3 |
| `medium` | 5 | 2 | 1 | 3 | 2 | 3 | 2 | 5 |
| `large` | 9 | 6 | 2 | 5 | 4 | 3 | 4 | 8 |

`small` は VM を 1 台節約するために Wazuh マネージャーを 1 台にしています。HA の段階でこれが単一障害点として示されるので、2 台目のマネージャーを追加するか、受け入れるかを選びます。すべての台数はウィザードで変更できます。

## コンポーネントとロール

ロールはコンソールやエクスポートしたスクリプトと同じくカテゴリ別にまとめています。ポートが衝突しない限り、複数のロールで 1 台のマシンを共有できます（衝突する組み合わせはサーバーが拒否します）。

| カテゴリ | ロール | インストールするもの | 主なポート |
|---|---|---|---|
| コア SIEM | `wazuh-indexer`、`wazuh-server`、`wazuh-dashboard` | 公式インストールアシスタントによる Wazuh 4.14 クラスター | 9200, 1514/1515/55000, 443 |
| コア SIEM | `wazuh-agent`（すべてのホスト） | マネージャーのリストとクラスター CA を持つ Wazuh エージェント | - |
| コア SIEM | `wazuh-queue-consumer` | キューコンシューマー単体。すでに運用しているマネージャー向け | 9598 |
| ログパイプラインとキュー | `kafka` | Apache Kafka 4.4 KRaft、相互 TLS、ACL、トピック `siem-logs` | 9092, 9093 |
| ログパイプラインとキュー | `log-pipeline` | Vector フォワーダー（syslog TLS 6514、syslog 5514、HTTP 8088、ディスクバッファ、S3 アーカイブ） | 6514, 5514, 8088 |
| ログパイプラインとキュー | `object-store` | SeaweedFS（S3 API、Object Lock）、3 ノードで複製 | 8333, 9333, 8380, 8388 |
| ログパイプラインとキュー | `log-shipper`（自動） | フォワーダーへ TLS で送る rsyslog。予備のフォワーダーとディスクキュー付き | - |
| クラウドのログソース | `cloud-logs` | `wazuh-1` 上の Wazuh モジュール：AWS、Azure、GCP、Microsoft 365、MS Graph、GitHub | - |
| SIEM 自体の監視 | `monitoring` | Prometheus（ループバックのみ）+ Grafana（HTTPS、Keycloak SSO）、キューと途絶したソース向けのアラートルール | 3000 |
| ネットワークセンサーと DNS | `sensor`、`dns-rpz`、`mail-security` | Suricata + Zeek、RPZ 付き Unbound、Rspamd + ClamAV + parsedmarc | -, 53, 11332-11334 |
| エンドポイントと DFIR | `velociraptor`、`sysmon-linux`、`malware-scan` | Velociraptor のサーバーとクライアント、Sysmon for Linux、ClamAV + YARA | 8000, 8889 |
| 脅威インテリジェンス | `misp` | Wazuh に IOC を供給する MISP（公式 misp-docker） | 443 |
| SOAR とケース管理 | `shuffle`、`dfir-iris` | Shuffle SOAR、Wazuh 用の API キーを持つ DFIR-IRIS | 3443, 443 |
| 脆弱性、ポスチャー、AppSec | `greenbone`、`prowler`、`harbor`、`dependency-track`、`appsec-tools`、`defectdojo` | OpenVAS、クラウドと Kubernetes の CIS チェック、Trivy 付きレジストリ、SBOM、Semgrep・ZAP・Nuclei、検出結果の管理 | 9392 (local), 8445, 8081, 8446 |
| ID、アクセス、シークレット | `keycloak`、`openbao`、`warpgate`、`vaultwarden` | MFA 付き SSO、シークレット管理（Raft）、録画付きの特権アクセス、チーム用パスワード保管庫 | 8443, 8200, 8888/2222, 8447 |
| デセプション | `opencanary`、`canarytokens` | ハニーポットのサービス、セルフホストのカナリアトークン | 21, 23, 80, 3306 |
| 演習とパープルチーム | `purple-team`、`gophish` | Caldera、ATT&CK Navigator、Atomic Red Team、GoPhish | 8890, 4200, 8091 |
| 資産、構成、GRC | `glpi`、`glpi-agent`、`netbox`、`ciso-assistant`、`oxidized` | 資産とインベントリ、IPAM、GRC、ネットワーク機器の設定バックアップ | 8090, 8085, 8899 |
| Kubernetes セキュリティ | `k8s` | 既存のクラスター上に Falco + Falcosidekick、Kyverno、Trivy Operator、Kubescape、Tetragon（任意）、Velero、Wazuh エージェントの DaemonSet | - |
| 常に適用 | `common`、`hardening`、`hardening-post`、`firewall` | 時刻同期、node_exporter、CIS ハードニング、権限の厳格化、任意の nftables | 9100 |

`siemctl tools` は、各ツールの 1 行説明付きでこの一覧を表示します。

## 使用しているオープンソースソフトウェア

注記がない限り、各コンポーネントは執筆時点（2026 年 12 月）でオープンソースかつ活発にメンテナンスされています。ライセンスは上流プロジェクトのものです。Build Open SIEM はそれらをダウンロードして設定するだけです。いくつかは AGPL や GPL なので、用途に応じて条件を確認してください。

| プロジェクト | ここでの用途 | ライセンス | 上流 |
|---|---|---|---|
| Wazuh (manager, indexer, dashboard, agent) | SIEM/XDR のコア | GPLv2 / Apache-2.0 (indexer) | https://github.com/wazuh/wazuh |
| OpenSearch Anomaly Detection | 機械学習による異常検知（任意） | Apache-2.0 | https://github.com/opensearch-project/anomaly-detection |
| Apache Kafka | Wazuh の手前のログキュー | Apache-2.0 | https://kafka.apache.org |
| Vector | フォワーダーとキューコンシューマー | MPL-2.0 | https://github.com/vectordotdev/vector |
| SeaweedFS | Object Lock 付き S3 オブジェクトストレージ | Apache-2.0 | https://github.com/seaweedfs/seaweedfs |
| rsyslog | ノードからのログ送信 | GPLv3 / ASL 2.0 | https://www.rsyslog.com |
| nftables | 任意のホストファイアウォール | GPLv2 | https://netfilter.org/projects/nftables/ |
| Suricata, Zeek | ネットワーク IDS とプロトコルログ | GPLv2, BSD-3 | https://suricata.io, https://zeek.org |
| Falco, Kyverno, Trivy Operator, Kubescape, Tetragon, Velero, Helm | Kubernetes のセキュリティとバックアップ | Apache-2.0 | https://falco.org と各プロジェクト |
| Prowler, Greenbone Community Edition | クラウドのポスチャー、ネットワーク脆弱性スキャン | Apache-2.0, AGPL-3.0 / GPLv2 | https://github.com/prowler-cloud/prowler, https://greenbone.github.io/docs/ |
| MISP, Shuffle, DFIR-IRIS, Velociraptor | 脅威インテリジェンス、SOAR、ケース、DFIR | AGPL-3.0, AGPL-3.0, LGPL-3.0, AGPL-3.0 | https://www.misp-project.org, https://shuffler.io, https://dfir-iris.org, https://docs.velociraptor.app |
| Keycloak, OpenBao, Warpgate, Vaultwarden | SSO、シークレット、特権アクセス、チーム用保管庫 | Apache-2.0, MPL-2.0, Apache-2.0, AGPL-3.0 | https://www.keycloak.org, https://openbao.org, https://github.com/warp-tech/warpgate, https://github.com/dani-garcia/vaultwarden |
| OpenCanary, Canarytokens | デセプション | BSD-3, GPL-3.0 | https://github.com/thinkst |
| Prometheus, node_exporter, Grafana | SIEM 自体の監視 | Apache-2.0, AGPL-3.0 | https://prometheus.io, https://grafana.com/oss/grafana/ |
| GLPI, NetBox, CISO Assistant, Oxidized | 資産、IPAM、GRC、設定バックアップ | GPLv3, Apache-2.0, AGPL-3.0, Apache-2.0 | https://glpi-project.org と各プロジェクト |
| Unbound, Sysmon for Linux, ClamAV, YARA, Rspamd, parsedmarc | DNS RPZ、ホストのテレメトリ、マルウェア、メール | BSD-3, MIT (EULA), GPLv2, BSD-3, Apache-2.0, Apache-2.0 | 各プロジェクト |
| Harbor, Dependency-Track, Syft, Semgrep CE, OWASP ZAP, Nuclei, DefectDojo | サプライチェーンと AppSec | Apache-2.0, Apache-2.0, Apache-2.0, LGPL-2.1, Apache-2.0, MIT, BSD-3 | 各プロジェクト |
| MITRE Caldera, ATT&CK Navigator, Atomic Red Team, GoPhish | パープルチーム（GoPhish：**最終リリースは 2022 年、メンテナンスは少ない**） | Apache-2.0, Apache-2.0, MIT, MIT | 各プロジェクト |
| Lynis, UFW, auditd, fail2ban, AppArmor, unattended-upgrades | OS のハードニングと監査 | GPL 系 | ディストリビューションのリポジトリ |
| Docker Engine + Compose | コンテナー化したロールのランタイム | Apache-2.0 | https://docs.docker.com/engine/ |
| FastAPI, Uvicorn, cryptography, paramiko, SQLite | ブートストラップサーバー | MIT / BSD / Apache-2.0 / LGPL / public domain | https://fastapi.tiangolo.com |
| Next.js, React, Tailwind CSS, shadcn/ui, lucide | Web コンソール | MIT | https://nextjs.org, https://ui.shadcn.com |

意図的に**使っていない**もの：HashiCorp Vault（2023 年から BSL、代わりに OpenBao）、MinIO コミュニティ版（2025 年末からメンテナンスモード、代わりに SeaweedFS）、Teleport v16 以降（大企業には商用ライセンスが必要、代わりに Warpgate）、Bitnami のイメージ（無料イメージは 2025 年に提供終了）、TheHive 5（オープンソースではなくなった）。

## セキュリティモデル

| 懸念 | Build Open SIEM の対策 |
|---|---|
| 初回利用時の信頼 | `install.sh` はブートストラップサーバーの TLS **公開鍵を固定**して取得し、その後スクリプトに埋め込まれた SHA-256 で内部 CA を検証します。 |
| 誰がインストールできるか | **インストールパスワード**（約 124 ビット）は PBKDF2 のハッシュとしてのみ保存され、有効期限（既定 72 時間）と、失敗が続いたときのロックアウトがあります。リモートインストールでは**マシンごとのワンタイムパスワード**を使い、メモリ上にのみ保持します。 |
| ノードの識別 | 各ノードは登録後に固有のランダムなトークン（SHA-256 で保存）を受け取り、ノードの完了時に**失効**します。 |
| ブートストラップサーバー上の保存データ | すべてのシークレットは **AES-256-GCM で暗号化**され、その鍵は**ディスクに書かれないボールトのパスフレーズ**から scrypt で導出されます。CA 鍵と TLS 鍵は暗号化された PKCS#8 です。リモートインストール用の SSH 認証情報は保存しません。 |
| ログとデータベース | イベントのメッセージは保存前に**マスク**され、テストではデータベースとログにパスワードが現れないことを確認します。 |
| シークレットの配布 | ノードが読めるのは自分のロールのシークレットと、連携のために共有される短い明示的なリストだけです。ノードは root のみ読めるコピーを `/etc/siem-installer/secrets/` に保持します。 |
| Web コンソール | TLS、ログインページ、**ランダムなユーザー名とパスワード**の admin と読み取り専用の viewer。セッションはサーバーのメモリ上（`HttpOnly`、`Secure`、`SameSite=Strict`、8 時間）。すべての変更に **CSRF の二重送信トークン**。Content-Security-Policy、`X-Frame-Options: SAMEORIGIN`、サードパーティのスクリプトやフォントなし。Next.js サーバーは 127.0.0.1 のみで待ち受け、FastAPI が唯一の入口で、未ログインの訪問者にはログインページだけを返します。 |
| ブートストラップのコンテナー | 非特権ユーザー、読み取り専用のルートファイルシステム、ケーパビリティなし、`no-new-privileges`。**ロックされた状態**で起動し、ボールトのパスフレーズは `siemctl unlock` で、一度読むと削除される tmpfs のファイルを通して渡されます。 |
| 内部通信 | 内部 CA の証明書を使用：クライアントごとの ACL 付き Kafka mTLS、フォワーダー（6514 はクライアント証明書が必須）、コンシューマー、OpenBao、Keycloak、Grafana、SeaweedFS。 |
| エージェントの登録 | マネージャーは 1515 で内部 CA の証明書を提示し、登録パスワードを要求します。エージェントはパスワードを送る前にその証明書を検証します。ブートストラップサーバーのワイプ後にテスト済み：正しい CA とパスワードなら登録でき、誤ったパスワードや別の CA は拒否されます。 |
| インストール後 | ノードはインベントリを保持し、トークンを破棄します。ブートストラップサーバーを参照するサービス設定はありません。撤去の手順でシークレットを引き継ぎ、サーバーをワイプします。 |
| ノード上の最小権限 | サービスは専用のシステムユーザーで動作します。`hardening-post` が設定と鍵を `0600/0640` にし、計画にない待ち受けポートを報告します。イメージが許す範囲で、コンテナーは `no-new-privileges` とケーパビリティの削除付きで動作します。 |

## OS ハードニング（CIS）

すべてのノードとブートストラップホストで既定で有効です（`[Y/n]`、スキップするには `--no-harden`）。`hardening` ロールはどのコンポーネントよりも**前**に、`hardening-post` は**後**に実行されます。制御項目は CIS Ubuntu Linux Benchmark の各セクションに従います（`/var/lib/siem-installer/hardening/controls.tsv` に記録）。

| CIS セクション | 制御 |
|---|---|
| 1.1.1 | あまり使われないファイルシステムモジュールを無効化（Level 2 では usb-storage も） |
| 1.2 | 自動セキュリティアップデート |
| 1.3 | AppArmor をインストールし enforce モードに |
| 1.5, 3.3 | カーネルとネットワークの sysctl |
| 2.x | 不要なサービスとクライアントを削除 |
| 4.x | UFW は受信を既定で拒否、SSH は常に許可、ロールのポートは信頼された CIDR からのみ |
| 5.1 | SSH：強い暗号、MaxAuthTries 4、アイドルタイムアウト、バナー、X11 なし、root は鍵のみ |
| 5.4, 7.1 | パスワードの有効期限、`umask 027`、アカウントファイルの権限 |
| 6.2, 6.3 | auditd のルール（Level 2 では変更不可） |

**締め出しの防止**：使用中の SSH ポートは常に許可され、リロード前に `sshd -t` が通る必要があり、パスワードログインは鍵がすでにあるときに `--ssh-key-only` を指定した場合にだけ無効化されます。**Docker プロファイル**：CIS Docker Benchmark の項目と、公開ポート向けの `DOCKER-USER` チェーン。**元に戻す**：`/usr/local/sbin/siem-hardening-undo`。**スコア**：適用前後の Lynis スコアをコンソールとレポートに表示します。

**モジュールごとのアプリケーションハードニング**の例：Prometheus はループバックのみで保持期間 30 日、Grafana は HTTPS とセキュアな Cookie と SSO、インデクサーのメモリロック、Kafka はクライアントごとの ACL と全経路 TLS、Vector はクライアント証明書を必須に、Keycloak のリダイレクト URI は HTTPS のみ、サービスは専用ユーザーと厳しいファイル権限で動作。

## 再起動後も復旧するサービス

- systemd ユニットには `Restart=on-failure`、`RestartSec=5s`、起動回数制限の保護、65,536 以上の `LimitNOFILE` を設定し、ユニットファイルは `0644` です。
- Docker にはログローテーションと `live-restore` を設定し、すべての Compose サービスに systemd ユニットと `restart: unless-stopped` を付けます。
- ファイアウォールのルールは起動時に再読み込みされます。`--no-wait` でインストールしたノードにはタイマー（`siem-finish.timer`）が付き、クラスターの完了時に仕上げを行います。
- systemd コンテナーでテスト済み：サービスの `kill -9` と再起動のどちらでもすべて復帰しました（10/10 チェック）。

## 連携とエンドツーエンド検証

ツールを設定するだけでは不十分です。無害な合成テストイベントを投入し、各フローで追跡します。結果は **verified**、**failed**、**pending**、**manual**（人手の作業が必要）のいずれかで表示され、failed も pending もないときだけクラスターは `COMPLETE` になります。

| フロー | 検証方法 |
|---|---|
| ノード -> フォワーダー -> Kafka -> マネージャー -> インデクサー | 一意の `SIEM-E2E-TEST` ノンスをノードでログに出し、それが `alerts.json` と `wazuh-alerts-*` に現れること |
| Wazuh -> DFIR-IRIS | 同じノンスが IRIS のアラートとして現れること |
| MISP -> Wazuh | 投入した TEST-NET-2 の IOC が CDB リストに現れること |
| Falco -> Wazuh | `/etc/shadow` を読む Pod が Wazuh で Falco のアラートを発生させること |
| Suricata -> Wazuh | testmynids.org へのリクエストが IDS のアラートを発生させること |
| OpenCanary -> Wazuh | ノンスのユーザー名でカナリアにログインするとアラートが発生すること |
| ノード -> Kafka（mTLS） | 別のノードからノンスを送信して読み戻すこと |
| アーカイブ -> S3 | アーカイブ用バケットのオブジェクトが保持期間の終了前に削除できないこと |
| Keycloak -> Grafana SSO、Velociraptor クライアント、node_exporter -> Prometheus | 検出が機能し、クライアントが登録され、すべてのターゲットが稼働していること |
| Shuffle のワークフロー、Wazuh ダッシュボードの OIDC、Canarytokens と parsedmarc | **manual** とし、具体的な次の手順を示します |

## トポロジーマップとレポート

**トポロジーマップ**（コンソールと `siemctl map`）：ソース、受信、キュー、検知、保存、コンソールを列に並べ、モジュールを下に置き、すべてのフローをポート付きで表示します。各ボックスには計画・インストール済み・正常なマシンの数が表示され、既存のコンポーネントは紫色です。ボックスをクリックすると、そのマシンと接続を確認できます。

**デプロイレポート**（Markdown と HTML、シークレットなし）：ノード、OS、ロール、デプロイモード、ハードニングと Lynis のスコア、ポート、URL、バージョン、ヘルスチェック、すべての連携の結果、インライン SVG のトポロジーマップ。オフラインで閲覧でき（CDN もスクリプトもなし）、引き継ぎパッケージに含まれます。

## ブートストラップサーバーの撤去

ブートストラップサーバーは一時的なものです。**Decommission**（コンソール）または `siemctl decommission check|package|openbao|wipe` で、依存も穴も残さずに取り除きます。

1. **チェック**：クラスターが完了していること、すべてのノードの仕上げが済んでいること（トークンが失効し、実行時にサーバーを呼ばない）、リモートインストールが動いていないこと、有効なノードトークンが残っていないこと、パッケージがダウンロード済みであること、レポートがあること、計画に OpenBao がある場合はシークレットが OpenBao にあること。
2. **引き継ぎパッケージ**：暗号化されたアーカイブ（AES-256、PBKDF2 600,000 回、あなたのパスフレーズ）で、すべてのシークレット、CA の証明書と鍵、発行済みの証明書、インベントリ、計画、イベントログ、レポート、マップを含みます。
3. **OpenBao**：同じシークレットと CA 鍵を OpenBao（KV v2、`<mount>/siem/...` 配下）にコピーします。クラスター自身のものでも既存のものでも構いません。
4. **ワイプ**：確認のためクラスター名を入力します。すべてのファイルをランダムなデータで上書きしてから削除し、サーバーは停止します。その後 `sudo ./install-bootstrap.sh --uninstall` を実行します。

その後、新しいエージェントはパッケージ（または OpenBao）の登録パスワードと CA を使い、マネージャーに直接登録します。テスト済み：ワイプ後に新しいエージェントが登録し、パッケージの CA でマネージャーを検証しました。誤ったパスワードと別の CA は拒否されました。

## Web コンソール

Next.js（サーバーレンダリング）と Tailwind CSS、shadcn/ui で作られ、ブートストラップのイメージに組み込まれて FastAPI の背後で提供されます。ページ：**Overview**、**Setup wizard**、**Install nodes**（SSH とスクリプトのエクスポート）、**Tools**、**Topology map**、**Report**、**Decommission**。レスポンシブ（スマートフォン、タブレット、デスクトップ）、ダーク・ライトテーマ、外部のフォントやスクリプトなし、再読み込みなしでライブ進捗を表示します。

## テスト済みの内容

サンドボックス：4 vCPU、Docker、上流の公式イメージ。実 VM はありません。テストスクリプトは [`tests/`](tests/) にあります。

| テスト | スクリプト | 結果 |
|---|---|---|
| ウィザード、パッケージ、依存関係、ブラウンフィールド、リモートインストールの保護、トポロジー、撤去の保護、CSRF、DB にシークレットがないこと | `api-wizard-test.py` | 44/44 合格 |
| すべてのエクスポートモード、グループ、オプション：`bash -n`、ShellCheck、プレースホルダーの埋め込み、バンドルの完全性、シークレットなし | `export-matrix-test.py` | 93 エクスポート、97 スクリプト、93/93 合格 |
| 実際の sshd コンテナーに対する SSH リモートインストール：ホスト鍵の固定、誤った鍵の拒否、パスワード認証と鍵認証、sudo、バッチ、リトライ、再開、対象に何も残らないこと、DB とログに認証情報がないこと | `remote-install-test.py` | 21/21 合格 |
| ファイアウォール：トポロジーからのルール、SSH の維持、ロールバックタイマー、Docker のポート、起動時の再読み込み、無効化スイッチ | `firewall-test.sh` | 25/25 合格 |
| サービスの耐障害性：`kill -9`、再起動、ファイアウォールの再読み込み、Compose のユニット | `service-resilience-test.sh` | 10/10 合格 |
| キューパイプラインの負荷段階テストと障害（マネージャー、ブローカー、フォワーダー） | `pipeline-rig.sh`, `pipeline-load-test.sh` | [容量とサイジング](#容量とサイジング) を参照：失われたイベント 0 |
| 6514 と Kafka に、証明書なしまたは別の CA で接続するクライアント | `cert-reject-test.sh` | 7/7 合格 |
| 実際の Kafka、Wazuh マネージャー、Prometheus、SeaweedFS S3 に対するブラウンフィールドのチェック（正常系と異常系） | `brownfield-test.py` | 12/12 合格 |
| 撤去：完了したクラスター、引き継ぎ、ワイプ、その後ブートストラップサーバーなしで新しいエージェントが登録 | `decommission-test.py` | 9/9 合格 |
| 公式イメージでの Wazuh の設定（クラウドモジュール、エージェントの CA チェック、ISM の保持期間、スナップショット） | `wazuh-images-check.sh` | 合格（以前のリリース） |
| 静的チェック：全スクリプトへの ShellCheck、pyflakes、コンソールの TypeScript ビルド | - | 問題なし |

サンドボックスではテストしていないもの（実 VM、カーネルへのアクセス、サンドボックスがブロックするホストが必要）：実際の Ubuntu と Debian の VM へのすべてのロールの完全なパッケージインストール、Kubernetes、Suricata/Zeek によるキャプチャ、フェーズ 3〜6 のツールの大部分。安定性テストは専用のマネージャーではなく 4 vCPU のサンドボックスで実行しました。systemd を使う実機の再起動、インデクサーノードの喪失、スナップショットからの復元はテストしていません。これらは **ベータ** として扱い、まずラボで試してください。ラボでの結果を issue や pull request で共有していただけると大変助かります。

## 類似プロジェクトとの比較

| プロジェクト | 概要 | 関係 |
|---|---|---|
| [Wazuh installation assistant](https://documentation.wazuh.com/current/user-manual/reference/installation-utilities/installation-assistant.html) | `config.yml` から Wazuh をインストールする公式スクリプト | **再利用**：Build Open SIEM は各 Wazuh ノードでこれを実行し、`config.yml` と証明書を一元的に生成します。 |
| [Security Onion 2.4](https://docs.securityonion.net/en/2.4/release-notes.html) | Elastic スタック上の、独自 ISO による完全な NSM/SOC ディストリビューション | 優れたアプライアンスです。Build Open SIEM は標準の Ubuntu/Debian VM 上に Wazuh を中心として各分野の優れたツールを導入し、キュー、OpenSearch のストレージ、NSM 以外の多くのツールを備えます。 |
| [SELKS / Clear NDR Community](https://github.com/StamusNetworks/SELKS) | Suricata ベースの NDR ディストリビューション | `sensor` ロールとだけ重なります。 |
| コミュニティの "SOC stack" リポジトリ | 単一ホストの Docker Compose によるラボ | Build Open SIEM は複数ノードの本番構成、キュー、ハードニング、検証、引き継ぎを対象とします。 |

## スクリーンショット

| | |
|---|---|
| ![Overview](docs/screenshots/01-overview.png) 概要：ロール、マシン、インストールコマンド、イベントログ | ![Setup wizard](docs/screenshots/02-wizard.png) 段階ごとのセットアップウィザード |
| ![Tools](docs/screenshots/03-tools-packages.png) カテゴリ別のツール（Minimal パッケージに印付き） | ![Remote install](docs/screenshots/04-remote-install.png) SSH によるリモートインストール |
| ![Topology map](docs/screenshots/05-topology-map.png) トポロジーマップ | ![Decommission](docs/screenshots/07-decommission.png) 撤去前のチェック |
| ![Report](docs/screenshots/06-report.png) デプロイレポート | ![Dark theme](docs/screenshots/08-overview-dark.png) ダークテーマ |
| ![Mobile](docs/screenshots/10-mobile-overview.png) スマートフォン | ![Login](docs/screenshots/00-login.png) ログイン |
| ![Kafka node](docs/screenshots/terminal-node-kafka.png) ターミナルでのノードのインストール | ![Docker bootstrap](docs/screenshots/terminal-docker-bootstrap.png) `install-bootstrap.sh` の出力（パスワードは伏せ字） |

デプロイレポートのサンプルは [docs/sample-report/](docs/sample-report/deployment-report.md) にあります。

## ロードマップと既知の制限

- Wazuh 5.0 への対応（新しいインストーラーのパス、Filebeat なし）。このリリースはメンテナンス中の 4.14 系を対象としています。
- RHEL/Rocky への対応、エアギャップ環境向けのミラー。
- すべてのロールに対する実 VM での CI（Vagrant またはクラウド）。
- `large` 向けの専用クラスターマネージャー用インデクサーノードとホット/ウォームの階層化。
- Shuffle のワークフローの自動作成、Wazuh ダッシュボード、Warpgate、MISP への OIDC。
- GoPhish は網羅性のために含めていますが、上流は 2022 年以降リリースがありません。

## コントリビューション、セキュリティ、ライセンス

- コントリビューション：[CONTRIBUTING.md](CONTRIBUTING.md) と [行動規範](CODE_OF_CONDUCT.md) を参照してください。
- 脆弱性：[SECURITY.md](SECURITY.md) に従ってください。公開の issue は作成しないでください。
- 変更履歴：[CHANGELOG.md](CHANGELOG.md)。
- ライセンス：[Apache-2.0](LICENSE)。インストーラーはインストールするツールのコードを含まず、変更もしません。各ツールはそれぞれのライセンスに従います。

**キーワード**：オープンソース SIEM、SOC の自動化、Wazuh クラスターのインストーラー、Kafka のログキュー、XDR、脅威検知、インシデントレスポンス、DFIR、脅威インテリジェンス、Suricata、Zeek、Falco、Kubernetes セキュリティ、CIS ベンチマークのハードニング、DevSecOps、リモートインストール、ホームラボから本番まで。

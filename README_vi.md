# Build Open SIEM

[English](README.md) | **Tiếng Việt** | [简体中文](README_zh-CN.md) | [日本語](README_ja.md) | [한국어](README_ko.md)

Hướng dẫn sử dụng từng bước (bản 0.5.0): [docs/user-guide_vi.md](docs/user-guide_vi.md)

**Triển khai trọn bộ SIEM, XDR và SOC mã nguồn mở (Wazuh, Kafka, Vector, SeaweedFS, Suricata, Zeek, MISP, Shuffle, DFIR-IRIS, Velociraptor, Keycloak, OpenBao, Falco, Kyverno và hơn 30 công cụ khác) trên VM thông thường, từ một máy chủ bootstrap tạm thời: trình hướng dẫn cài đặt theo từng giai đoạn, gói Minimal / Full / Custom, mọi log đi qua hàng đợi Kafka, cài từ xa qua SSH, hardening theo CIS, tường lửa máy chủ tùy chọn, kiểm chứng đầu cuối, bản đồ topology trực tiếp, báo cáo cuối cùng và gỡ bỏ máy chủ bootstrap một cách an toàn.**

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
![Version](https://img.shields.io/badge/version-0.2.1-informational)
![Target OS](https://img.shields.io/badge/target-Ubuntu%2022.04%20%7C%2024.04%20%7C%20Debian%2012-E95420?logo=ubuntu&logoColor=white)
![Bootstrap](https://img.shields.io/badge/bootstrap-FastAPI%20%2B%20SQLite-009688?logo=fastapi&logoColor=white)
![Console](https://img.shields.io/badge/console-Next.js%20%2B%20Tailwind%20%2B%20shadcn%2Fui-000000?logo=nextdotjs&logoColor=white)
![Hardening](https://img.shields.io/badge/hardening-CIS%20L1%2FL2-success)
![Status](https://img.shields.io/badge/status-beta-orange)

---

## Mục lục

- [Vì sao có dự án này](#vì-sao-có-dự-án-này)
- [Cách hoạt động](#cách-hoạt-động)
- [Tính năng](#tính-năng)
- [Chạy được ở đâu](#chạy-được-ở-đâu)
- [Bắt đầu nhanh](#bắt-đầu-nhanh)
- [Trình hướng dẫn cài đặt](#trình-hướng-dẫn-cài-đặt)
- [Các gói: Minimal, Full, Custom](#các-gói-minimal-full-custom)
- [Bạn đã có sẵn một phần (brownfield)](#bạn-đã-có-sẵn-một-phần-brownfield)
- [Cài đặt các node](#cài-đặt-các-node)
  - [Cài từ xa qua SSH](#cài-từ-xa-qua-ssh)
  - [Script xuất ra](#script-xuất-ra)
  - [Tường lửa máy chủ (tùy chọn)](#tường-lửa-máy-chủ-tùy-chọn)
- [Đường đi của log: mọi thứ qua hàng đợi](#đường-đi-của-log-mọi-thứ-qua-hàng-đợi)
- [Năng lực xử lý và định cỡ](#năng-lực-xử-lý-và-định-cỡ)
- [Thành phần và vai trò](#thành-phần-và-vai-trò)
- [Phần mềm mã nguồn mở được dùng](#phần-mềm-mã-nguồn-mở-được-dùng)
- [Mô hình bảo mật](#mô-hình-bảo-mật)
- [Hardening hệ điều hành (CIS)](#hardening-hệ-điều-hành-cis)
- [Dịch vụ tự chạy lại sau khi khởi động lại](#dịch-vụ-tự-chạy-lại-sau-khi-khởi-động-lại)
- [Tích hợp và kiểm chứng đầu cuối](#tích-hợp-và-kiểm-chứng-đầu-cuối)
- [Bản đồ topology và báo cáo](#bản-đồ-topology-và-báo-cáo)
- [Gỡ bỏ máy chủ bootstrap](#gỡ-bỏ-máy-chủ-bootstrap)
- [Giao diện web](#giao-diện-web)
- [Những gì đã được kiểm thử](#những-gì-đã-được-kiểm-thử)
- [So sánh với các dự án tương tự](#so-sánh-với-các-dự-án-tương-tự)
- [Ảnh chụp màn hình](#ảnh-chụp-màn-hình)
- [Lộ trình và giới hạn đã biết](#lộ-trình-và-giới-hạn-đã-biết)
- [Đóng góp, bảo mật và giấy phép](#đóng-góp-bảo-mật-và-giấy-phép)

Kiến trúc đầy đủ, các quyết định thiết kế và kế hoạch triển khai theo giai đoạn nằm trong [docs/deployment-plan.md](docs/deployment-plan.md) (tiếng Anh).

## Vì sao có dự án này

Dựng một bộ công cụ bảo mật mã nguồn mở không phải là phần khó. Phần khó là nối 20 đến 40 công cụ với nhau trên nhiều máy chủ, giữ chứng chỉ và mật khẩu nhất quán, hardening từng máy, chứng minh log thực sự tới nơi và không bao giờ bị âm thầm bỏ đi, rồi ghi lại những gì đã dựng. Build Open SIEM biến việc đó thành một quy trình lặp lại được:

1. Khởi động một **máy chủ bootstrap** nhỏ bằng một lệnh (Docker). Nó in ra thông tin đăng nhập web ngẫu nhiên một lần duy nhất.
2. Trong **trình hướng dẫn cài đặt**, định cỡ cụm theo từng giai đoạn: lõi Wazuh, rồi hàng đợi log, rồi tính sẵn sàng cao (HA), rồi các module. Cho nó biết bạn đang chạy sẵn những gì, nó sẽ tích hợp thay vì cài lại.
3. Cài từng máy **qua SSH ngay trên giao diện web**, hoặc bằng **script tải về**, hoặc bằng một lệnh `curl` chạy trên máy đó.
4. Máy chủ bootstrap là **điểm hẹn**: nó cấp chứng chỉ, các bí mật được sinh ra và địa chỉ của các dịch vụ khác, rồi chờ đến khi mọi node và mọi tích hợp đều được kiểm chứng.
5. Khi mọi thứ xanh, nó viết **báo cáo triển khai** kèm **bản đồ topology**, bạn lấy **gói bàn giao** đã mã hóa (và một bản trong OpenBao), rồi **xóa máy chủ bootstrap**. Hệ thống đang chạy không còn phụ thuộc vào nó, và agent mới vẫn enroll được.

## Cách hoạt động

```mermaid
flowchart LR
  subgraph B[Máy chủ bootstrap - tạm thời]
    UI[Giao diện web<br/>Next.js, render phía server]
    API[FastAPI API]
    DB[(SQLite: kế hoạch, trạng thái, sự kiện<br/>bí mật AES-256-GCM)]
    CA[CA nội bộ<br/>khóa được mã hóa]
  end
  OP[Người vận hành] -- trình duyệt: wizard, cài từ xa, bản đồ --> UI --> API
  OP -- siemctl --> API
  API -- SSH: tải lên installer + mật khẩu dùng một lần --> N
  N[Các node] -- đăng ký, chứng chỉ, bí mật, địa chỉ peer, tiến độ, health --> API
  subgraph Đường đi của log
    S[Nguồn log] --> F[Vector forwarder] --> K[(Kafka siem-logs)] --> C[Queue consumer trên từng manager] --> M[Wazuh manager] --> I[(Wazuh indexer)]
    F -. lưu trữ log thô .-> O[(SeaweedFS S3<br/>Object Lock)]
    I -. snapshot .-> O
  end
```

Luồng cài đặt trên mỗi node:

```mermaid
sequenceDiagram
  participant N as Node (root)
  participant B as Bootstrap
  N->>B: GET /install.sh (ghim public key TLS)
  N->>B: GET /api/v1/plan (mật khẩu cài đặt)
  N->>N: chọn role, hardening [Y/n], tường lửa [y/N], đường đi log
  N->>B: POST /register -> token của node, tên role
  N->>B: GET bundle (lib + script role, kiểm tra sha256)
  loop từng role: common, hardening, các role..., hardening-post, firewall
    N->>B: tiến độ từng bước (hiện trực tiếp trên giao diện)
    N->>B: chứng chỉ / bí mật / địa chỉ peer khi cần
    N->>B: health check + kiểm tra tích hợp
  end
  N->>B: hỏi trạng thái cụm cho đến khi COMPLETE
  N->>N: lưu inventory, bỏ token: không còn phụ thuộc
```

## Tính năng

- **Trình hướng dẫn cài đặt theo giai đoạn** trên giao diện web và trong `siemctl design`: core, queue, HA, modules. Mỗi giai đoạn được khóa theo thứ tự; mở khóa một giai đoạn sẽ mở khóa các giai đoạn sau. Preset kích cỡ chỉ điền sẵn số lượng; mọi số lượng vẫn sửa được.
- **Các gói**: **Minimal** (SIEM hoàn chỉnh nhỏ nhất), **Full** (mọi công cụ), **Custom** (chọn từng công cụ). Giao diện và `siemctl tools --package` hiển thị chính xác các công cụ mỗi gói sẽ cài, chia theo nhóm, cùng số máy, vCPU, RAM và đĩa cần dùng.
- **Brownfield**: với từng thành phần, hỏi "đã có sẵn chưa?". Nhập địa chỉ và thông tin đăng nhập, kiểm tra kết nối, và nhận cấu hình cần áp dụng ở phía hệ thống của bạn (topic, user và ACL của Kafka; scrape job của Prometheus; queue consumer của Wazuh...).
- **Mọi log đi qua hàng đợi.** Nguồn log -> Vector forwarder -> Kafka (RF 3, min ISR 2, 7 ngày) -> consumer trên từng Wazuh manager -> Wazuh, có một pacer trên mỗi manager để Wazuh không bao giờ bị nạp nhanh hơn tốc độ nó phân tích được. Các luồng không thể đi qua hàng đợi được liệt kê kèm lý do.
- **Cài từ xa qua SSH** từ giao diện hoặc `siemctl remote`: kiểm tra và ghim host key ở lần đầu, thông tin đăng nhập chỉ nằm trong bộ nhớ, cài theo lô có thử lại và chạy tiếp, hộp thoại xác nhận cho mỗi lần cài.
- **Hardening CIS bật mặc định** (`[Y/n]`) trên mọi node và trên máy bootstrap; hardening ứng dụng theo từng module; **danh sách cho phép nftables tùy chọn** dựng từ topology (`[y/N]`), không thể cắt phiên SSH của bạn.
- **Dịch vụ chuẩn production**: unit systemd có chính sách khởi động lại, dịch vụ Docker `unless-stopped` và live restore, xoay vòng log, giới hạn file; mọi thứ tự chạy lại sau khi bị crash hay khởi động lại máy.
- **Các công cụ được nối với nhau, rồi chứng minh là chạy được** bằng sự kiện giả lập qua từng luồng. Cụm chỉ `COMPLETE` khi mọi node và mọi tích hợp đều đạt.
- **Bản đồ topology** trên giao diện và dạng SVG độc lập trong báo cáo và gói bàn giao.
- **Gỡ bỏ an toàn**: kiểm tra, gói bàn giao mã hóa, sao chép bí mật và khóa CA sang OpenBao, rồi xóa sạch bằng cách ghi đè mọi file.
- **Wazuh 4.14 hoặc 5.0**: chọn một lần cho mỗi cụm trong trình hướng dẫn (`wazuh_major`). Cụm Wazuh 5 đăng ký agent bằng token qua 1517 và đóng 1514/1515, mỗi manager có một agent Wazuh 5 cục bộ đọc hàng đợi, và các data stream được đặt thời gian lưu; những gì Wazuh 5 chưa làm được thì bị từ chối hoặc ghi là làm tay ([hướng dẫn sử dụng, mục 13](docs/user-guide_vi.md#13-wazuh-414-hay-wazuh-50)).
- **Giao diện mới**: Next.js render phía server, Tailwind CSS, shadcn/ui, responsive, giao diện tối và sáng, chống CSRF, header bảo mật nghiêm ngặt.
- **Xuất script** theo từng công cụ, theo nhóm hoặc gộp tất cả, có ghi tên, công dụng và nhóm của từng công cụ ngay trong script.
- **Chạy ở bất cứ đâu**: VM thông thường trên mọi hypervisor hay cloud; SeaweedFS là kho đối tượng mặc định; không cần IP ảo, không cần Kubernetes cho các công cụ SOC.

## Chạy được ở đâu

| Máy | Hỗ trợ | Ghi chú |
|---|---|---|
| Node đích | **Ubuntu 22.04 LTS, Ubuntu 24.04 LTS, Debian 12**, x86_64, cài mới | Chạy với quyền root (hoặc user có sudo khi cài từ xa). Hệ điều hành khác bị từ chối, trừ khi dùng `--skip-os-check`. Cần internet ra ngoài hoặc mirror để tải gói và image. |
| Máy chủ bootstrap | Linux bất kỳ có Docker Engine và Compose v2 (script tự cài trên Ubuntu và Debian) | 2 vCPU, 2 GB RAM. Mọi node phải kết nối được tới nó qua TCP 8443. Chỉ dùng tạm. |
| Nơi chạy | VMware, Proxmox, Hyper-V, KVM, máy vật lý, hoặc cloud bất kỳ | Không phụ thuộc dịch vụ cloud nào: không cần load balancer có quản lý, không cần IP ảo, không cần kho đối tượng của cloud. Agent nhận danh sách mọi manager; thiết bị được khai báo các forwarder. |
| Lưu trữ đối tượng | Mặc định là SeaweedFS (được cài, S3 có Object Lock); hoặc S3 bất kỳ bạn đã có; hoặc đường dẫn NFS cho snapshot | Snapshot trên NFS chạy được nhưng **không chống xóa**: trình cài đặt sẽ cảnh báo, vì ransomware có quyền root trên một node có thể xóa chúng. |

## Bắt đầu nhanh

### 1. Khởi động máy chủ bootstrap (Docker, một lệnh)

```bash
git clone https://github.com/HadesNull123/build-open-siem.git
cd build-open-siem
sudo ./install-bootstrap.sh --preset small --package minimal     # --url https://10.0.0.5:8443, --no-wizard, --plan my-plan.json
```

Script cài Docker và Compose v2 nếu còn thiếu, hardening máy bootstrap (hỏi `[Y/n]`, mặc định là có), build image, khởi tạo cụm, chạy container và mở khóa nó. Nó in ra **một lần duy nhất**:

- địa chỉ **giao diện web** (`https://<bootstrap>:8443/login`) kèm username và mật khẩu **admin** ngẫu nhiên, và một tài khoản **viewer** chỉ được xem,
- **mật khẩu cài đặt** dùng để nhập trên các node (mặc định hết hạn sau 72 giờ),
- **passphrase của vault**: hãy lưu nó trong trình quản lý mật khẩu. Bạn cần nó sau khi khởi động lại (`sudo ./install-bootstrap.sh --unlock`) và khi bàn giao.

Máy chủ chỉ giữ bản băm của các mật khẩu này, và container khởi tạo chạy với `--rm`, nên các giá trị không nằm lại trong log của Docker. Lỡ quên mật khẩu? `docker exec -it siem-bootstrap siemctl reset-password admin|viewer|install`.

<details>
<summary>Không dùng Docker (Python venv + systemd)</summary>

```bash
sudo ./server/setup-bootstrap.sh          # tạo venv /opt/build-open-siem + siemctl
sudo siemctl init --preset small --package minimal --wizard
sudo siemctl serve                        # hỏi passphrase của vault; không có nó thì không giải mã được gì
```

</details>

### 2. Hoàn tất kế hoạch trong trình hướng dẫn

Mở giao diện, vào **Setup wizard**: khóa từng giai đoạn, rồi bấm **Apply**. Các node không thể đăng ký trước khi kế hoạch được áp dụng. Làm tương tự trên dòng lệnh:

```bash
docker exec -it siem-bootstrap siemctl design show
docker exec -it siem-bootstrap siemctl design package full          # hoặc minimal / custom
docker exec -it siem-bootstrap siemctl design counts wazuh-server=2,kafka=3
docker exec -it siem-bootstrap siemctl design lock core              # rồi queue, ha, modules
docker exec -it siem-bootstrap siemctl design apply
```

### 3. Cài các node

Từ trang **Install nodes** trên giao diện (qua SSH, hoặc tải script về), hoặc chạy trên từng máy:

```bash
curl -fsS -k --pinnedpubkey 'sha256//<pin hiển thị trên giao diện>' https://<bootstrap>:8443/install.sh -o /tmp/siem-install.sh
sudo bash /tmp/siem-install.sh
```

`-k` chỉ bỏ qua bước kiểm tra tên CA cho lần tải đầu tiên này; `--pinnedpubkey` vẫn từ chối mọi máy chủ có public key không khớp, và sau đó script kiểm tra CA bằng SHA-256 trước khi làm bất cứ việc gì khác.

### 4. Theo dõi, kiểm chứng, bàn giao, xóa

Theo dõi tiến độ ở **Overview** và **Topology map**. Khi cụm ở trạng thái `COMPLETE`, mở **Decommission**: tải gói bàn giao, sao chép bí mật sang OpenBao, rồi xóa sạch. Sau đó `sudo ./install-bootstrap.sh --uninstall` gỡ container, volume và image.

## Trình hướng dẫn cài đặt

Trình hướng dẫn bắt buộc một thứ tự, để khi sinh cấu hình cho mỗi công cụ phía sau thì mọi thông tin đã được chốt, nhưng vẫn linh hoạt bên trong từng giai đoạn:

| Giai đoạn | Bạn quyết định gì | Khóa được khi |
|---|---|---|
| 1. **Lõi Wazuh** | Số indexer, manager, dashboard; hoặc "tôi đã có Wazuh" | Số lượng hợp lệ (1 hoặc ít nhất 3 indexer, ít nhất 1 manager và 1 dashboard) |
| 2. **Hàng đợi log và lưu trữ** | Số broker Kafka, Vector forwarder, node SeaweedFS; hoặc Kafka và S3 bạn đã có | Kafka có 1 (lab) hoặc từ 3 broker trở lên; kho lưu trữ đã có chỗ |
| 3. **Tính sẵn sàng cao** | Mọi điểm lỗi đơn còn lại: thêm máy ở giai đoạn trước, hoặc chấp nhận rõ ràng | Mỗi điểm đã được khắc phục hoặc chấp nhận |
| 4. **Module** | Gói (Minimal, Full, Custom), số lượng của từng công cụ, công cụ phía máy chủ (agent, Sysmon, ClamAV/YARA, GLPI agent, module cloud) | Đủ các công cụ bắt buộc (tự được thêm vào) |

- Các giai đoạn khóa theo thứ tự. **Mở khóa một giai đoạn sẽ mở khóa mọi giai đoạn sau**, vì chúng phụ thuộc vào nó.
- **Preset** (`lab`, `small`, `medium`, `large`) chỉ điền sẵn số lượng. Đổi số nào cũng được; phần ước tính tự cập nhật.
- **Phụ thuộc** được tự giải quyết: chọn Shuffle, IRIS hay MISP sẽ kéo theo những gì chúng cần; giao diện cho biết vì sao mỗi công cụ được thêm vào. Những công cụ chạy tốt hơn khi đi cùng nhau chỉ được gợi ý, không bắt buộc.
- Kế hoạch được ghi khi bạn bấm **Apply**. Trước đó không node nào đăng ký được.

## Các gói: Minimal, Full, Custom

`siemctl tools --package minimal` (hoặc `full`) và trang **Tools** liệt kê mọi công cụ theo nhóm, kèm việc kế hoạch hiện tại làm gì với nó.

**Minimal: SIEM hoàn chỉnh nhỏ nhất.** Mọi log đều được thu thập, xếp hàng, phân tích, lưu trữ, lưu bản ghi-một-lần, và chính SIEM cũng được giám sát.

| Nhóm | Công cụ | Vì sao có trong Minimal |
|---|---|---|
| Lõi SIEM | Wazuh indexer (OpenSearch) | Lưu cảnh báo và sự kiện; không có nó thì không tìm kiếm được gì |
| Lõi SIEM | Wazuh manager | Bộ máy phát hiện: decoder, rule, enroll agent |
| Lõi SIEM | Wazuh dashboard | Giao diện mà analyst làm việc |
| Đường đi log và hàng đợi | Apache Kafka | Giữ mọi log trong 7 ngày, để một đợt tải dồn hay một manager ngừng không bao giờ làm mất dữ liệu |
| Đường đi log và hàng đợi | Vector forwarder | Nhận log syslog và HTTP rồi ghi vào hàng đợi |
| Đường đi log và hàng đợi | Lưu trữ đối tượng SeaweedFS | Giữ kho log thô (Object Lock) và snapshot của indexer để khôi phục |
| Giám sát chính SIEM | Prometheus + Grafana | Cảnh báo khi hàng đợi bị dồn, một nguồn log im lặng, đĩa sắp đầy hoặc một node ngừng |
| Trên các máy của bạn | Wazuh agent | Toàn vẹn file, đánh giá cấu hình, inventory và phản ứng chủ động trên từng máy |

**Full: mọi công cụ** trong mọi nhóm: cảm biến mạng (Suricata + Zeek), DNS RPZ, bảo mật mail, endpoint và DFIR (Velociraptor, Sysmon, ClamAV + YARA), threat intelligence (MISP), SOAR và quản lý vụ việc (Shuffle, DFIR-IRIS), lỗ hổng và AppSec (Greenbone, Prowler, Harbor, Dependency-Track, Semgrep, ZAP, Nuclei, DefectDojo), định danh và bí mật (Keycloak, OpenBao, Warpgate, Vaultwarden), đánh lừa (OpenCanary, Canarytokens), purple team (Caldera, ATT&CK Navigator, Atomic Red Team, GoPhish), tài sản và GRC (GLPI, NetBox, CISO Assistant, Oxidized), bảo mật Kubernetes (Falco, Kyverno, Trivy Operator, Kubescape, Velero).

**Custom**: bắt đầu từ Minimal rồi thêm hoặc bớt bất kỳ công cụ nào. Những công cụ cần thứ gì đó nằm ngoài cụm (cổng switch mirror, máy chủ mail, cụm Kubernetes, tài khoản cloud) sẽ ghi rõ điều đó.

Ước tính tài nguyên cho từng gói (lấy từ `siemctl design show`; role nặng có VM riêng, các role hàng đợi dùng chung VM ở lab và small, công cụ nhẹ được xếp chung trên VM 8 vCPU / 16 GB, không trùng cổng):

| Kích cỡ | Minimal: VM, vCPU, RAM, đĩa | Full: VM, vCPU, RAM, đĩa | Quy mô điển hình |
|---|---|---|---|
| `lab` | 4 VM, 10 vCPU, 26 GB, 0,6 TB | 14 VM, 62 vCPU, 128 GB, 2 TB | Dùng thử |
| `small` | 8 VM, 36 vCPU, 108 GB, 5,5 TB | 20 VM, 90 vCPU, 212 GB, 6,9 TB | ~100 VM, ~25 GB/ngày |
| `medium` | 16 VM, 86 vCPU, 276 GB, 13 TB | 32 VM, 148 vCPU, 394 GB, 14,7 TB | ~500 VM, ~100 GB/ngày |
| `large` | 29 VM, 168 vCPU, 888 GB, 36 TB | 52 VM, 250 vCPU, 1 TB, 38 TB | ~2.000 VM, ~300 GB/ngày |

Dung lượng đĩa đã gồm 90 ngày dữ liệu nóng trong indexer, 7 ngày trong Kafka và kho log thô trong SeaweedFS.

## Bạn đã có sẵn một phần (brownfield)

Với từng thành phần, trình hướng dẫn hỏi **"Đã có sẵn chưa?"**. Nếu có, role đó sẽ không được cài; bạn nhập địa chỉ và thông tin đăng nhập, bấm **Check connection**, và giao diện hiển thị **cấu hình cần áp dụng ở phía bạn**. Bí mật được đưa vào vault đã mã hóa (không bao giờ nằm trong kế hoạch hay báo cáo) và chỉ được giao cho các node cần chúng.

| Thành phần | Giai đoạn | Những gì được kiểm tra | Cấu hình sinh ra cho phía bạn |
|---|---|---|---|
| Wazuh (indexer, manager, dashboard) | core | 1514/1515 kết nối được, đăng nhập API và phiên bản, indexer kết nối được, chứng chỉ khớp với CA của bạn | Cài queue consumer lên các manager của bạn (`--role wazuh-queue-consumer`), cổng tường lửa, nơi agent enroll |
| Kafka (SASL/SCRAM qua TLS) | queue | Từng broker qua TLS, chứng chỉ được CA của bạn xác thực | Lệnh tạo topic (12 partition, RF 3, min ISR 2), user SCRAM, ACL nêu tên các forwarder và manager |
| Lưu trữ đối tượng S3 (MinIO, SeaweedFS, Ceph RGW, S3 trên cloud) | queue | Bucket lưu trữ có Object Lock, bucket snapshot truy cập được, khóa truy cập hợp lệ | Cấu hình bucket và khóa |
| Prometheus (+ Grafana) | modules | Endpoint ready, health của Grafana | Scrape job và target cho mọi node mới |
| MISP, DFIR-IRIS, Shuffle, Keycloak, OpenBao | modules | API với khóa, ping, host webhook, discovery của realm, health và token | Những gì cần tạo ở phía bạn (user, client, mount) |

Các công cụ có sẵn của bạn hiện màu tím trên bản đồ topology. Ví dụ: bạn đã chạy Wazuh và Prometheus. Trả lời có cho cả hai, chỉ cài hàng đợi, các forwarder và những module bạn muốn, chạy `--role wazuh-queue-consumer` trên các manager của bạn, rồi dán các scrape job vào Prometheus của bạn.

## Cài đặt các node

Ba cách, cách nào cũng kết thúc bằng cùng một bước đăng ký, phát hiện peer và kiểm chứng:

| Cách | Khi nào dùng |
|---|---|
| **Cài từ xa qua SSH** (giao diện hoặc `siemctl remote`) | Bạn có quyền SSH tới các máy từ máy chủ bootstrap |
| **Script xuất ra** (theo công cụ, theo nhóm hoặc gộp tất cả) | Môi trường có kiểm soát thay đổi; bạn tự chạy script |
| **`curl` trên node** | Máy lẻ, môi trường lab |

Mỗi lần cài, cài theo lô, chạy lại hay gỡ cài đặt đều hỏi xác nhận (hộp thoại trên giao diện; `y/N` trong `siemctl`, hoặc `--yes`).

### Cài từ xa qua SSH

- **Chỉ admin.** Nhập IP, cổng, user, mật khẩu hoặc private key (kèm passphrase), mật khẩu sudo (để trống nếu NOPASSWD) và các role cho từng máy.
- **Host key**: được lấy trước và hiện dưới dạng dấu vân tay SHA-256; bạn xác nhận (tin ở lần dùng đầu) hoặc truyền vào dấu vân tay bạn đã kiểm tra qua kênh khác (`--trust SHA256:...`). Key bị thay đổi sẽ bị từ chối.
- **Thông tin đăng nhập chỉ nằm trong bộ nhớ** trong suốt thời gian cài máy đó, không bao giờ được ghi vào cơ sở dữ liệu, log hay máy đích, và bị bỏ khi công việc kết thúc. Chạy lại sẽ hỏi lại.
- Trên máy đích: installer và một **mật khẩu cài đặt dùng một lần** (chỉ hợp lệ cho máy đó) được tải lên qua SFTP vào một thư mục tạm `0700`, chạy bằng `sudo`, rồi xóa đi. Không để lại gì: không key, không tài khoản, không mục sudoers.
- **Cài theo lô** có giới hạn số máy chạy cùng lúc, **thử lại** kết nối (3 lần), log trực tiếp cho từng máy, và **chạy tiếp** một máy bị lỗi từ bước cuối cùng đã xong.
- Mọi thao tác nằm trong audit log (ai, máy nào, role nào, kết quả); log đã được che bí mật.

```bash
siemctl remote install --host 10.0.0.21 --user ubuntu --roles wazuh-indexer --key ~/.ssh/id_ed25519 --key-passphrase
siemctl remote install --file machines.txt --concurrency 4 --firewall yes --admin-cidr 10.10.0.0/24
#   mỗi dòng trong machines.txt: host[:port] user role1,role2 [key=/path]
siemctl remote jobs
siemctl remote log <job-id>
```

### Script xuất ra

Từ **Install nodes -> Export scripts** hoặc `siemctl export-scripts`. Đầu mỗi script ghi tên, công dụng và nhóm của từng công cụ nó cài, để người chạy biết nó làm gì.

| Chế độ | Kết quả |
|---|---|
| `single` | Một script độc lập cho mỗi công cụ được chọn, đóng gói trong `.tar.gz` |
| `combined` | Một script cài một bộ công cụ đã chọn trên một máy (bị từ chối nếu trùng cổng) |
| `all` | Một script gộp tất cả với menu đầy đủ các role |
| `--group` | Các hệ thống định sẵn: `wazuh-all-in-one`, `identity-access`, `soar-ir`, `network-sensor`, `threat-intel`, `cloud-posture`, `kubernetes-security`, `asset-grc`, `devsecops`, `vuln-management`, `email-security`, `purple-team`, `monitoring` |

```bash
siemctl export-scripts --mode combined --roles kafka,log-pipeline --harden yes --firewall yes --admin-cidr 10.10.0.0/24 --out-dir ./scripts
siemctl export-scripts --mode single --group wazuh-all-in-one --out-dir ./scripts
siemctl export-scripts --mode single --roles openbao --versions latest --out-dir ./scripts
```

Các cờ hữu ích trên node: `--list`, `--role a,b`, `--harden/--no-harden`, `--cis-level 1|2`, `--firewall/--no-firewall`, `--admin-cidr`, `--ssh-key-only`, `--deploy-mode auto|native|docker`, `--ship-logs yes|no`, `--forwarder auto|vector-N|direct`, `--versions pinned|latest`, `--sources a,b`, `--force`, `--no-wait`, `--skip-os-check`, `--verbose`.

**Chạy lại và nâng cấp**: chạy lại trình cài đặt trên một node đã cài là an toàn: nó đăng ký lại bằng mật khẩu cài đặt, bỏ qua mọi bước đã xong và giữ nguyên các dịch vụ đang chạy. Để áp dụng một bản phát hành mới hơn cho node đã cài, chạy lại với `--force`, khi đó mọi bước được chạy lại bằng script mới (ví dụ, bản 0.2.1 chuyển các manager từ mỗi ngày một file spool sang một file duy nhất và đọc hết các file cũ trước). Thư mục dữ liệu bootstrap của bản cũ mở được ngay với máy chủ mới.

**Chế độ phiên bản**: `pinned` (mặc định) cài các phiên bản trong [`node/versions.env`](node/versions.env) mà bản phát hành này đã được kiểm thử. `latest` cài bản ổn định mới nhất của từng thành phần tại thời điểm cài (không bao giờ là bản pre-release); chế độ này chưa được kiểm thử, giao diện sẽ cảnh báo, và báo cáo ghi chính xác các phiên bản đã dùng. Wazuh vẫn ở nhánh 4.14.

### Tường lửa máy chủ (tùy chọn)

Được hỏi lúc cài, **tắt mặc định** (`[y/N]`, `--firewall`). Đây là một bảng nftables riêng (`inet siem_fw`), nằm cạnh các rule của UFW và Docker, được dựng từ topology:

| Loại cổng | Cho phép từ |
|---|---|
| Cổng nội bộ cụm (indexer, Kafka, OpenBao, S3, metrics, cluster Wazuh) | Chỉ các máy trong cụm |
| Cổng nhận log (agent 1514/1515, hoặc 1517 với Wazuh 5; syslog 6514/5514, HTTP 8088, DNS, honeypot) | Mạng nguồn log (`trusted_cidr`) và cụm |
| Cổng quản trị (giao diện web, SSH) | Mạng quản trị khai báo bằng `--admin-cidr`, và cụm |

Nó **không thể cắt phiên SSH của bạn**: kết nối đã thiết lập luôn được chấp nhận, cổng SSH đang dùng luôn được mở cho mạng quản trị, rule được kiểm tra trước khi nạp, và một bộ hẹn giờ rollback (`SIEM_FW_ROLLBACK_SECS`, mặc định 180 giây) sẽ gỡ rule đi trừ khi máy chủ bootstrap vẫn kết nối được tới node. Các cổng do Docker publish được lọc theo cổng đích gốc, nên Docker vẫn chạy bình thường. Rule được nạp lại khi khởi động máy (`siem-firewall.service`); `siem-firewall-off` gỡ chúng. Một health check khác báo mọi cổng đang lắng nghe mà kế hoạch không dự kiến.

## Đường đi của log: mọi thứ qua hàng đợi

```
nguồn log ──TLS──> Vector forwarder ──mTLS──> Kafka siem-logs ──mTLS──> queue consumer ──> spool pacer ──> file spool ──> logcollector ──> analysisd ──> indexer
 (syslog 6514/5514,  (buffer trên đĩa,          (RF 3, min ISR 2,          (Vector trên mỗi   (số dòng/giây    (một file,     (hàng đợi
  HTTP 8088, rsyslog  forwarder dự phòng        12 partition, 7 ngày,      manager, buffer    cố định, ngừng   làm rỗng khi   220.000)
  trên mọi node)      cho từng nguồn)           ACL theo từng client)      đĩa 1 GB)          đọc khi đầy)     đã đọc hết)
```

- **Mọi nguồn có thể xếp hàng đều được xếp hàng**, ở mọi kích cỡ, kể cả `lab`. Trên mỗi Wazuh manager, một consumer Vector (group `siem-managers`) đọc topic và chuyển các dòng log cho `siem-spool-pacer`, tiến trình duy nhất được ghi vào file spool của manager, mỗi giây ghi tối đa `manager_max_eps` dòng (mặc định 4.500). logcollector của Wazuh đọc file đó theo thứ tự. Khi log tới nhanh hơn, pacer ngừng đọc, buffer đĩa 1 GB của Vector đầy dần và Vector ngừng lấy log, nên phần dồn nằm lại trong Kafka thay vì bị Wazuh bỏ đi. Pacer làm rỗng file khi logcollector đã đọc hết (trên `spool_rotate_mb`, 1 GB). Với 3 manager trở lên, master (`wazuh-1`) không làm consumer, để dành sức cho API, việc enroll và các module cloud.
- **Mỗi nguồn log có một forwarder dự phòng**: rsyslog trên các node tự chuyển sang forwarder kế tiếp và giữ hàng đợi trên đĩa; thiết bị được khai báo hai địa chỉ forwarder. Không cần IP ảo.
- **Cảnh báo**: độ trễ hàng đợi vượt `queue_lag_alert_events` (mặc định 1.000.000), một nguồn log im lặng quá lâu, một forwarder hoặc consumer ngừng chạy, đĩa sắp đầy, manager bỏ sự kiện khi phân tích.
- **Lưu trữ**: các forwarder đồng thời ghi mọi sự kiện thô vào SeaweedFS (hoặc S3 của bạn) trong một bucket có **Object Lock** (`archive_lock_days`, mặc định 90 ngày, chỉ ghi một lần). Các indexer chụp snapshot hằng ngày vào một bucket có versioning.

Các luồng **không thể** đi qua hàng đợi, và lý do:

| Luồng | Đường đi | Vì sao không xếp hàng được | Thứ bảo vệ nó thay thế |
|---|---|---|---|
| Wazuh agent: toàn vẹn file, đánh giá cấu hình (SCA), inventory, phản ứng chủ động, enroll | Agent -> các manager (1514/1515) | Giao thức riêng của Wazuh giữa agent và manager; đây là đồng bộ trạng thái và lệnh, không phải dòng log | Hàng đợi cục bộ của agent (50.000 sự kiện), danh sách mọi manager, mã hóa của Wazuh |
| Module cloud (AWS, Azure, GCP, Microsoft 365, MS Graph, GitHub) | Do các module trên `wazuh-1` kéo về | Manager tự kéo từ API cloud theo nhịp của nó; phía cloud đã lưu sẵn log (S3, Pub/Sub, Log Analytics) | Thời gian lưu giữ của chính cloud; module tiếp tục từ vị trí cuối cùng |

Các dòng log trên máy (syslog, log ứng dụng, Suricata, Zeek, ClamAV/YARA, OpenCanary...) được rsyslog gửi qua các forwarder và hàng đợi, không qua agent, nên không bị gửi hai lần.

## Năng lực xử lý và định cỡ

Đo trong sandbox (image Wazuh 4.14.12 chính thức, Kafka 4.4.0, Vector 0.51.1; test dồn tải và sự cố chạy lại với Vector 0.63.0 ở bản 0.4.1, 4 vCPU dùng chung cho cả bộ thử; mỗi sự kiện là một dòng sshd sinh ra cảnh báo, trường hợp nặng nhất). Nguồn: `tests/pipeline-rig.sh`, `tests/pipeline-load-test.sh`.

| Tốc độ gửi, 30 giây | Tới nơi | Thời gian xả sau khi gửi xong | Bị Wazuh bỏ |
|---|---|---|---|
| 1.000 sự kiện/giây | 30.000 / 30.000 | ~10 giây | 0 |
| 3.000 sự kiện/giây | 90.000 / 90.000 | ~10 giây | 0 |
| 6.000 sự kiện/giây | 180.000 / 180.000 | ~11 giây | 0 |
| 9.000 sự kiện/giây (giới hạn 3.000 mỗi manager) | 270.000 / 270.000 | 12 giây | 0 |

Ba phát hiện đã quyết định các giá trị mặc định:

- **Wazuh âm thầm bỏ log khi bị nạp nhanh hơn tốc độ phân tích.** Khi đặt giới hạn mỗi manager quá cao (5.000 sự kiện/giây cho hai manager dùng chung 4 vCPU), tốc độ gửi từ 9.000 sự kiện/giây trở lên khiến analysisd bỏ khoảng 20 % sự kiện trong khi Kafka không hề báo độ trễ. Một manager 4 vCPU riêng phân tích khoảng 6.500 sự kiện/giây (đã đo trước đây); giới hạn mặc định **4.500 sự kiện/giây mỗi manager** là khoảng 70 % mức đó. Health check "analysis engine drops under 0.1 %" sẽ chuyển đỏ nếu một manager quá nhỏ.
- **logcollector không tự giới hạn tốc độ.** `logcollector.max_lines` không phải là giới hạn tốc độ: 300.000 dòng dồn trong spool được đọc với khoảng 7.400 dòng/giây và analysisd bỏ khoảng một phần ba. Từ 0.2.1, giới hạn được áp trước spool bởi `siem-spool-pacer`: nó ghi tối đa `manager_max_eps` dòng mỗi giây và ngừng đọc từ Vector khi đi trước, nên phần dồn chờ trong Kafka. Cùng đợt dồn 300.000 dòng giờ tới nơi đầy đủ.
- **Hàng đợi mặc định của logcollector (1.024 dòng) bỏ dòng** ở mức vài nghìn sự kiện/giây, và một file spool được tạo sau khi logcollector chạy sẽ được đọc từ vị trí lúc logcollector thấy nó lần đầu (có thể muộn tới 64 giây). Bộ cài đặt `logcollector.queue_size=220000` và `only-future-events no`, tạo sẵn file spool trước khi logcollector chạy, và kiểm tra các bộ đếm log bị bỏ.

Kiểm thử sự cố (cùng bộ thử):

| Kiểm thử | Kết quả |
|---|---|
| Tắt một manager và consumer của nó trong 60 giây khi đang xả 60.000 sự kiện | 60.000 / 60.000 tới nơi, phần còn lại xong trong 4 giây sau khi khởi động lại; 0 bị bỏ |
| Tắt một broker Kafka khi đang gửi 60.000 sự kiện | 60.000 / 60.000 tới nơi dù broker vẫn tắt (min ISR 2 trên RF 3); broker quay lại nhóm bản sao đồng bộ |
| Tắt một forwarder khi đang nhận | Mọi sự kiện nó đã nhận đều tới nơi (buffer trên đĩa + xác nhận); bộ gửi thử không có cơ chế chuyển dự phòng, còn node thật sẽ chuyển sang forwarder dự phòng |
| Client không có chứng chỉ, hoặc có chứng chỉ từ CA khác, trên 6514 và Kafka | Đều bị từ chối; không có gì tới manager (7/7 kiểm tra) |

Kiểm thử độ ổn định cho 0.2.1 (cùng bộ thử, đếm theo mã sự kiện duy nhất, giao ít nhất một lần):

| Kiểm thử | Kết quả |
|---|---|
| Tải đều 3.000 sự kiện/giây trong 30 phút (5,4 triệu sự kiện) | Wazuh không bỏ sự kiện nào, không container nào khởi động lại, bộ nhớ phẳng (manager ~940 MiB, consumer ~60 MiB, forwarder ~45 MiB, broker Kafka trong heap 512 MiB); phát hiện lỗi mất dòng lúc khởi động spool, đã sửa trong 0.2.1 |
| Tải đều 3.000 sự kiện/giây trong 10 phút có pacer (1,8 triệu sự kiện) | 1.800.000 / 1.800.000, 0 bị bỏ, xả xong 6 giây sau khi gửi, không container nào khởi động lại |
| Dồn 300.000 sự kiện một lúc | 300.000 / 300.000, 0 bị bỏ, xong trong 66 giây (trước 0.2.1: mất khoảng một phần ba) |
| Tắt đột ngột (SIGKILL) một manager và consumer của nó trong 60 giây khi đang xả 100.000 sự kiện | 100.000 / 100.000, phần còn lại xong 13 giây sau khi bật lại; 383 dòng được giao hai lần |
| Khởi động lại mọi container khi đang xả 100.000 sự kiện | 100.000 / 100.000, phần còn lại xong trong 5 giây; một lần chạy trước mất 733 sự kiện mà Wazuh đang xử lý lúc bị dừng |
| Cài mới bootstrap bằng Docker, wizard theo giai đoạn, gói Minimal và Full | Cả hai đều apply được (8 máy / 36 vCPU và 20 máy / 90 vCPU); sau khi khởi động lại, server chờ khoá cho tới khi nhập passphrase |
| Nâng cấp thư mục dữ liệu bootstrap từ 0.1.x (13f75aa) | 12 / 12 kiểm tra |
| Chạy lại bộ cài trên node đã cài (script xuất ra, container) | Cả hai lần chạy lại thoát 0, bỏ qua các bước đã xong (30 và 8), Kafka vẫn chạy, cụm vẫn COMPLETE; cơ sở dữ liệu và log server không chứa mật khẩu cài đặt hay passphrase của kho bí mật |

Chạy lại ở bản 0.4.1 với Vector 0.63.0 (bản được ghim): dồn 20.000 sự kiện cùng lúc nhận đủ 20.000 / 20.000 cả ba lần (Vector 0.64.0 mất 3 đến 40 % với cùng mức dồn, nên không dùng); tắt một broker khi đang gửi, 100.000 / 100.000; tắt một manager và consumer của nó khi đang xả 200.000 sự kiện, **190.191 / 200.000**: 9.809 dòng bị mất nằm trong hàng đợi phân tích của manager khi bài test khởi động lại Wazuh 20 giây sau khi máy lên lại (kho lưu trữ log gốc vẫn giữ chúng). Khởi động lại Wazuh khi spool còn tồn có thể mất phần analysisd đang giữ, nên hãy khởi động lại manager khi độ trễ hàng đợi thấp.

Cần chuẩn bị gì (trung bình 300 byte mỗi sự kiện, đỉnh khoảng gấp 3 lần trung bình):

| Preset | Lượng log mỗi ngày | Tốc độ trung bình | Số manager | Đánh giá |
|---|---|---|---|---|
| `small` | ~25 GB | ~1.000/giây | 1 x 4.500/giây | Đủ, kể cả lúc cao điểm |
| `medium` | ~100 GB | ~3.900/giây | 2 x 4.500/giây | Đủ; cao điểm kéo dài sẽ chờ trong Kafka |
| `large` | ~300 GB | ~11.600/giây | **6** x 4.500/giây (27.000/giây) | Dư sức cho mức trung bình; cao điểm kéo dài chờ trong Kafka (7 ngày) |

Lưu ý: những dòng log mà consumer của một manager đã lấy khỏi Kafka sẽ chờ trong buffer đĩa của Vector (tối đa 1 GB) và trong spool nếu manager ngừng, và được xử lý khi nó quay lại. Nếu đĩa của một manager mất hẳn, những dòng đó sẽ mất; khi cụm không bị dồn tải thì đó chỉ là vài giây lưu lượng. Nếu riêng tiến trình pacer bị crash, có thể mất phần đang trên đường tới nó (vài chục KB bộ đệm socket). Khi Wazuh khởi động lại, có thể mất các sự kiện analysisd đang xử lý đúng lúc đó. Kho log thô trong S3 vẫn giữ một bản của mọi sự kiện.

| Preset | Indexer | Manager | Dashboard | Kafka | Forwarder | Lưu trữ đối tượng | Cảm biến | Canary |
|---|---|---|---|---|---|---|---|---|
| `lab` | 1 | 1 | 1 | 1 | 1 | - | - | - |
| `small` | 3 | 1 | 1 | 3 | 2 | 3 | 1 | 3 |
| `medium` | 5 | 2 | 1 | 3 | 2 | 3 | 2 | 5 |
| `large` | 9 | 6 | 2 | 5 | 4 | 3 | 4 | 8 |

`small` chỉ giữ một Wazuh manager để tiết kiệm một VM; giai đoạn HA liệt kê nó là một điểm lỗi đơn để bạn thêm manager thứ hai hoặc chấp nhận nó. Mọi số lượng đều sửa được trong trình hướng dẫn.

## Thành phần và vai trò

Các role được chia theo nhóm, giống như trên giao diện và trong các script xuất ra. Nhiều role có thể dùng chung một máy miễn là cổng không trùng (máy chủ từ chối những tổ hợp bị xung đột).

| Nhóm | Role | Cài gì | Cổng chính |
|---|---|---|---|
| Lõi SIEM | `wazuh-indexer`, `wazuh-server`, `wazuh-dashboard` | Cụm Wazuh 4.14 qua bộ cài đặt chính thức | 9200, 1514/1515/55000, 443 |
| Lõi SIEM | `wazuh-agent` (trên mọi máy) | Wazuh agent với danh sách manager và CA của cụm | - |
| Lõi SIEM | `wazuh-queue-consumer` | Chỉ riêng queue consumer, cho các manager bạn đã có | 9598 |
| Đường đi log và hàng đợi | `kafka` | Apache Kafka 4.4 KRaft, mutual TLS, ACL, topic `siem-logs` | 9092, 9093 |
| Đường đi log và hàng đợi | `log-pipeline` | Vector forwarder (syslog TLS 6514, syslog 5514, HTTP 8088, buffer trên đĩa, lưu trữ S3) | 6514, 5514, 8088 |
| Đường đi log và hàng đợi | `object-store` | SeaweedFS (API S3, Object Lock), 3 node có bản sao | 8333, 9333, 8380, 8388 |
| Đường đi log và hàng đợi | `log-shipper` (tự động) | rsyslog qua TLS tới các forwarder, có forwarder dự phòng và hàng đợi trên đĩa | - |
| Nguồn log cloud | `cloud-logs` | Module Wazuh trên `wazuh-1`: AWS, Azure, GCP, Microsoft 365, MS Graph, GitHub | - |
| Giám sát chính SIEM | `monitoring` | Prometheus (chỉ loopback) + Grafana (HTTPS, SSO Keycloak), rule cảnh báo cho hàng đợi và nguồn log im lặng | 3000 |
| Cảm biến mạng và DNS | `sensor`, `dns-rpz`, `mail-security` | Suricata + Zeek; Unbound với RPZ; Rspamd + ClamAV + parsedmarc | -, 53, 11332-11334 |
| Endpoint và DFIR | `velociraptor`, `sysmon-linux`, `malware-scan` | Server và client Velociraptor; Sysmon for Linux; ClamAV + YARA | 8000, 8889 |
| Threat intelligence | `misp` | MISP (misp-docker chính thức) cấp IOC cho Wazuh | 443 |
| SOAR và quản lý vụ việc | `shuffle`, `dfir-iris` | Shuffle SOAR; DFIR-IRIS với API key cho Wazuh | 3443, 443 |
| Lỗ hổng, tư thế bảo mật và AppSec | `greenbone`, `prowler`, `harbor`, `dependency-track`, `appsec-tools`, `defectdojo` | OpenVAS; kiểm tra CIS cho cloud và Kubernetes; registry có Trivy; SBOM; Semgrep, ZAP, Nuclei; quản lý phát hiện | 9392 (cục bộ), 8445, 8081, 8446 |
| Định danh, truy cập và bí mật | `keycloak`, `openbao`, `warpgate`, `vaultwarden` | SSO có MFA; quản lý bí mật (Raft); truy cập đặc quyền có ghi lại phiên; kho mật khẩu cho nhóm | 8443, 8200, 8888/2222, 8447 |
| Đánh lừa | `opencanary`, `canarytokens` | Dịch vụ honeypot; canary token tự host | 21, 23, 80, 3306 |
| Diễn tập và purple team | `purple-team`, `gophish` | Caldera, ATT&CK Navigator, Atomic Red Team; GoPhish | 8890, 4200, 8091 |
| Tài sản, cấu hình và GRC | `glpi`, `glpi-agent`, `netbox`, `ciso-assistant`, `oxidized` | Tài sản và inventory; IPAM; GRC; sao lưu cấu hình thiết bị mạng | 8090, 8085, 8899 |
| Bảo mật Kubernetes | `k8s` | Falco + Falcosidekick, Kyverno, Trivy Operator, Kubescape, Tetragon (tùy chọn), Velero, DaemonSet Wazuh agent, trên cụm Kubernetes bạn đã có | - |
| Luôn có | `common`, `hardening`, `hardening-post`, `firewall` | Đồng bộ thời gian, node_exporter, hardening CIS, siết quyền file, nftables tùy chọn | 9100 |

`siemctl tools` in ra danh sách này kèm mô tả một dòng cho từng công cụ.

## Phần mềm mã nguồn mở được dùng

Mọi thành phần đều là mã nguồn mở và đang được duy trì tích cực tại thời điểm viết (tháng 12 năm 2026), trừ những chỗ có ghi chú. Giấy phép là của dự án gốc; Build Open SIEM chỉ tải về và cấu hình chúng. Một số dùng AGPL hoặc GPL: hãy kiểm tra điều khoản cho trường hợp sử dụng của bạn.

| Dự án | Vai trò ở đây | Giấy phép | Nguồn |
|---|---|---|---|
| Wazuh (manager, indexer, dashboard, agent) | Lõi SIEM/XDR | GPLv2 / Apache-2.0 (indexer) | https://github.com/wazuh/wazuh |
| OpenSearch Anomaly Detection | Phát hiện bất thường bằng ML (tùy chọn) | Apache-2.0 | https://github.com/opensearch-project/anomaly-detection |
| Apache Kafka | Hàng đợi log phía trước Wazuh | Apache-2.0 | https://kafka.apache.org |
| Vector | Forwarder và queue consumer | MPL-2.0 | https://github.com/vectordotdev/vector |
| SeaweedFS | Lưu trữ đối tượng S3 có Object Lock | Apache-2.0 | https://github.com/seaweedfs/seaweedfs |
| rsyslog | Gửi log từ các node | GPLv3 / ASL 2.0 | https://www.rsyslog.com |
| nftables | Tường lửa máy chủ tùy chọn | GPLv2 | https://netfilter.org/projects/nftables/ |
| Suricata, Zeek | IDS mạng và log giao thức | GPLv2, BSD-3 | https://suricata.io, https://zeek.org |
| Falco, Kyverno, Trivy Operator, Kubescape, Tetragon, Velero, Helm | Bảo mật và sao lưu Kubernetes | Apache-2.0 | https://falco.org và các dự án tương ứng |
| Prowler, Greenbone Community Edition | Tư thế bảo mật cloud, quét lỗ hổng mạng | Apache-2.0, AGPL-3.0 / GPLv2 | https://github.com/prowler-cloud/prowler, https://greenbone.github.io/docs/ |
| MISP, Shuffle, DFIR-IRIS, Velociraptor | Threat intel, SOAR, vụ việc, DFIR | AGPL-3.0, AGPL-3.0, LGPL-3.0, AGPL-3.0 | https://www.misp-project.org, https://shuffler.io, https://dfir-iris.org, https://docs.velociraptor.app |
| Keycloak, OpenBao, Warpgate, Vaultwarden | SSO, bí mật, truy cập đặc quyền, kho mật khẩu nhóm | Apache-2.0, MPL-2.0, Apache-2.0, AGPL-3.0 | https://www.keycloak.org, https://openbao.org, https://github.com/warp-tech/warpgate, https://github.com/dani-garcia/vaultwarden |
| OpenCanary, Canarytokens | Đánh lừa | BSD-3, GPL-3.0 | https://github.com/thinkst |
| Prometheus, node_exporter, Grafana | Giám sát chính SIEM | Apache-2.0, AGPL-3.0 | https://prometheus.io, https://grafana.com/oss/grafana/ |
| GLPI, NetBox, CISO Assistant, Oxidized | Tài sản, IPAM, GRC, sao lưu cấu hình | GPLv3, Apache-2.0, AGPL-3.0, Apache-2.0 | https://glpi-project.org và các dự án tương ứng |
| Unbound, Sysmon for Linux, ClamAV, YARA, Rspamd, parsedmarc | DNS RPZ, telemetry máy chủ, mã độc, mail | BSD-3, MIT (EULA), GPLv2, BSD-3, Apache-2.0, Apache-2.0 | các dự án tương ứng |
| Harbor, Dependency-Track, Syft, Semgrep CE, OWASP ZAP, Nuclei, DefectDojo | Chuỗi cung ứng và AppSec | Apache-2.0, Apache-2.0, Apache-2.0, LGPL-2.1, Apache-2.0, MIT, BSD-3 | các dự án tương ứng |
| MITRE Caldera, ATT&CK Navigator, Atomic Red Team, GoPhish | Purple team (GoPhish: **bản phát hành cuối năm 2022, ít được duy trì**) | Apache-2.0, Apache-2.0, MIT, MIT | các dự án tương ứng |
| Lynis, UFW, auditd, fail2ban, AppArmor, unattended-upgrades | Hardening và kiểm tra hệ điều hành | Họ GPL | kho gói của bản phân phối |
| Docker Engine + Compose | Môi trường chạy cho các role dạng container | Apache-2.0 | https://docs.docker.com/engine/ |
| FastAPI, Uvicorn, cryptography, paramiko, SQLite | Máy chủ bootstrap | MIT / BSD / Apache-2.0 / LGPL / public domain | https://fastapi.tiangolo.com |
| Next.js, React, Tailwind CSS, shadcn/ui, lucide | Giao diện web | MIT | https://nextjs.org, https://ui.shadcn.com |

Cố ý **không** dùng: HashiCorp Vault (giấy phép BSL từ năm 2023, thay bằng OpenBao), MinIO bản community (chuyển sang chế độ bảo trì từ cuối năm 2025, thay bằng SeaweedFS), Teleport từ v16 (giấy phép thương mại cho công ty lớn, thay bằng Warpgate), image Bitnami (bản miễn phí bị rút năm 2025), TheHive 5 (không còn là mã nguồn mở).

## Mô hình bảo mật

| Vấn đề | Build Open SIEM làm gì |
|---|---|
| Tin ở lần dùng đầu | `install.sh` được tải về với **public key TLS** của máy chủ bootstrap **đã được ghim**; sau đó CA nội bộ được kiểm tra bằng SHA-256 nhúng trong script. |
| Ai được phép cài | Một **mật khẩu cài đặt** (khoảng 124 bit) chỉ lưu dưới dạng băm PBKDF2, có hạn dùng (mặc định 72 giờ) và khóa lại sau nhiều lần nhập sai. Cài từ xa dùng **mật khẩu dùng một lần cho từng máy**, chỉ nằm trong bộ nhớ. |
| Định danh node | Mỗi node nhận một token ngẫu nhiên riêng (lưu dạng SHA-256) sau khi đăng ký; token bị **thu hồi** khi node cài xong. |
| Bí mật lưu trên máy chủ bootstrap | Mọi bí mật đều được **mã hóa AES-256-GCM** bằng khóa sinh (scrypt) từ một **passphrase của vault không bao giờ được ghi xuống đĩa**. Khóa CA và khóa TLS là PKCS#8 được mã hóa. Thông tin đăng nhập SSH cho việc cài từ xa không bao giờ được lưu. |
| Log và cơ sở dữ liệu | Nội dung sự kiện được **che bí mật** trước khi lưu; các bài kiểm thử xác nhận không có mật khẩu nào xuất hiện trong cơ sở dữ liệu hay log. |
| Phân phát bí mật | Một node chỉ đọc được bí mật của các role của nó, cộng với một danh sách ngắn được chia sẻ rõ ràng cho việc tích hợp. Node giữ bản sao chỉ root đọc được tại `/etc/siem-installer/secrets/`. |
| Giao diện web | TLS, trang đăng nhập, tài khoản admin và viewer chỉ xem với **username và mật khẩu ngẫu nhiên**; phiên nằm trong bộ nhớ máy chủ (`HttpOnly`, `Secure`, `SameSite=Strict`, 8 giờ); **token CSRF kiểu double-submit** cho mọi thay đổi; Content-Security-Policy, `X-Frame-Options: SAMEORIGIN`, không có script hay font của bên thứ ba. Máy chủ Next.js chỉ lắng nghe trên 127.0.0.1; FastAPI là cổng vào duy nhất và chỉ cho khách chưa đăng nhập thấy trang đăng nhập. |
| Container bootstrap | User không đặc quyền, root filesystem chỉ đọc, không capability nào, `no-new-privileges`. Khởi động ở trạng thái **khóa**: passphrase của vault được trao bằng `siemctl unlock` qua một file tmpfs, đọc một lần rồi xóa. |
| Lưu lượng nội bộ | Chứng chỉ từ CA nội bộ: Kafka mTLS có ACL theo từng client, forwarder (6514 bắt buộc có chứng chỉ client), consumer, OpenBao, Keycloak, Grafana, SeaweedFS. |
| Enroll agent | Các manager trình chứng chỉ từ CA nội bộ trên cổng 1515 và yêu cầu mật khẩu enroll; agent kiểm tra chứng chỉ đó trước khi gửi mật khẩu. Đã kiểm thử sau khi xóa sạch máy chủ bootstrap: đúng CA và mật khẩu thì enroll được, sai mật khẩu hoặc CA khác thì bị từ chối. |
| Sau khi cài | Node giữ inventory và bỏ token. Không cấu hình dịch vụ nào trỏ tới máy chủ bootstrap. Bước gỡ bỏ bàn giao bí mật và xóa sạch máy chủ. |
| Quyền tối thiểu trên node | Dịch vụ chạy dưới user hệ thống riêng; `hardening-post` đặt cấu hình và khóa ở mức `0600/0640` và báo các cổng lắng nghe ngoài kế hoạch. Container chạy với `no-new-privileges` và bỏ bớt capability khi image cho phép. |

## Hardening hệ điều hành (CIS)

Bật mặc định trên mọi node và trên máy bootstrap (`[Y/n]`; dùng `--no-harden` để bỏ qua). Role `hardening` chạy **trước** mọi thành phần và `hardening-post` chạy **sau**. Các kiểm soát theo các mục của CIS Ubuntu Linux Benchmark (ghi trong `/var/lib/siem-installer/hardening/controls.tsv`).

| Mục CIS | Kiểm soát |
|---|---|
| 1.1.1 | Tắt các module filesystem ít dùng (usb-storage ở Level 2) |
| 1.2 | Tự động cập nhật bảo mật |
| 1.3 | Cài và bật AppArmor |
| 1.5, 3.3 | sysctl cho kernel và mạng |
| 2.x | Gỡ các dịch vụ và client không cần |
| 4.x | UFW mặc định chặn chiều vào; luôn mở SSH; cổng của role chỉ mở cho dải mạng tin cậy |
| 5.1 | SSH: thuật toán mã hóa mạnh, MaxAuthTries 4, thời gian chờ khi rảnh, banner, không X11, root chỉ đăng nhập bằng key |
| 5.4, 7.1 | Thời hạn mật khẩu, `umask 027`, quyền file tài khoản |
| 6.2, 6.3 | Rule auditd (bất biến ở Level 2) |

**Chống tự khóa mình ra ngoài**: cổng SSH đang dùng luôn được mở, `sshd -t` phải đạt trước khi nạp lại, và đăng nhập bằng mật khẩu chỉ bị tắt khi có `--ssh-key-only` và máy đã có sẵn key. **Hồ sơ Docker**: các mục của CIS Docker Benchmark và chuỗi `DOCKER-USER` cho các cổng được publish. **Hoàn tác**: `/usr/local/sbin/siem-hardening-undo`. **Điểm số**: Lynis trước và sau, hiển thị trên giao diện và trong báo cáo.

**Hardening ứng dụng theo từng module**, ví dụ: Prometheus chỉ trên loopback, giữ dữ liệu 30 ngày; Grafana qua HTTPS với cookie an toàn và SSO; indexer khóa bộ nhớ; Kafka có ACL theo từng client và TLS ở mọi nơi; Vector bắt buộc chứng chỉ client; Keycloak chỉ chấp nhận redirect URI qua HTTPS; dịch vụ chạy dưới user riêng với quyền file chặt chẽ.

## Dịch vụ tự chạy lại sau khi khởi động lại

- Unit systemd có `Restart=on-failure`, `RestartSec=5s`, giới hạn số lần khởi động và `LimitNOFILE` ít nhất 65.536; file unit có quyền `0644`.
- Docker có xoay vòng log và `live-restore`; mỗi dịch vụ Compose có một unit systemd và `restart: unless-stopped`.
- Rule tường lửa được nạp lại khi khởi động máy. Node cài với `--no-wait` có một timer (`siem-finish.timer`) để hoàn tất node khi cụm xong.
- Đã kiểm thử trong container có systemd: `kill -9` một dịch vụ và khởi động lại máy đều đưa mọi thứ chạy trở lại (10/10 kiểm tra).

## Tích hợp và kiểm chứng đầu cuối

Cấu hình công cụ thôi là chưa đủ: các sự kiện thử nghiệm giả lập, vô hại, được đưa vào và theo dõi qua từng luồng. Kết quả hiện dưới dạng **verified**, **failed**, **pending** hoặc **manual** (cần một bước do người làm); cụm chỉ `COMPLETE` khi không còn mục nào failed hoặc pending.

| Luồng | Cách kiểm chứng |
|---|---|
| Node -> forwarder -> Kafka -> manager -> indexer | Một chuỗi `SIEM-E2E-TEST` duy nhất được ghi trên node và phải xuất hiện trong `alerts.json` và trong `wazuh-alerts-*` |
| Wazuh -> DFIR-IRIS | Cùng chuỗi đó phải xuất hiện thành một cảnh báo IRIS |
| MISP -> Wazuh | Một IOC TEST-NET-2 được gieo sẵn phải xuất hiện trong danh sách CDB |
| Falco -> Wazuh | Một pod đọc `/etc/shadow` phải sinh cảnh báo Falco trong Wazuh |
| Suricata -> Wazuh | Một request tới testmynids.org phải sinh cảnh báo IDS |
| OpenCanary -> Wazuh | Một lần đăng nhập vào canary với tên user ngẫu nhiên sinh ra cảnh báo |
| Node -> Kafka (mTLS) | Ghi rồi đọc lại một chuỗi ngẫu nhiên từ node khác |
| Lưu trữ -> S3 | Một đối tượng trong bucket lưu trữ không thể bị xóa trước khi hết thời gian giữ |
| SSO Keycloak -> Grafana, client Velociraptor, node_exporter -> Prometheus | Discovery chạy được, client đã enroll, mọi target đều up |
| Workflow Shuffle, OIDC cho Wazuh dashboard, Canarytokens và parsedmarc | Đánh dấu **manual** kèm các bước tiếp theo cụ thể |

## Bản đồ topology và báo cáo

**Bản đồ topology** (trên giao diện và `siemctl map`): nguồn log, tiếp nhận, hàng đợi, phát hiện, lưu trữ và giao diện xếp theo cột, các module ở bên dưới, mọi luồng kèm cổng của nó. Mỗi ô cho biết bao nhiêu máy đã được lên kế hoạch, đã cài và đang khỏe; các thành phần bạn có sẵn hiện màu tím. Bấm vào một ô để xem các máy và kết nối của nó.

**Báo cáo triển khai** (Markdown và HTML, không có bí mật): node, hệ điều hành, role, kiểu triển khai, hardening và điểm Lynis, cổng, URL, phiên bản, health check, mọi kết quả tích hợp và bản đồ topology dạng SVG nhúng sẵn. Nó xem được khi không có mạng (không CDN, không script) và nằm trong gói bàn giao.

## Gỡ bỏ máy chủ bootstrap

Máy chủ bootstrap chỉ dùng tạm. **Decommission** (trên giao diện) hoặc `siemctl decommission check|package|openbao|wipe` gỡ nó đi mà không để lại phụ thuộc hay lỗ hổng nào:

1. **Kiểm tra**: cụm đã hoàn tất; mọi node đã hoàn tất (token bị thu hồi, không còn gọi tới máy chủ khi chạy); không có lần cài từ xa nào đang chạy; không còn token node nào hợp lệ; gói đã được tải về; báo cáo đã có; bí mật đã nằm trong OpenBao khi kế hoạch có OpenBao.
2. **Gói bàn giao**: một file nén mã hóa (AES-256, PBKDF2 600.000 vòng, passphrase của bạn) chứa mọi bí mật, chứng chỉ và khóa CA, các chứng chỉ đã cấp, inventory, kế hoạch, log sự kiện, báo cáo và bản đồ.
3. **OpenBao**: cùng các bí mật đó và khóa CA được sao chép vào OpenBao của bạn (KV v2 dưới `<mount>/siem/...`), OpenBao của cụm hoặc một OpenBao có sẵn.
4. **Xóa sạch**: gõ tên cụm để xác nhận; mọi file bị ghi đè bằng dữ liệu ngẫu nhiên rồi xóa, và máy chủ dừng lại. Sau đó chạy `sudo ./install-bootstrap.sh --uninstall`.

Sau đó, agent mới enroll bằng mật khẩu enroll và CA lấy từ gói (hoặc từ OpenBao), kết nối thẳng tới các manager. Đã kiểm thử: sau khi xóa sạch, một agent mới đã enroll và xác thực manager bằng CA trong gói; sai mật khẩu và CA khác đều bị từ chối.

## Giao diện web

Next.js (render phía server) với Tailwind CSS và shadcn/ui, được build vào image bootstrap và phục vụ phía sau FastAPI. Các trang: **Overview**, **Setup wizard**, **Install nodes** (SSH và xuất script), **Tools**, **Topology map**, **Report**, **Decommission**. Responsive (điện thoại, máy tính bảng, máy tính), giao diện tối và sáng, không font hay script bên ngoài, tiến độ cập nhật trực tiếp không cần tải lại trang. Giao diện web dùng tiếng Anh.

## Những gì đã được kiểm thử

Sandbox: 4 vCPU, Docker, image chính thức của các dự án gốc; không có VM thật. Các script kiểm thử nằm trong [`tests/`](tests/).

| Kiểm thử | Script | Kết quả |
|---|---|---|
| Trình hướng dẫn, gói, phụ thuộc, brownfield, các chốt chặn của cài từ xa, topology, các chốt chặn của gỡ bỏ, CSRF, không có bí mật trong cơ sở dữ liệu | `api-wizard-test.py` | 44/44 đạt |
| Mọi chế độ xuất, nhóm và tùy chọn: `bash -n`, ShellCheck, đủ placeholder, bundle đầy đủ, không có bí mật | `export-matrix-test.py` | 93 lần xuất, 97 script, 93/93 đạt |
| Cài từ xa qua SSH tới một container sshd thật: ghim host key, từ chối key sai, xác thực bằng mật khẩu và key, sudo, cài theo lô, thử lại, chạy tiếp, không để lại gì trên máy đích, không có thông tin đăng nhập trong cơ sở dữ liệu hay log | `remote-install-test.py` | 21/21 đạt |
| Tường lửa: rule từ topology, giữ SSH, bộ hẹn giờ rollback, cổng Docker, nạp lại khi khởi động máy, công tắc tắt | `firewall-test.sh` | 25/25 đạt |
| Khả năng tự phục hồi của dịch vụ: `kill -9`, khởi động lại máy, nạp lại tường lửa, unit Compose | `service-resilience-test.sh` | 10/10 đạt |
| Tăng tải dần trên đường đi qua hàng đợi và các sự cố (manager, broker, forwarder) | `pipeline-rig.sh`, `pipeline-load-test.sh` | Xem [Năng lực xử lý và định cỡ](#năng-lực-xử-lý-và-định-cỡ): 0 sự kiện bị mất |
| Client không có chứng chỉ hoặc có chứng chỉ từ CA khác, trên 6514 và Kafka | `cert-reject-test.sh` | 7/7 đạt |
| Kiểm tra brownfield với Kafka, Wazuh manager, Prometheus và SeaweedFS S3 thật (cả trường hợp đúng và sai) | `brownfield-test.py` | 12/12 đạt |
| Gỡ bỏ: cụm hoàn tất, bàn giao, xóa sạch, rồi một agent mới enroll mà không cần máy chủ bootstrap | `decommission-test.py` | 9/9 đạt |
| Cấu hình Wazuh với image chính thức (module cloud, agent kiểm tra CA, ISM giữ dữ liệu, snapshot) | `wazuh-images-check.sh` | đạt (bản phát hành trước) |
| Wazuh 5 trong tiến trình: tuỳ chọn `wazuh_major` và việc khoá nó, các lần từ chối của trình hướng dẫn, `config.yml` được bộ cài 5.0 thật chấp nhận (chứng chỉ cho mọi node), firewall chỉ mở 1517, quyền ghi token trong vault, phiên bản trong install.sh, dòng kiểm tra đầu cuối, các hàm chỉnh file setup và cấu hình trên chính file của image | `wazuh5-test.py` | đạt 53/53 |
| Wazuh 5 với image chính thức 5.0.0 (indexer, manager, agent): policy lưu trữ được nạp, 1514/1515/514 đóng, đăng ký bằng token (token bị sửa thì bị từ chối), agent cục bộ đọc spool, tìm thấy dòng kiểm tra đầu cuối, giữ dòng không giải mã được, dồn 20.000 dòng, indexer dừng 60 giây, đo khi manager khởi động lại | `wazuh5-images-check.sh` | 17/17 (manager khởi động lại: 38.000/40.000) |
| Dữ liệu máy chủ bootstrap của bản 0.4.1 mở bằng bản 0.5.0: vault, node, token, dữ liệu và bí mật giữ nguyên; cluster giữ Wazuh 4.14 và không cho chuyển sang 5.0 | `upgrade-test.py` | 14/14 đạt |
| Nâng cấp module với image chính thức: GLPI 11.0.14 lên 12.0.3 giữ dữ liệu, Dependency-Track 5.2.3 trên PostgreSQL, Dependency-Track 4.x giữ ở 4.14.8, Oxidized 0.38.1 lên 1.0.0 giữ danh sách thiết bị | `module-upgrade-test.sh` | đạt 19/19 |
| Kiểm tra tĩnh: ShellCheck trên mọi script, pyflakes, build TypeScript của giao diện | - | sạch |

Chưa kiểm thử trong sandbox (cần VM thật, quyền truy cập kernel hoặc những máy chủ mà sandbox chặn): cài đặt đầy đủ từ gói của mọi role trên VM Ubuntu và Debian thật, Kubernetes, bắt gói tin bằng Suricata/Zeek, và phần lớn công cụ ở giai đoạn 3 đến 6. Các kiểm thử độ ổn định chạy trên sandbox 4 vCPU, không phải trên manager riêng; khởi động lại máy thật có systemd, mất một node indexer và khôi phục snapshot chưa được thử. Hãy coi chúng là **beta** và thử trong môi trường lab trước. Rất mong nhận được kết quả lab qua issue và pull request.

## So sánh với các dự án tương tự

| Dự án | Là gì | Quan hệ |
|---|---|---|
| [Wazuh installation assistant](https://documentation.wazuh.com/current/user-manual/reference/installation-utilities/installation-assistant.html) | Script chính thức để cài Wazuh từ một file `config.yml` | **Được dùng lại**: Build Open SIEM điều khiển nó trên mọi node Wazuh và sinh `config.yml` cùng chứng chỉ ở một nơi tập trung. |
| [Security Onion 2.4](https://docs.securityonion.net/en/2.4/release-notes.html) | Bản phân phối NSM/SOC đầy đủ cài từ ISO riêng, chạy trên Elastic stack | Một appliance rất tốt; Build Open SIEM thì cài những công cụ tốt nhất trên VM Ubuntu/Debian tiêu chuẩn quanh Wazuh, có hàng đợi, lưu trữ OpenSearch và nhiều công cụ ngoài NSM. |
| [SELKS / Clear NDR Community](https://github.com/StamusNetworks/SELKS) | Bản phân phối NDR dựa trên Suricata | Chỉ trùng với role `sensor`. |
| Các repository "SOC stack" của cộng đồng | Lab Docker Compose trên một máy | Build Open SIEM nhắm tới bố cục nhiều node cho production, có hàng đợi, hardening, kiểm chứng và bàn giao. |

## Ảnh chụp màn hình

| | |
|---|---|
| ![Overview](docs/screenshots/01-overview.png) Overview: role, máy, lệnh cài, log sự kiện | ![Setup wizard](docs/screenshots/02-wizard.png) Trình hướng dẫn cài đặt theo từng giai đoạn |
| ![Tools](docs/screenshots/03-tools-packages.png) Công cụ theo nhóm, đánh dấu gói Minimal | ![Remote install](docs/screenshots/04-remote-install.png) Cài từ xa qua SSH |
| ![Topology map](docs/screenshots/05-topology-map.png) Bản đồ topology | ![Decommission](docs/screenshots/07-decommission.png) Các bước kiểm tra khi gỡ bỏ |
| ![High availability](docs/screenshots/02b-wizard-ha.png) Giai đoạn tính sẵn sàng cao: mạng và địa chỉ nổi | ![High availability, dark](docs/screenshots/09-wizard-ha-dark.png) Như bên trái, giao diện tối |
| ![Report](docs/screenshots/06-report.png) Báo cáo triển khai | ![Dark theme](docs/screenshots/08-overview-dark.png) Giao diện tối |
| ![Mobile](docs/screenshots/10-mobile-overview.png) Điện thoại | ![Login](docs/screenshots/00-login.png) Đăng nhập |
| ![Kafka node](docs/screenshots/terminal-node-kafka.png) Cài node trong terminal | ![Docker bootstrap](docs/screenshots/terminal-docker-bootstrap.png) Kết quả của `install-bootstrap.sh` (mật khẩu đã được che) |

Một báo cáo triển khai mẫu nằm trong [docs/sample-report/](docs/sample-report/deployment-report.md).

## Lộ trình và giới hạn đã biết

- Wazuh 5: manager có sẵn (brownfield), cloud-logs và việc tự nối IRIS, MISP, Shuffle (hiện chỉ có ở 4.14, trên 5.0 làm tay); danh sách manager dự phòng cho agent (agent Wazuh 5 chỉ nối một manager); chạy cụm Wazuh 5 trên VM thật (mới thử bằng image chính thức).
- Máy Dependency-Track 4.x: tự chuyển lên 5.x (công cụ chuyển đổi của nó không đọc được database H2 nhúng).
- Hỗ trợ RHEL/Rocky; mirror cho môi trường không có internet.
- CI trên VM thật (Vagrant hoặc cloud) cho mọi role.
- Node cluster-manager riêng cho indexer và phân tầng hot/warm cho `large`.
- Tự động tạo workflow Shuffle; OIDC cho Wazuh dashboard, Warpgate và MISP.
- GoPhish được đưa vào cho đầy đủ nhưng dự án gốc không phát hành bản mới từ năm 2022.

## Đóng góp, bảo mật và giấy phép

- Đóng góp: xem [CONTRIBUTING.md](CONTRIBUTING.md) và [Code of Conduct](CODE_OF_CONDUCT.md).
- Lỗ hổng: vui lòng làm theo [SECURITY.md](SECURITY.md); đừng mở issue công khai cho chúng.
- Thay đổi: [CHANGELOG.md](CHANGELOG.md).
- Giấy phép: [Apache-2.0](LICENSE). Trình cài đặt không chứa hay sửa mã nguồn của các công cụ nó cài; mỗi công cụ giữ giấy phép riêng của nó.

**Từ khóa**: SIEM mã nguồn mở, tự động hóa SOC, cài cụm Wazuh, hàng đợi log Kafka, XDR, phát hiện mối đe dọa, ứng phó sự cố, DFIR, threat intelligence, Suricata, Zeek, Falco, bảo mật Kubernetes, hardening theo CIS benchmark, DevSecOps, cài từ xa, từ homelab tới production.

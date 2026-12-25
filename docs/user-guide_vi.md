# Hướng dẫn sử dụng Build Open SIEM

[English](user-guide.md) | **Tiếng Việt**

Hướng dẫn này đi qua một lần triển khai, từ lệnh đầu tiên đến ngày xoá máy chủ bootstrap, rồi tới các việc về sau:
thêm agent và nguồn log, gia hạn chứng chỉ, thêm module vài tháng sau khi cài, và nâng cấp bộ cài. [README](../README_vi.md)
giải thích thiết kế; trang này nói cần làm gì.

- [1. Trước khi bắt đầu](#1-trước-khi-bắt-đầu)
- [2. Khởi động máy chủ bootstrap](#2-khởi-động-máy-chủ-bootstrap)
- [3. Lập kế hoạch cụm trong trình hướng dẫn](#3-lập-kế-hoạch-cụm-trong-trình-hướng-dẫn)
- [4. Cài đặt các máy](#4-cài-đặt-các-máy)
- [5. Theo dõi quá trình cài và xử lý lỗi](#5-theo-dõi-quá-trình-cài-và-xử-lý-lỗi)
- [6. Sau khi cài: bàn giao và xoá máy chủ bootstrap](#6-sau-khi-cài-bàn-giao-và-xoá-máy-chủ-bootstrap)
- [7. Vận hành hằng ngày](#7-vận-hành-hằng-ngày)
- [8. Thêm máy về sau](#8-thêm-máy-về-sau)
- [9. Nâng cấp lên bản mới của bộ cài](#9-nâng-cấp-lên-bản-mới-của-bộ-cài)
- [10. Cổng và dải mạng](#10-cổng-và-dải-mạng)
- [11. Danh sách kiểm tra bảo mật](#11-danh-sách-kiểm-tra-bảo-mật)
- [12. Xử lý sự cố](#12-xử-lý-sự-cố)
- [13. Wazuh 4.14 hay Wazuh 5.0](#13-wazuh-414-hay-wazuh-50)

## 1. Trước khi bắt đầu

**Máy.** Các VM Ubuntu 22.04, Ubuntu 24.04 hoặc Debian 12 mới cài (x86_64), thêm một máy Linux nhỏ có Docker làm máy
chủ bootstrap (2 vCPU, 2 GB RAM). `siemctl design show` cho biết chính xác số máy, vCPU, RAM và ổ đĩa của kế hoạch;
README có bảng theo từng cỡ và từng gói.

**Dải mạng.** Hãy chọn trước ba dải IP, vì các luật tường lửa được dựng từ chúng:

| Tuỳ chọn | Là gì | Ví dụ | Nếu bỏ trống |
|---|---|---|---|
| `trusted_cidr` | Mạng nguồn log: các máy có agent, thiết bị gửi syslog, người dùng chạm vào bẫy (decoy) | `10.0.0.0/8` | `10.0.0.0/8` |
| `cluster_cidr` | Mạng chứa chính các máy của SIEM | `10.20.0.0/24` | giống `trusted_cidr` |
| `admin_cidr` | Mạng mà quản trị viên làm việc (giao diện web, SSH) | `10.30.0.0/24` | giao diện web mở cho `trusted_cidr`, SSH mở cho mọi nơi |

Hãy khai báo `cluster_cidr` và `admin_cidr`. Nếu không, một nguồn log có thể truy cập thẳng indexer, Kafka hay giao
diện web, và SSH vẫn mở cho mọi địa chỉ (để tránh tự khoá mình ở ngoài). Mục 10 liệt kê cổng nào thuộc mạng nào.

**Truy cập ra ngoài.** Mỗi máy tải gói và image trong lúc cài (mirror Ubuntu hoặc Debian, packages.wazuh.com,
downloads.apache.org, GitHub releases, Docker Hub, quay.io). Dùng proxy hoặc mirror nếu các máy không ra internet trực
tiếp được.

**Thời gian.** Mọi máy phải đúng giờ (chứng chỉ và Kafka phụ thuộc vào đó). Bộ cài cấu hình chrony; nếu NTP công cộng bị
chặn, hãy khai báo máy chủ NTP nội bộ trong tuỳ chọn `ntp_servers` của kế hoạch.

**Tài khoản.** Root, hoặc một user có sudo cho việc cài từ xa qua SSH.

## 2. Khởi động máy chủ bootstrap

Trên máy bootstrap:

```bash
git clone https://github.com/HadesNull123/build-open-siem.git
cd build-open-siem
sudo ./install-bootstrap.sh --preset small --package minimal
```

Script cài Docker nếu cần, hardening máy (trả lời `Y`), build image, khởi tạo cụm và in ra **một lần duy nhất**:

| Thông tin | Cất ở đâu | Dùng để |
|---|---|---|
| Địa chỉ web console, tài khoản admin và viewer | Trình quản lý mật khẩu | Đăng nhập |
| Mật khẩu cài đặt | Đưa cho người cài các máy | Mỗi lần cài một máy (hết hạn sau 72 giờ) |
| Passphrase của kho bí mật (vault) | Trình quản lý mật khẩu | Sau mỗi lần container khởi động lại, và khi bàn giao |

Mất một trong số đó? `docker exec -it siem-bootstrap siemctl reset-password admin|viewer|install`. Riêng passphrase của
kho bí mật thì không đặt lại được: không có nó, không giải mã được các bí mật.

Sau khi khởi động lại máy bootstrap, mở khoá máy chủ lần nữa: `sudo ./install-bootstrap.sh --unlock`.

## 3. Lập kế hoạch cụm trong trình hướng dẫn

Đăng nhập console và mở **Setup wizard**. Làm lần lượt bốn giai đoạn; mỗi giai đoạn phải khoá xong thì giai đoạn sau mới
mở.

1. **Lõi Wazuh**: phiên bản Wazuh (4.14, mặc định, hoặc 5.0: đọc mục 13 trước), indexer (1, hoặc từ 3 trở lên),
   manager, dashboard. Chọn "I already have Wazuh" nếu bạn đã có Wazuh (chỉ Wazuh 4).
2. **Hàng đợi log và lưu trữ**: broker Kafka (1 cho lab, còn lại từ 3 trở lên), forwarder, node SeaweedFS (1, hoặc từ 3
   trở lên); hoặc Kafka và S3 bạn đang có.
3. **Tính sẵn sàng cao**: mọi điểm lỗi đơn còn lại. Thêm máy ở giai đoạn trước, hoặc chấp nhận nó.
4. **Module**: gói (Minimal, Full, Custom) và số lượng của từng công cụ.

Sau đó bấm **Apply**. Trước bước này các máy không đăng ký được.

Hãy khai báo các dải mạng ở mục 1 trước khi cài máy: hoặc ngay khi khởi động máy chủ bootstrap
(`sudo ./install-bootstrap.sh --trusted-cidr 10.0.0.0/8 --cluster-cidr 10.20.0.0/24 --admin-cidr 10.30.0.0/24 ...`),
hoặc sau đó bằng dòng lệnh trên máy bootstrap:

```bash
docker exec -it siem-bootstrap siemctl design option trusted_cidr=10.0.0.0/8,cluster_cidr=10.20.0.0/24,admin_cidr=10.30.0.0/24
docker exec -it siem-bootstrap siemctl design show
docker exec -it siem-bootstrap siemctl design apply
```

`siemctl design --help` liệt kê mọi lệnh con (counts, package, existing, accept-spof, lock, unlock).

**Mỗi thành phần một máy, hoặc một cụm.** Mỗi thành phần lõi chạy một máy (1 indexer, 1 manager, 1 dashboard, 1 broker,
1 forwarder, 1 SeaweedFS) vẫn được: giai đoạn tính sẵn sàng cao liệt kê từng điểm lỗi đơn, và bạn chấp nhận chúng bằng
`siemctl design accept-spof all`. Khi có nhiều máy, chúng hợp thành một cụm tự chuyển khi có máy hỏng (xem mục
"High availability: what fails over" trong README). 2 indexer, 2 broker, 2 máy SeaweedFS và 2 node OpenBao bị từ chối,
vì mất một máy là cả nhóm dừng.

**Địa chỉ nổi.** Thiết bị gửi syslog và người phân tích chỉ dùng một địa chỉ. Khi có từ 2 forwarder hoặc 2 dashboard trở
lên, hãy cấp cho mỗi nhóm một địa chỉ IPv4 còn trống trong chính mạng của các máy; địa chỉ này chuyển sang máy còn khoẻ
trong vài giây:

```bash
docker exec -it siem-bootstrap siemctl design option intake_vip=10.20.0.50,dashboard_vip=10.20.0.51
```

Trỏ thiết bị syslog và nguồn gửi HTTP vào `intake_vip`, người phân tích vào `https://<dashboard_vip>/`. Các máy phải chung
một mạng lớp 2; trên đám mây không cho một địa chỉ chuyển giữa các VM, hãy dùng bộ cân bằng tải của nhà cung cấp.

**Thành phần bạn đang chạy sẵn** (Wazuh, Kafka, S3, Prometheus, MISP, DFIR-IRIS, Shuffle, Keycloak, OpenBao): trả lời
"Already have it?", nhập địa chỉ và thông tin đăng nhập, bấm **Check connection**, rồi áp dụng bên phía bạn các thiết lập
mà console hiển thị (topic và ACL, job scrape...). Bộ cài sau đó nối các công cụ mới vào chúng.

## 4. Cài đặt các máy

Chọn một cách cho mỗi máy. Cả ba cách đều kết thúc bằng cùng một bước đăng ký, cấp chứng chỉ và kiểm tra.

**Qua SSH từ console** (**Install nodes**): nhập IP, user SSH, mật khẩu hoặc khoá, mật khẩu sudo và các role. Lần đầu,
xác nhận dấu vân tay (fingerprint) của host key. Thông tin đăng nhập chỉ nằm trong bộ nhớ.

```bash
siemctl remote install --file machines.txt --concurrency 4 --firewall yes --admin-cidr 10.30.0.0/24
#   machines.txt: one line per machine:  host[:port] user role1,role2 [key=/path/to/key]
siemctl remote jobs
siemctl remote log <job-id>
```

**Script xuất ra** (cho môi trường có quản lý thay đổi): **Install nodes -> Export scripts**, hoặc

```bash
siemctl export-scripts --mode combined --roles kafka,log-pipeline --harden yes --out-dir ./scripts
```

Chép script sang máy và chạy `sudo bash <script>`; script hỏi mật khẩu cài đặt (hoặc đọc từ file khai báo trong
`SIEM_INSTALL_TOKEN_FILE`).

**Một lệnh trên máy**: console hiển thị lệnh này kèm pin khoá của máy chủ, ví dụ

```bash
curl -fsS -k --pinnedpubkey 'sha256//<pin>' https://<bootstrap>:8443/install.sh -o /tmp/siem-install.sh
sudo bash /tmp/siem-install.sh --role kafka
```

Các tuỳ chọn hay dùng của bộ cài: `--role a,b`, `--harden/--no-harden` (mặc định: có hardening), `--cis-level 1|2`,
`--firewall --admin-cidr CIDR` (danh sách cho phép nftables bổ sung, mặc định tắt), `--ssh-key-only`,
`--ship-logs yes|no`, `--versions pinned|latest`, `--no-wait`, `--verbose`, `--list` (xem các role và số máy còn thiếu).

Thứ tự không quan trọng: máy nào cần máy khác (forwarder cần Kafka, manager cần indexer) sẽ chờ máy đó rồi tự chạy tiếp.

## 5. Theo dõi quá trình cài và xử lý lỗi

**Overview** hiển thị từng máy, từng role, bước đang chạy và các health check; **Topology map** hiển thị các luồng dữ
liệu. Cụm ở trạng thái `COMPLETE` khi mọi máy và mọi tích hợp đều đạt. Lúc đó các máy lưu inventory, bỏ token và không
gọi máy chủ bootstrap nữa.

Khi một bước lỗi:

1. Đọc đoạn cuối log hiển thị trong console, hoặc trên máy: `/var/log/siem-installer/<role>.log`.
2. Sửa nguyên nhân (ổ đĩa, DNS, proxy, cổng đang bị chiếm...).
3. Chạy lại đúng lệnh đó. Các bước đã xong được bỏ qua; bước lỗi chạy lại.

`--force` chạy lại mọi bước, `--verbose` in kết quả của từng bước ra màn hình.

## 6. Sau khi cài: bàn giao và xoá máy chủ bootstrap

1. Đăng nhập mỗi giao diện web một lần và đổi mật khẩu admin (mật khẩu ban đầu nằm trong gói bàn giao).
2. Mở **Decommission**. Mọi mục kiểm tra phải xanh.
3. **Tải gói bàn giao** và đặt passphrase cho nó (từ 16 ký tự). Cất file và passphrase ở kho lưu trữ ngoại tuyến có mã
   hoá, không bao giờ để trên máy nào của cụm. **Hãy giữ lại gói này**: bạn cần nó để thêm máy về sau (mục 8).
4. **Chép bí mật sang OpenBao** nếu kế hoạch có OpenBao (hoặc trỏ tới OpenBao hay Vault bạn đang có).
5. **Wipe**: gõ tên cụm. Sau đó trên máy bootstrap: `sudo ./install-bootstrap.sh --uninstall`.

Nếu kế hoạch có OpenBao, hãy chia các khoá unseal (trong gói, `secrets/openbao/init.json`) cho nhiều người và thu hồi
root token khi đã có tài khoản admin.

## 7. Vận hành hằng ngày

**Các thứ nằm ở đâu trên mỗi máy.**

| Đường dẫn | Nội dung |
|---|---|
| `/etc/siem-installer/inventory.json` | Mọi máy, role và địa chỉ của cụm |
| `/etc/siem-installer/node.json` | Các role và tuỳ chọn của máy này |
| `/etc/siem-installer/secrets/` | Bản sao chỉ root đọc được của các bí mật mà máy này cần |
| `/etc/siem-installer/tls/` | Chứng chỉ của máy này do CA của cụm cấp |
| `/var/log/siem-installer/` | Log cài đặt, mỗi role một file |
| `/var/lib/siem-installer/hardening/` | Các mục CIS đã áp dụng (`controls.tsv`), điểm Lynis |

**Agent mới.** Cài Wazuh agent với địa chỉ các manager và mật khẩu đăng ký (enrollment) trong gói
(`secrets/common/wazuh_enrollment_password`), và đưa cho nó CA của cụm (`pki/ca.crt`) để nó kiểm tra chứng chỉ của
manager:

```bash
WAZUH_MANAGER="10.20.0.11,10.20.0.12" WAZUH_REGISTRATION_SERVER="10.20.0.11" \
WAZUH_REGISTRATION_PASSWORD="<enrollment password>" apt-get install wazuh-agent=<managers' version>-1
```

Dùng đúng phiên bản của manager hoặc cũ hơn: Wazuh agent không bao giờ được mới hơn manager của nó. Nếu có nhiều máy,
hãy thêm chúng dưới dạng máy `wazuh-agent` qua một máy chủ bootstrap khôi phục (mục 8), nó làm việc này thay bạn.

**Nguồn log mới.** Trỏ thiết bị tới hai forwarder (syslog qua TLS ở cổng 6514, hoặc syslog thường ở 5514 nếu kế hoạch
bật, hoặc JSON qua HTTPS ở 8088). Địa chỉ nguồn phải nằm trong `trusted_cidr`. Các nguồn cloud (AWS, Azure, GCP,
Microsoft 365, GitHub) do role `cloud-logs` trên `wazuh-1` kéo về; chúng được chọn bằng `--sources` lúc cài.

**Cảnh báo từ role monitoring** (Grafana, đăng nhập qua Keycloak): hàng đợi bị dồn, một nguồn log im lặng, forwarder
hoặc consumer ngừng, ổ đĩa sắp đầy, manager bỏ sự kiện khi phân tích, một node ngừng, một chứng chỉ sắp hết hạn.

**Chứng chỉ.** CA của cụm có hạn 10 năm, chứng chỉ của các máy 825 ngày. Mỗi máy gửi ngày hết hạn sang Prometheus hằng
ngày, và cảnh báo `CertExpiringSoon` bật trước 30 ngày. Để gia hạn chứng chỉ của một máy, bạn cần một máy chủ bootstrap
(máy khôi phục cũng được, mục 8); rồi trên máy đó:

```bash
sudo bash /tmp/siem-install.sh --renew-cert
```

Lệnh giữ chứng chỉ cũ trong `/etc/siem-installer/tls/old-<date>/`, lấy chứng chỉ mới và chạy lại mọi bước để từng dịch
vụ dùng chứng chỉ mới.

**Hardening.** `/usr/local/sbin/siem-hardening-undo` khôi phục các file mà hardening đã đổi và tắt UFW.
`siem-firewall-off` gỡ danh sách cho phép nftables (tuỳ chọn).

## 8. Thêm máy về sau

Máy chủ bootstrap bị xoá sau khi cài, nhưng gói bàn giao chứa mọi thứ cần để dựng một máy mới cho đúng cụm đó: CA, các
bí mật, kế hoạch, các máy và địa chỉ của chúng. Đây là cách thêm module (MISP, DFIR-IRIS, Shuffle, Velociraptor,
Greenbone, honeypot...), agent hay forwarder sáu tháng sau, kể cả khi bạn đã nâng phiên bản các thành phần trên cụm đang
chạy.

### Thêm được gì, không thêm được gì

| Thêm được bằng bộ cài | Không thêm được bằng bộ cài |
|---|---|
| Mọi module của giai đoạn Modules, Wazuh agent, forwarder bổ sung (`log-pipeline`), queue consumer cho manager có sẵn | Wazuh indexer, manager, dashboard; broker Kafka; node SeaweedFS; node OpenBao |

Các role ở cột phải gia nhập một cụm đang chạy bằng chứng chỉ, quorum hoặc cơ chế nhân bản riêng của chúng. Hãy thêm
chúng theo quy trình riêng của từng dự án: Wazuh "Adding a new node" (với các chứng chỉ trong
`secrets/wazuh/wazuh-install-files.tar`), Kafka "Adding a broker", SeaweedFS và OpenBao Raft join. Máy chủ khôi phục từ
chối các role này kèm thông báo nói rõ lý do.

### Các bước

1. **Dựng máy chủ bootstrap mới từ gói** (bất kỳ máy nào có Docker mà cụm truy cập được ở cổng 8443):

   ```bash
   git clone https://github.com/HadesNull123/build-open-siem.git && cd build-open-siem
   sudo ./install-bootstrap.sh --restore /path/to/siem-handover-<cluster>-<date>.tar.gz.enc
   ```

   Hoặc không dùng Docker: `sudo siemctl restore --package FILE`. Lệnh hỏi passphrase của gói, rồi in ra mật khẩu cài
   đặt mới, tài khoản web mới và passphrase kho bí mật mới. CA, các bí mật và danh sách máy giữ nguyên, nên các máy đang
   chạy tin các máy mới.

2. **Kiểm tra phiên bản.** Lệnh khôi phục hỏi API của các Wazuh manager phiên bản đang chạy (có thể bạn đã nâng cấp sau
   khi cài) và ghi lại; mỗi máy mới sẽ cài Wazuh agent đúng phiên bản đó. Nếu máy bootstrap không gọi được API, hãy tự
   khai báo: `--wazuh-version 4.14.15` lúc khôi phục, hoặc sau đó `siemctl design option wazuh_version=4.14.15`. Xem lại
   bằng `siemctl expansion --json` (`live_versions`).

3. **Thêm module** trong trình hướng dẫn: mở khoá **Modules**, đổi số lượng, khoá lại, **Apply**.

4. **Cài các máy mới** như ở mục 4.

5. **Refresh các máy cần biết về máy mới.** Sau khi cài xong máy mới, chạy trên máy bootstrap:

   ```bash
   docker exec -it siem-bootstrap siemctl expansion
   ```

   Lệnh liệt kê từng máy đã cài cần refresh và lý do, ví dụ:

   | Máy đã cài | Lý do |
   |---|---|
   | `kafka-1` | Quyền truy cập Kafka (ACL) cho forwarder hoặc consumer mới |
   | một manager | Nối MISP, DFIR-IRIS hoặc Shuffle mới vào Wazuh |
   | máy monitoring | Thu thập số liệu (scrape) từ các máy mới |
   | máy có tường lửa nftables | Cho phép các máy mới (không cần nếu chúng nằm trong `cluster_cidr`) |

   Trên mỗi máy trong danh sách, tải `install.sh` từ máy chủ mới và chạy với `--refresh`:

   ```bash
   curl -fsS -k --pinnedpubkey 'sha256//<new pin>' https://<new bootstrap>:8443/install.sh -o /tmp/siem-install.sh
   sudo bash /tmp/siem-install.sh --refresh
   ```

   `--refresh` giữ nguyên các role và tuỳ chọn đã chọn lúc cài, chỉ chạy lại các bước phụ thuộc vào các máy khác, chạy
   health check rồi kết thúc lại. Không có gì khác trên máy bị thay đổi.

6. **Bàn giao lại**: tải gói bàn giao mới (giờ đã có các máy mới), rồi wipe máy chủ. Giữ gói mới nhất.

### Lưu ý về tương thích

- **Wazuh**: agent mới theo phiên bản của manager (bước 2). Các module mới làm việc với Wazuh qua API của manager,
  syslog và các integration, vốn ổn định trong cùng một phiên bản chính. Một cụm giữ nguyên nhánh Wazuh lúc cài (4.14
  hoặc 5.0); mục 13 nói cách chuyển từ 4 lên 5.
- **Kafka**: forwarder mới là client của Kafka; Kafka giữ tương thích giữa client và broker khác phiên bản, nên broker
  bạn đã nâng cấp vẫn làm việc được với chúng.
- **Các thành phần khác đã nâng cấp** (OpenBao, Keycloak, SeaweedFS...) chỉ được gọi qua API, và các module mới dùng API
  đó theo cách không phụ thuộc phiên bản.
- **Gói tạo trước bản 0.3.0** không có `kv.json`: lệnh khôi phục dựng lại dữ liệu khám phá từ các máy và role. Hãy kiểm
  tra kết quả bằng `siemctl status` trước khi cài máy mới.
- **Chứng chỉ của các máy** do máy chủ đầu tiên cấp vẫn hợp lệ (cùng CA). Hãy gia hạn trước khi hết hạn (mục 7).

## 9. Nâng cấp lên bản mới của bộ cài

Bản thân bộ cài chỉ cần khi bạn cài hoặc thay đổi máy. Để áp dụng một bản mới cho các máy đã cài (ví dụ cách bố trí
spool mới, hoặc luật tường lửa mới), dựng một máy chủ bootstrap bằng bản mới (khôi phục từ gói nếu máy cũ đã xoá) rồi
chạy trên từng máy:

```bash
sudo bash /tmp/siem-install.sh --refresh --force
```

`--force` lặp lại mọi bước bằng các script mới; mỗi bước đều an toàn khi chạy lại. Thư mục dữ liệu bootstrap của bản cũ
mở được bằng máy chủ mới mà không cần sửa (đã kiểm thử từ 0.1.x).

Từ 0.3.x lên 0.4.0, chỉ cần `--refresh` (không cần `--force`): trên forwarder và indexer, lệnh này chuyển kho lưu trữ log
và snapshot sang bộ cân bằng S3 cục bộ. Chạy lần lượt từng indexer một, vì indexer khởi động lại khi địa chỉ S3 của nó
thay đổi.

Từ 0.4.0 lên 0.4.1, chạy `--refresh` trên mọi máy: trên forwarder, lệnh này cài bản Vector đã kiểm thử (0.63.0) thay cho
0.64.0, bản làm mất dòng log khi bị dồn tải; trên các máy có module chạy Docker, lệnh này ghi các luật `DOCKER-USER` và cài
đặt Docker daemon mà 0.4.0 còn thiếu. Velociraptor và Keycloak có bản mới: chạy lại role của chúng bằng `--refresh --force`
trên máy của chúng.

Từ 0.4.1 lên 0.5.0, chạy `--refresh` trên các máy module bạn muốn chuyển sang phiên bản module mới:

| Module | 0.4.1 | 0.5.0 | `--refresh` làm gì |
|---|---|---|---|
| GLPI | 11.0.14 | 12.0.3 | Kéo image mới; GLPI tự cập nhật database khi khởi động, bước này chờ tới khi `db:is_up_to_date` đạt. Hãy dump database trước. |
| Oxidized | 0.38.1 | 1.0.0 | Kéo image mới; file cấu hình và danh sách thiết bị giữ nguyên. |
| Harbor | 2.15.5 | 2.16.0 | Dừng Harbor, giữ thư mục bộ cài cũ và một bản sao `/data/database` bên cạnh (`/opt/siem/harbor.bak-...`), giải nén 2.16, ghi lại `harbor.yml` rồi chạy bộ cài của Harbor, bộ cài tự chuyển đổi database. |
| Dependency-Track | 4.14.8 | 5.2.3 | Máy mới được cài 5.2.3 kèm PostgreSQL riêng. Máy đã cài bản 4.x **giữ nguyên 4.14.8** và có cảnh báo: bản 5 cần PostgreSQL và công cụ chuyển đổi của nó không đọc được database H2 nhúng của 4.x. Muốn chuyển, hãy xuất SBOM của các project, cài một máy Dependency-Track mới, nhập lại rồi gỡ máy cũ. |

Bản này không thay đổi Wazuh: cụm 4.14 vẫn ở 4.14 (mục 13).

Bản thân các thành phần (Wazuh, Kafka, OpenBao...) được nâng cấp theo quy trình riêng của chúng, như với bất kỳ bản cài
nào. Phiên bản cố định của mỗi bản phát hành nằm trong `node/versions.env`.

## 10. Cổng và dải mạng

Mỗi cổng mà một role mở thuộc về một nhóm. UFW (bật mặc định cùng hardening), chuỗi `DOCKER-USER` của Docker và tường lửa
nftables tuỳ chọn đều dùng chung các nhóm này. Một máy không bao giờ mở cổng mà role của nó không dùng; health check
"ports listening on the network that no planned role uses" báo mọi cổng khác.

| Nhóm | Cho phép từ | Cổng |
|---|---|---|
| Nội bộ cụm | `cluster_cidr` (nếu trống thì `trusted_cidr`) | indexer 9200, 9300; cụm manager 1516 và API 55000; Kafka 9092, 9093; OpenBao 8200, 8201; SeaweedFS 8333, 8380, 8388, 9333, 18380, 18388, 19333; số liệu Vector 9598; node_exporter 9100; backend Shuffle 5001 |
| Nhận log | `trusted_cidr` | agent 1514, 1515 (Wazuh 4) hoặc 1517 (Wazuh 5); syslog TLS 6514; syslog thường 5514; log HTTP 8088; syslog của manager 514 (chỉ khi không có hàng đợi); cổng honeypot và DNS; client Velociraptor 8000; trang đích GoPhish 8091 |
| Quản trị | `admin_cidr` (nếu trống thì `trusted_cidr`) | giao diện web và API quản trị: dashboard 443, Grafana 3000, Keycloak 8443, giao diện Velociraptor 8889, Shuffle 3001/3443, MISP, IRIS và giao diện của các module khác |
| Chỉ localhost | không bao giờ mở | Prometheus 9090, quản trị Keycloak 9000, API Velociraptor 8001 |
| SSH | `admin_cidr`, `cluster_cidr`, máy chủ bootstrap và các phiên đang mở lúc cài; mở cho mọi nơi khi `admin_cidr` trống | cổng SSH đang dùng |
| VRRP (giao thức IP 112) | các máy trong cụm | chỉ trên forwarder và dashboard có địa chỉ nổi |

## 11. Danh sách kiểm tra bảo mật

Trước khi đưa vào vận hành thật:

- [ ] Đã khai báo `cluster_cidr` và `admin_cidr` (mục 1), để nguồn log không truy cập được cổng nội bộ hay giao diện web.
- [ ] Mọi máy đều giữ hardening (trả lời yes ở `[Y/n]`).
- [ ] Đã đổi mật khẩu admin ban đầu của từng giao diện web.
- [ ] Gói bàn giao và passphrase của nó được cất ngoại tuyến; máy chủ bootstrap đã wipe và gỡ cài đặt.
- [ ] Khoá unseal của OpenBao đã chia cho nhiều người; root token đã thu hồi.
- [ ] Bucket lưu trữ có Object Lock (SeaweedFS hoặc S3 của bạn), không phải đường dẫn NFS.
- [ ] Cảnh báo Grafana tới được người phụ trách (hàng đợi dồn, nguồn im lặng, ổ đĩa, chứng chỉ).
- [ ] Các giao diện module chạy HTTP thường (GLPI 8090, NetBox 8085, DefectDojo 8080, Dependency-Track 8081,
      Oxidized 8899, API Dependency-Track 8082, Caldera 8890, ATT&CK Navigator 4200) chỉ truy cập được từ mạng quản trị,
      hoặc đứng sau reverse proxy HTTPS của bạn.

## 12. Xử lý sự cố

| Triệu chứng | Nguyên nhân thường gặp | Cách xử lý |
|---|---|---|
| Một máy chờ "for the bootstrap server to build config.yml" | Chưa đủ các máy Wazuh theo kế hoạch đăng ký | Cài các máy còn thiếu (`siemctl status` liệt kê chúng) |
| "Role X already has the N machines planned" | Kế hoạch không còn chỗ cho thêm máy của role đó | Tăng số lượng trong trình hướng dẫn rồi apply |
| "Role X cannot join a cluster restored from a handover package" | Role lõi cần quy trình gia nhập riêng của dự án | Mục 8 |
| Forwarder khoẻ nhưng không có gì tới Wazuh | Nguồn nằm ngoài `trusted_cidr`, hoặc ACL Kafka thiếu máy mới | Kiểm tra dải nguồn; chạy `--refresh` trên `kafka-1` |
| Kiểm tra "analysis engine drops" màu đỏ | Manager quá nhỏ so với phần tải của nó | Thêm CPU, hoặc giảm `manager_max_eps`; phần dồn sẽ chờ trong Kafka |
| Console báo máy chủ đang bị khoá | Container đã khởi động lại | `sudo ./install-bootstrap.sh --unlock` |
| SSH không vào được sau khi hardening | Nguồn SSH nằm ngoài `admin_cidr` | Kết nối từ mạng quản trị; phiên đang mở lúc cài vẫn được giữ |
| Cảnh báo `CertExpiringSoon` | Chứng chỉ của một máy hết hạn trong vòng 30 ngày | Mục 7, `--renew-cert` |

Log: `/var/log/siem-installer/<role>.log` trên máy, nhật ký sự kiện trong console, `docker logs siem-bootstrap` trên máy
bootstrap.

## 13. Wazuh 4.14 hay Wazuh 5.0

Phiên bản Wazuh được chọn một lần, trước khi máy Wazuh đầu tiên đăng ký: thẻ **Wazuh version** ở giai đoạn đầu của trình
hướng dẫn, `install-bootstrap.sh` với plan có `"wazuh_major": "5.0"` trong phần options, `siemctl init --wazuh-major 5.0`,
hoặc `siemctl design option wazuh_major=5.0`. Mặc định là 4.14. Khi đã có máy Wazuh đăng ký thì lựa chọn bị khoá: Wazuh
không có cách nâng cấp tại chỗ từ 4 lên 5.

### Wazuh 5.0 khác gì

| | Wazuh 4.14 | Wazuh 5.0 |
|---|---|---|
| Hệ điều hành cho indexer, manager, dashboard | Ubuntu 22.04, 24.04, Debian 12 | **Ubuntu 24.04 hoặc 26.04** (bộ cài Wazuh 5 không hỗ trợ hệ nào khác mà bộ cài này dùng; `wazuh_ignore_checks` cho phép lab chạy tiếp) |
| Cổng agent | 1514 (sự kiện), 1515 (đăng ký bằng mật khẩu) | **1517** (HTTPS, đăng ký bằng token); 1514 và 1515 bị đóng |
| Đăng ký agent | một mật khẩu cho mọi agent | manager chính tạo một token cho mỗi manager, có hạn `wazuh5_token_days` (mặc định 30 ngày), lưu mã hoá trong vault của máy chủ bootstrap; chỉ manager được ghi. `install.sh --refresh` trên wazuh-1 tạo token mới |
| Agent chuyển sang manager khác khi lỗi | mỗi agent biết mọi manager | mỗi agent nói chuyện với một manager (chia đều theo từng máy). Đường hàng đợi không bị ảnh hưởng: manager nào còn sống cũng đọc Kafka |
| Log từ hàng đợi vào Wazuh | logcollector của manager đọc spool | một agent Wazuh 5 trên mỗi máy manager đọc spool (manager Wazuh 5 không còn bộ đọc log); agent này cũng giám sát chính máy manager |
| Lưu trữ | index `wazuh-alerts-*` theo ngày, policy ISM `siem-retention` | data stream `wazuh-events-v5-*` và `wazuh-findings-v5-*`; bộ cài đặt cho chúng sang index mới mỗi ngày và xoá sau `hot_retention_days`, chia shard chính ra các indexer, và giữ lại các dòng không integration nào của Wazuh giải mã được (`wazuh-events-v5-unclassified`) thay vì bỏ đi |
| Luật | luật XML của Wazuh, cộng luật của bộ cài cho Falco, OpenCanary và IOC từ MISP | luật Sigma trong indexer; luật Wazuh 4 của bộ cài không được cài (sự kiện vẫn được lưu) |
| DFIR-IRIS, MISP, Shuffle | nối tự động | ghi là integration làm tay: tạo alerting monitor trên `wazuh-findings-v5-*` với kênh webhook trong dashboard |
| cloud-logs (AWS, Azure, GCP, Microsoft 365, GitHub) | trên manager chính | **bị từ chối**: manager Wazuh 5 không còn chạy các module này |
| log_path `direct`, manager Wazuh có sẵn (brownfield) | hỗ trợ | **bị từ chối**: Wazuh 5 không nhận syslog; bộ đọc hàng đợi dành cho manager Wazuh 4 |

Bài kiểm tra đầu cuối của cụm Wazuh 5 gửi một lần đăng nhập SSH thất bại với tên người dùng là một mã ngẫu nhiên
(`siem-e2e-...`, từ địa chỉ dùng cho tài liệu 192.0.2.10) rồi tìm nó trong `wazuh-events-v5-*` theo `user.name`: Wazuh 5 lưu
dòng gốc nhưng không đánh chỉ mục dòng đó, nên chỉ tìm được theo các trường đã giải mã.

### Đo bằng image chính thức 5.0.0

`tests/wazuh5-images-check.sh` và các lần chạy tay đi kèm (image indexer, manager, agent, dùng chính các hàm của bộ cài):

- 20.000 dòng ở 4.000 dòng/giây qua spool và agent cục bộ: đủ 20.000; 99.000 dòng ở 4.500/giây: đủ 99.000. Với hàng đợi
  mặc định của agent (1.024 dòng), một đợt dồn mất 15.722 / 20.000 dòng, nên bộ cài đặt `logcollector.queue_size`.
- Indexer tạm dừng 60 đến 120 giây khi log đang đến: không mất dòng nào.
- Manager khởi động lại khi log đang đến: có mất dòng (giữ được 57.131 / 60.000 với gói gửi 16 MB của bộ cài, 40.865 với
  mặc định 1 MB). Như với 4.14, hãy khởi động lại manager Wazuh 5 khi độ trễ hàng đợi thấp; kho lưu trữ log gốc vẫn giữ
  mọi dòng.

### Chuyển cụm 4.14 lên Wazuh 5

Wazuh chỉ hỗ trợ dựng một cụm 5.0 mới bên cạnh cụm cũ rồi chuyển dữ liệu (hướng dẫn migration của Wazuh và công cụ
`wazuh-migrate`). Với bộ cài này:

1. Khởi động một máy chủ bootstrap cho cụm mới với `wazuh_major` 5.0, cài indexer, manager và dashboard mới trên Ubuntu
   24.04 hoặc 26.04. Giữ cụm 4.14 chạy song song.
2. Cho cụm mới có hàng đợi và forwarder riêng, rồi chuyển dần từng nhóm nguồn log sang forwarder mới (hoặc `intake_vip`).
   Hai cụm cùng đọc một topic Kafka với cùng consumer group sẽ chia nhau các dòng log.
3. Chuyển agent: agent Wazuh 4.14 chỉ dùng được một phần tính năng với manager 5.0, nên hãy cài agent Wazuh 5 (role
   `wazuh-agent` của cụm mới, hoặc `--refresh` từ máy chủ bootstrap mới).
4. Dựng lại những gì Wazuh 5 không mang sang: luật tự viết (viết lại thành luật Sigma), integration (alerting monitor),
   module cloud, dashboard và saved search.
5. Gỡ cụm 4.14 khi mọi agent và nguồn log đã sang cụm mới. Cảnh báo cũ có thể giữ ở chế độ chỉ đọc qua snapshot của
   indexer 4.14 (theo hướng dẫn migration của Wazuh).

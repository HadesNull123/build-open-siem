# Báo cáo triển khai cụm SIEM `lab-docker`

- Trạng thái: **COMPLETE** (Hoàn tất: mọi node và mọi luồng tích hợp đã đạt)
- Hoàn tất lúc: 2026-12-21 08:41:29 UTC
- Lập báo cáo lúc: 2026-12-21 08:41:29 UTC
- Vân tay CA nội bộ (SHA-256): `40:68:89:1D:97:6C:3E:7F:F5:66:8F:7D:1C:9E:AF:EB:F4:E2:98:CA:40:19:C1:FD:2D:9F:D2:87:B8:09:27:60`
- Báo cáo này không chứa mật khẩu, khoá hay token.

## Sơ đồ kết nối và luồng log

```mermaid
flowchart LR
  node_prowler["node-prowler<br/>172.17.0.3<br/>prowler-1, selftest-1"]
  node_kafka["node-kafka<br/>172.17.0.2<br/>harden-1, harden-post-1, kafka-1"]
  node_selftest["node-selftest<br/>172.17.0.4<br/>selftest-2"]
  node_prowler -->|mTLS 9092| node_kafka
  node_selftest -->|mTLS 9092| node_kafka
```

## Vai trò theo kế hoạch

| Giai đoạn | Vai trò | Kế hoạch | Đã đăng ký | Đạt |
|---|---|---|---|---|
| 0 | common | tự thêm | 3 | 3 |
| 0 | hardening | tự thêm | 1 | 1 |
| 0 | selftest | 2 | 2 | 2 |
| 1 | kafka | 1 | 1 | 1 |
| 4 | prowler | 1 | 1 | 1 |
| 6 | hardening-post | tự thêm | 1 | 1 |

## Các node

### node-prowler (172.17.0.3)

- Hệ điều hành: Ubuntu 24.04.5 LTS
- Cách cài: native
- Hardening: không áp dụng
- Log về SIEM: thẳng về Wazuh
- Đăng ký: 2026-12-21 08:37:57 UTC; kết thúc: -
- Cổng mở: không

| Node | Vai trò | Trạng thái | Kiểm tra sức khoẻ |
|---|---|---|---|
| base-1 | common | healthy | ✔ dịch vụ chrony đang chạy<br>✔ dịch vụ prometheus-node-exporter đang chạy<br>✔ đồng bộ giờ (test_mode: máy thử không tới được NTP, chỉ kiểm tra chronyd chạy) |
| prowler-1 | prowler | healthy | ✔ Prowler chạy được (prowler -v)<br>✔ lịch quét hằng ngày đã cài (cron)<br>✔ script quét và file cấu hình có sẵn |
| selftest-1 | selftest | healthy | ✔ tích hợp: node-prowler -> Kafka (mTLS, khám phá qua máy chủ chung)<br>✔ chứng chỉ node do CA cụm cấp<br>✔ secret dùng chung giống nhau trên mọi node<br>✔ dịch vụ siem-selftest-1 đang chạy<br>✔ web selftest trả lời trên cổng 18081 |

### node-kafka (172.17.0.2)

- Hệ điều hành: Ubuntu 24.04.5 LTS
- Cách cài: native
- Hardening: CIS Level 1
- Log về SIEM: thẳng về Wazuh
- Đăng ký: 2026-12-21 08:37:57 UTC; kết thúc: -
- Cổng mở: 9092, 9093

| Node | Vai trò | Trạng thái | Kiểm tra sức khoẻ |
|---|---|---|---|
| base-2 | common | healthy | ✔ dịch vụ chrony đang chạy<br>✔ dịch vụ prometheus-node-exporter đang chạy<br>✔ đồng bộ giờ (test_mode: máy thử không tới được NTP, chỉ kiểm tra chronyd chạy) |
| harden-1 | hardening | healthy | ✔ file sshd hợp lệ (sshd -t)<br>✔ cấu hình SSH CIS đã đặt<br>✔ tham số kernel CIS đã ghi<br>✔ luật audit CIS đã ghi<br>✔ tự cập nhật bản vá bảo mật bật<br>✔ có script hoàn tác<br>✔ phần kernel/iptables (test_mode: bỏ qua vì chạy trong container) |
| harden-post-1 | hardening-post | healthy | ✔ thư mục cấu hình bộ cài chỉ root đọc được<br>✔ không còn file ghi được bởi mọi người trong /etc, /opt<br>✔ đã đo điểm Lynis sau hardening |
| kafka-1 | kafka | healthy | ✔ dịch vụ kafka đang chạy<br>✔ cổng 9092 đang lắng nghe<br>✔ broker trả lời qua TLS hai chiều<br>✔ quorum KRaft có leader và đủ 1 voter<br>✔ ghi và đọc thử topic siem-healthcheck qua mTLS (RF=1) |

Máy chủ chung thử kết nối: 9092 đạt

Thông tin truy cập và phiên bản:

- **hardening**: CIS L1, Lynis 58 -> 65, chi tiết /var/lib/siem-installer/hardening/controls.tsv
- **kafka_bootstrap**: 172.17.0.2:9092

### node-selftest (172.17.0.4)

- Hệ điều hành: Ubuntu 24.04.5 LTS
- Cách cài: native
- Hardening: không áp dụng
- Log về SIEM: thẳng về Wazuh
- Đăng ký: 2026-12-21 08:37:58 UTC; kết thúc: -
- Cổng mở: không

| Node | Vai trò | Trạng thái | Kiểm tra sức khoẻ |
|---|---|---|---|
| base-3 | common | healthy | ✔ dịch vụ chrony đang chạy<br>✔ dịch vụ prometheus-node-exporter đang chạy<br>✔ đồng bộ giờ (test_mode: máy thử không tới được NTP, chỉ kiểm tra chronyd chạy) |
| selftest-2 | selftest | healthy | ✔ tích hợp: node-selftest -> Kafka (mTLS, khám phá qua máy chủ chung)<br>✔ chứng chỉ node do CA cụm cấp<br>✔ secret dùng chung giống nhau trên mọi node<br>✔ dịch vụ siem-selftest-2 đang chạy<br>✔ web selftest trả lời trên cổng 18082 |

## Luồng tích hợp

| Luồng | Từ | Tới | Kết quả | Chi tiết |
|---|---|---|---|---|
| node-prowler -> Kafka (mTLS, khám phá qua máy chủ chung) | selftest | kafka | đã kiểm chứng | node-prowler -> 172.17.0.2:9092: gửi và đọc lại SIEME2E895bfae54bbf qua mTLS |
| node-selftest -> Kafka (mTLS, khám phá qua máy chủ chung) | selftest | kafka | đã kiểm chứng | node-selftest -> 172.17.0.2:9092: gửi và đọc lại SIEME2E8117962f1696 qua mTLS |

## Điểm Lynis

| Máy | Trước | Sau |
|---|---|---|
| node-kafka | 58 | 65 |

Chi tiết từng mục CIS (áp dụng hoặc bỏ qua kèm lý do) nằm trong `/var/lib/siem-installer/hardening/controls.tsv` trên từng máy và trong nhật ký cài.

# Đánh giá tính khả thi của cơ chế IP pool (SiteGuard)

Ngày đo: 28–30/11/2026. Mã nguồn: nhánh `feat/chat-browser-use-siteguard`, chưa commit.

> **Các mục được đo trên hai bản mã.** Mục 2–6 đo trên bản ngày 28–29/11. Lúc 06:43 ngày 30/11, mã được sửa thêm ngoài phạm vi đo này (thời hạn phiên, tránh dải /24, cách ly ngay khi bị chặn cứng, ưu tiên theo loại IP, ngưỡng điểm tính theo thứ hạng). Mục 7 đo trên bản 30/11. Mô phỏng ở mục 3 và tốc độ kho file ở mục 5 **chưa đo lại** trên bản này.

> Các phép đo thực hiện khi module còn nằm trong dự án Booking (`src/booking_agent/browser_control/guard/ip_pool`). Tên nhánh, số test (178) và SiteGuard trong báo cáo thuộc dự án đó; bản tách này có 43 test. Script đo không nằm trong repo.

Môi trường: Windows 11, Python 3.12.10, 12 luồng CPU, Chrome 158 headless.

## 1. Kết luận

**Khả thi về kỹ thuật ở mức nguyên mẫu. Chưa chứng minh được hiệu quả chống chặn trên site thật, và chưa sẵn sàng vận hành.**

| Câu hỏi | Trả lời | Căn cứ |
|---|---|---|
| Vòng cấp IP → phát hiện → chấm điểm → cách ly → chuyển IP có chạy đúng không? | Có, khi chạy một tiến trình | Mục 2, 3 |
| Có giảm request qua IP xấu không? | Có, **trong mô phỏng** | Mục 3 |
| Lưu lượng HTTP có đi đúng proxy được cấp không? | Có, ở các trường hợp đã thử | Mục 4 |
| Phát hiện được mọi kiểu chặn không? | **Không** | Mục 2.2, 2.3 |
| Sau khi chuyển IP, site có thấy địa chỉ khác không? | Có, 3/3 lần khi pool có địa chỉ khác (Viettel sang WARP); nên dùng IP tĩnh | Mục 7.2, 7.5 |
| IP được cấp có đúng quốc gia, nhà mạng, loại không? | Có, trong các ca đã thử | Mục 7.3 |
| Nhiều tiến trình dùng chung file JSON có ổn định không? | Không thấy lỗi trong 600 tiến trình thử; tốc độ thấp | Mục 5, 6 |
| Có tránh bị chặn trên site đặt bàn thật không? | **Chưa biết** | Mục 8 |

**Khuyến nghị triển khai:** phát hành với pool **tắt** (mặc định), giữ SiteGuard làm lớp bảo vệ chính. Chỉ làm pilot nhỏ khi đạt các điều kiện ở mục 9.

Việc đổi IP cũng trái với nguyên tắc "không xoay proxy hay đổi IP" trong `drafts/site_guard/README.md` (dự án Booking). Nhóm cần quyết định trước khi bật.

## 2. Phát hiện chặn

### 2.1. Chrome thật với site giả cục bộ

13 loại trang × 5 lần = 65 lượt tải, kỳ vọng 60 tín hiệu. Bản trước chạy 3 lượt, bản cuối 8 lượt; các lượt của mỗi bản cho cùng kết quả.

| | Đúng (TP) | Thừa (FP) | Sót (FN) | Precision | Recall |
|---|---|---|---|---|---|
| Trước khi sửa | 60 | 5 | 0 | 92,3% | 100% |
| Sau khi sửa | 60 | 0 | 0 | 100% | 100% |

Trễ từ response đến tín hiệu (trước mục 2.3): p50 1,9–2,4 ms, p95 4,5–6,7 ms, chưa tính mạng internet.

Cần đọc các con số này thận trọng:
- 5 lần lặp là tất định, nên thực chất chỉ có 13 trường hợp độc lập.
- 100% đạt trên chính bộ ca đã dùng để tìm và sửa lỗi, không phải bộ kiểm tra độc lập.
- Precision phụ thuộc cơ cấu loại trang được chọn, không phải tỷ lệ ngoài thực tế.

### 2.2. Ca bổ sung, không dùng khi sửa lỗi

Chạy trực tiếp hàm `classify_response`.

| Tình huống | Kỳ vọng | Kết quả | |
|---|---|---|---|
| Trang 403 | BLOCK | BLOCK | Đạt |
| 503 có header `cf-mitigated` | SUSPICIOUS | SUSPICIOUS | Đạt |
| Trang CAPTCHA trả HTTP 200 | SUSPICIOUS | GOOD | Sai khi đó; nay xử lý một phần, xem 2.3 |
| Trang báo chặn trả HTTP 200 | BLOCK | GOOD | Sai khi đó; nay xử lý một phần, xem 2.3 |
| 503 challenge không có header | SUSPICIOUS | không có tín hiệu | **Sót** |
| API trả 403 do bị chặn | BLOCK | không có tín hiệu | Sót (chủ ý thiết kế) |
| Iframe đặt bàn cùng site bị chặn 403 | BLOCK | không có tín hiệu | **Sót (đánh đổi của bản sửa iframe)** |

Đạt 2/7 trước khi có mục 2.3; ba ca còn lại (503, API 403, iframe) chưa thay đổi. Đây là các ca khó được chọn có chủ đích, không phải ước lượng tỷ lệ đúng. Agent vẫn có thể báo CHALLENGE hoặc SITE_BLOCKED khi kết thúc lượt; nhánh đó không được đo ở đây.

### 2.3. Trang chặn và CAPTCHA trả HTTP 200

Monitor không chấm GOOD ngay cho trang 2xx dạng HTML nữa. Nó đọc nội dung tài liệu chính rồi mới chấm (`pages.py`). Trang dài hoặc có từ 2 ô nhập trở lên không bị coi là trang chặn. Không đọc được nội dung thì không chấm điểm.

**Chrome thật, toàn tuyến** (18 loại trang × 5 lần, 3 lượt mỗi bản, kết quả giống nhau giữa các lượt):

| | Đúng | Thừa | Sót | Precision | Recall | Trễ p50 | Trễ p95 |
|---|---|---|---|---|---|---|---|
| Trước | 70/85 | 15 | 15 | 82,4% | 82,4% | 2,2–2,5 ms | 5,1–5,9 ms |
| Sau | 85/85 | 0 | 0 | 100% | 100% | 17–19 ms | 27–75 ms |

Các ca này do người đo chọn và đúng mẫu mà bộ phân loại được viết ra, nên chỉ chứng minh đường truyền hoạt động. Ca form có widget được thay bằng form có ô nhập thật; form không có ô nhập nay tính là trang CAPTCHA.

**Khả năng tổng quát** (bộ phân loại đóng băng trước khi soạn mỗi bộ; chỉ tính lần chạy đầu):

| Bộ kiểm tra | Bắt được trang chặn | Báo nhầm trang tự tạo | Báo nhầm trang thật tải về |
|---|---|---|---|
| Bộ 1, bản đầu | 20/26 (77%) | 5/20 | 0/27 |
| Bộ 1, sau khi chỉnh theo bộ 1 (không còn độc lập) | 25/26 | 0/20 | 0/27 |
| **Bộ 2, bản cuối** | **12/24 (50%)** | **5/20** | **0/28** |

Trước khi có thay đổi này, monitor bắt được 0 và không báo nhầm ca nào vì mọi trang 200 đều là GOOD.

- **Số dùng để kết luận là bộ 2.** Mức 25/26 là do chỉnh theo đề.
- Trang chặn được dựng lại bằng tay theo lời lẽ của các nhà cung cấp, không phải thu thập thật. Trang tự tạo của nhóm "bình thường" cố tình chọn câu dễ nhầm, nên 5/20 không phải tỷ lệ ngoài thực tế. Trang thật (55 trang) phần lớn là trang dài nên dễ.
- Sót ở bộ 2: Kasada, Wordfence (2), Barracuda, FortiWeb, GeeTest, thanh trượt, chặn theo quốc gia và các câu chặn diễn đạt khác.
- Báo nhầm ở bộ 2: bước xác nhận đặt bàn có widget CAPTCHA và một nút, "bạn bị cấm đặt bàn", "camera IP… bị khóa", "press and hold", "quá nhiều yêu cầu đặt bàn". Mỗi lần báo nhầm trừ 5–15 điểm của IP.
- Trang chặn vẽ bằng JavaScript sau khi tải không thấy được ở đây.

## 3. Cách ly IP xấu (mô phỏng)

Mô hình: 200 IP, gồm 20 IP luôn trả 403, 20 IP trả 429 với xác suất 30%, 160 IP sạch; 50 phiên, 100 bước. 10 seed mới (11–20). Đối chứng: cùng bộ cấp IP nhưng tắt ghi tín hiệu.

| Trung bình 10 seed (nhỏ nhất–lớn nhất) | Tắt cơ chế | Bật cơ chế |
|---|---|---|
| Request rơi vào IP luôn bị chặn | 10,48% (7,40–13,80) | **0,09%** (0,07–0,12) |
| Request rơi vào IP hay bị 429 | 9,46% (3,80–14,00) | **0,78%** (0,34–1,43) |
| Tỷ lệ 403, 30 bước cuối | 10,20% (6,00–13,33) | **0,05%** (0,00–0,12) |
| Tỷ lệ 429, 30 bước cuối | 2,76% (0,77–4,24) | **0,09%** (0,00–0,29) |
| IP sạch bị cách ly nhầm | 0 | 0 |

Giới hạn:
- **Tín hiệu phát hiện trong mô phỏng là hoàn hảo.** Bộ phát hiện thật bắt thiếu và báo nhầm (mục 2.3), nên hiệu quả thật sẽ kém hơn; kém bao nhiêu chưa đo.
- Hành vi site do người đo giả định: IP xấu cố định từ đầu, lỗi độc lập giữa các IP. Site thật có thể chặn theo trình duyệt, tài khoản hoặc cả dải IP; khi đó đổi IP không giúp được.
- Ở nhánh bật, lượt truy cập dừng ngay khi IP bị cách ly; nhánh tắt luôn chạy đủ 5 request mỗi bước. Một phần chênh lệch đến từ đó.
- Chạy lại sau khi sửa lỗi cho cùng số liệu. Mô phỏng dùng kho trong bộ nhớ nên không kiểm tra phần kho file.
- "3 lần 403 thì cách ly" là hệ quả trực tiếp của luật điểm (15 → 22,5 → 30), không phải kết quả thực nghiệm.
- Ở 3 seed đo trước (200 bước), 7, 3 và 11 trong 20 IP bị chặn chưa từng được cấp nên chưa bị phát hiện; 8, 7 và 4 trong 20 IP hay bị 429 vẫn ở Active. Riêng seed 1, tỷ lệ 429 **tăng** từ 0,43% lên 0,60%.

Ngưỡng theo luật điểm (bắt đầu 100 điểm, tín hiệu liên tiếp):

| Tín hiệu | Đến Warning | Đến Quarantine |
|---|---|---|
| BLOCK | 2 | 3 |
| RATE_LIMIT | 3 | 5 |
| SUSPICIOUS | 3 | 6 |
| TIMEOUT | 20 | 51 |
| PROXY_ERROR | 1 | 2 |

Hồi về Active: từ 70 điểm 6 giờ, từ 50 điểm 16 giờ, từ Quarantine 35 giờ (gồm 24 giờ nghỉ).

## 4. Định tuyến và rò rỉ IP

| Phép thử | Kết quả |
|---|---|
| Site giả: request HTTP đi đúng proxy | 51/51 ở cả 8 lượt (bản cuối) |
| 6 dịch vụ xem IP công khai: HTTP 200, proxy thấy kết nối tới host | 6/6 |
| WebRTC gửi UDP ngoài proxy, trước khi sửa | **Có rò** |
| WebRTC sau khi đặt preference `webrtc.ip_handling_policy` | 0 candidate |
| Host nền của Chrome đi qua proxy | 13 → 5 (một lượt mỗi bên) |

Dịch vụ đã thử: ipify, ipinfo.io, Cloudflare trace, httpbin, icanhazip, ifconfig.me.

- Proxy thử chạy ngay trên máy đo nên IP thoát trùng IP máy. Vì vậy "6/6 thấy đúng IP" **không** chứng minh được việc đổi IP; xem mục 7.2.
- `booking.test` không phân giải được ngoài proxy, nên chỉ request tới `127.0.0.1` thực sự kiểm tra rò rỉ HTTP trực tiếp.
- Rò WebRTC được phát hiện bằng script STUN riêng (`stun.l.google.com`), không phải do 6 trang trên báo. Rò DNS: xem mục 7.1.
- Cờ `--force-webrtc-ip-handling-policy` không có tác dụng ở Chrome 158.

## 5. Hiệu năng

So bản đầu tiên với bản cuối, chạy xen kẽ 5 lượt mỗi bản; đồng hồ tiến 2 giây mỗi thao tác. Số là trung vị của p50, trong ngoặc là nhỏ nhất–lớn nhất. Bản đầu chỉ có 3/5 lượt chạy hết (2 lượt dừng vì lỗi khóa), bản cuối 5/5.

| Thao tác (1000 IP) | Bản đầu | Bản cuối |
|---|---|---|
| Cấp IP mới, bộ nhớ | 10,3 ms (10,0–10,8) | 3,6 ms (3,4–4,0) |
| Cấp lại IP cũ, bộ nhớ | 8,9 ms (8,7–9,7) | 2,2 ms (2,1–2,3) |
| Ghi tín hiệu, bộ nhớ | 9,5 ms (9,3–10,2) | 2,4 ms (2,2–2,5) |
| Cấp IP mới, file JSON | 53 ms (37–58) | 31 ms (17–38) |
| Cấp lại IP cũ, file JSON | 47 ms (34–52) | 24 ms (12–25) |
| Ghi tín hiệu, file JSON | 47 ms (38–49) | 22 ms (12–23) |
| `to_dict` cho 1000 bản ghi | 6,3 ms | 1,4 ms |
| 4 tiến trình × 25 phiên (gồm chờ khóa) | 1,29 s (0,50–1,30) | 1,22 s (0,33–1,26) |
| 4 tiến trình × 30 phiên | 1,61 s (0,53–1,71) | 1,40 s (0,39–1,46) |
| 8 tiến trình × 25 phiên | 3,06 s (1,36–3,78) | 2,48 s (0,75–2,65) |
| Một vòng health check | 5,8 s (5,3–6,0) | 2,2 s (2,2–2,3) |
| Mở Chrome có monitor | 668–726 ms (3 lượt) | 444 ms (388–523, 8 lượt) |
| Chênh lệch do monitor | 271–352 ms (3 lượt) | 126 ms (78–166, 8 lượt) |

- Bộ nhớ nhanh hơn khoảng 3–4 lần và ổn định. File JSON nhanh hơn khoảng 2 lần.
- **Đa tiến trình gần như không nhanh hơn** (khoảng 6–19% theo trung vị, và khoảng dao động chồng lên nhau).
- Bản trung gian có lỗi từng đạt 11 ms và 0,66 s. Sửa cho đúng làm mất phần lớn mức tăng đó.
- Phép đo file dao động theo thời điểm: cả hai bản đều có một lượt nhanh hơn hẳn. Chưa rõ nguyên nhân (có thể do trình diệt virus hoặc bộ đệm đĩa). Muốn chạy nhiều tiến trình nên dùng Redis, nhưng Redis chưa được đo.

Health check phát hiện đúng 2 proxy chết sau 2 vòng, không báo nhầm 8 proxy sống, và nhận ra cặp dùng chung IP thoát.

## 6. Lỗi đã sửa

| # | Lỗi | Trước | Sau | Cách sửa |
|---|---|---|---|---|
| 1 | Giao dịch lỗi không hoàn tác ở kho file | Điểm 1, kỳ vọng 100 | Điểm 100 | Lỗi thì lần sau nạp lại từ file |
| 2 | Không nhận ra file đã đổi | 220/2000 trùng dấu | 0/2000 | Dấu là mã băm nội dung thay cho mtime và kích thước |
| 3 | Tiến trình chết vì `PermissionError` trên Windows | Bản đầu 2/288, bản trung gian 6/288 | **0/600** | Coi là tranh chấp và thử lại; đọc, thay và xóa file cũng thử lại |
| 4 | `OSError 22` khi chạy bench | Đi kèm lỗi 3 ở các lượt có traceback | Không còn gặp | Không sửa riêng: nhiều khả năng là hệ quả của lỗi 3 |
| 5 | Mở Chrome lỗi khi đọc `DevToolsActivePort` | 2/3 lượt ngay trước khi sửa (6/6 đạt ở bản trung gian) | 0/8 lượt | Chờ và đọc lại |

Stress test bản cuối: 600 tiến trình, 0 bị dừng, 0 IP cấp trùng, 0 lệch bảng phiên, 0 cập nhật mất, 0 file khóa sót. Bản trung gian mất 31 cập nhật (22 + 9) do tiến trình chết. Với 0/600, tỷ lệ dừng thực có thể vẫn tới khoảng 0,5% (cận trên 95%).

7 test mới cho phần này; 6 test đỏ trên mã cũ, test còn lại giữ hành vi sẵn có. Thêm 2 test cho mục 2.3. Toàn bộ 155 test đạt ở bản này, ruff sạch.

Phạm vi chưa xử lý:
- Kho trong bộ nhớ không hoàn tác khi giao dịch lỗi, giống thiết kế ban đầu.
- Dọn file khóa cũ của tiến trình chết (sau 60 giây) chưa được thử với nhiều tiến trình cùng lúc.
- Stress test chạy trên một máy Windows.

## 7. Đo mục tiêu trên trang kiểm tra IP thật

Chrome thật, bản mã 30/11. Trang: ipify, icanhazip, ipinfo, httpbin. Mã 403 và 429 do httpbin trả theo yêu cầu, không phải bị chặn thật.

### 7.1. Điều phối và chống rò

3 vòng, trước khi sửa mục 7.2 và 7.3. Các kết luận giống nhau ở cả 3 vòng, nhưng ba vòng gần như lặp lại nên không phải ba mẫu độc lập.

| Mục tiêu | Kết quả mỗi vòng |
|---|---|
| Phiên giữ nguyên IP, kể cả khi mở lại trình duyệt | Đạt; 9/9 trang trả 200 |
| Hai phiên song song dùng proxy riêng | Đạt |
| Phát hiện 200, 429, 403 | 5/5 |
| Điểm sau 200, 429, 403, 403 | 98,1 → 93,0 → 70,5 → 40,5 (Quarantine) |
| Request còn đi qua proxy cũ sau khi chuyển | 0 |
| Proxy chết giữa phiên | Trang lỗi `ERR_PROXY_CONNECTION_FAILED`, không đi thẳng |
| Kết nối TCP đi thẳng ra ngoài | **0** (đối chứng không proxy: 12–14) |
| WebRTC lộ địa chỉ | **0** (đối chứng: 1) |
| Phát hiện proxy chết và proxy trùng IP thoát | Đúng |

**Không xác định được:**
- Rò DNS: phép thử không hợp lệ vì đối chứng không proxy cũng không để lại dấu vết.
- Uy tín IP: ipapi.is không trả các trường datacenter, proxy, abuse.
- UDP ngoài WebRTC: chưa đo.

### 7.2. Chuyển IP có đổi địa chỉ thật không

Kịch bản: 3 lần 403 trên IP đang dùng, rồi xin IP mới. Hai proxy ra cùng một địa chỉ; một proxy khác ra qua Cloudflare WARP (chế độ proxy cục bộ). Mỗi bản 3 vòng.

| | Trước khi sửa | Sau khi sửa |
|---|---|---|
| Không còn địa chỉ khác: chuyển sang proxy trùng địa chỉ vừa bị chặn | **3/3** | **0/2**; trả "hết IP" |
| Có địa chỉ khác: trang thấy địa chỉ mới | 2/2 | 3/3 |
| Phiên mới nhận đúng địa chỉ vừa bị chặn (khi có địa chỉ khác) | **2/2** | **0/3** |

Mẫu số nhỏ hơn 3 vì mỗi bản có một lượt bị ngắt kết nối Chrome (`ConnectionClosedError`). Chưa rõ nguyên nhân, và không tính các lượt đó.

Cách sửa: các proxy trùng địa chỉ thoát được coi là một IP, cả về số phiên lẫn khi bị chặn. Proxy chết không làm địa chỉ bị coi là bị chặn.

### 7.3. Thông tin khai báo của IP

| IP | Khai báo | Thực tế theo ipinfo | Trước khi sửa | Sau khi sửa |
|---|---|---|---|---|
| 1 | Mỹ, AWS, datacenter | VN, Viettel | Cấp cho yêu cầu Mỹ: 3/3 | **0/3**, cảnh báo sai quốc gia, ASN |
| 2 | VN, Viettel, dân cư | VN, Cloudflare | Cấp làm IP dân cư: 3/3 | **0/3**, cảnh báo sai loại, ASN |
| 3 | VN, Viettel, dân cư | VN, Viettel | Cấp đúng: 3/3 | 3/3 |
| 3, chưa kiểm tra lần nào | như trên | chưa biết | Được cấp: 3/3 | **0/3** |

Cách sửa: quốc gia, ASN và loại IP lấy từ health check (mặc định ipinfo.io). Khi health check bật, IP chưa được kiểm tra không được cấp; tắt bằng `BC_IP_REQUIRE_VERIFIED=false`.

### 7.4. Hồi quy sau khi sửa

| Kiểm tra | Kết quả |
|---|---|
| Test tự động | 178 đạt (7 test mới), ruff sạch |
| Tắt lần lượt 6 điểm của bản sửa | Test đỏ ở cả 6 |
| Đa tiến trình | 0/192 tiến trình dừng, 0 cập nhật mất, 0 IP cấp trùng |
| Chrome với site giả | 85/85 tín hiệu, 0 thừa; 51/51 request đúng proxy (1 lượt) |
| Cấp IP mới, bộ nhớ, 1000 IP (3 lượt, p50) | 4,0–4,1 → 4,9–5,4 ms |
| Cấp lại IP cũ | 2,2–2,7 → 2,4–2,6 ms |

### 7.5. Giới hạn

- **Chỉ nên dùng IP tĩnh.** Qua WARP, ipinfo và ipify thấy hai địa chỉ khác nhau, và địa chỉ ipinfo thấy đổi theo thời gian. Khi địa chỉ health check ghi nhận khác địa chỉ site thấy, việc chống trùng không đảm bảo.
- **Phụ thuộc ipinfo.io.** Nếu dịch vụ lỗi, mọi IP bị tính là proxy chết và vào Quarantine sau khoảng 2 vòng (suy từ luật điểm, chưa thử). Nên sửa trước khi pilot.
- **Nhận diện datacenter** dựa trên danh sách tên nhà mạng ngắn, nên sẽ sót.
- WARP là IP datacenter chạy trên cùng máy đo. Chưa thử proxy dân cư thật ở xa, proxy chậm hay rớt giữa chừng trên đường truyền thật.

## 8. Phần chưa chứng minh

- **Hiệu quả trên site thật.** Lần thử OpenTable duy nhất bị Akamai chặn ngay request đầu, trong khi trình duyệt thường trên cùng mạng vẫn vào được. Điều này gợi ý site nhận diện trình duyệt tự động chứ không chỉ IP. Khi đó IP pool không giúp vượt qua; nó chỉ giúp dừng sớm.
- **Uy tín IP thật** và hành vi với proxy thương mại.
- **Backend Redis** chỉ được thử với client giả.
- **Vận hành:** nhiều Chrome đồng thời (RAM, CPU), chạy liên tục nhiều giờ, Linux.

## 9. Điều kiện để bật ở production

Các ngưỡng là đề xuất.

| Bước | Điều kiện qua | Tình trạng |
|---|---|---|
| 1. Chính sách | Nhóm duyệt đổi nguyên tắc trong README; site đối tác cho phép bằng văn bản | Chưa |
| 2. Proxy thật | Ít nhất 2 proxy tĩnh ở xa, IP thoát khác nhau; 0 rò HTTP, DNS, WebRTC | Một phần (mục 7) |
| 3. Phát hiện | Trên dữ liệu thật chưa dùng để chỉnh: bắt ≥ 90%, báo nhầm ≤ 1%; xử lý 503 không có header và iframe đặt bàn bị chặn | Chưa (12/24 ở bộ 2) |
| 4. Tải | Redis thật trên máy giống production, 24 giờ, 0 tiến trình dừng, 0 cập nhật mất; ipinfo lỗi không làm cách ly cả pool | Chưa |
| 5. Pilot | Một site đối tác, có nhóm đối chứng không dùng pool | Chưa |

Nếu bước 5 không cho thấy khác biệt rõ so với đối chứng, nên bỏ IP pool. Với site chặn trình duyệt tự động, ưu tiên API đối tác hoặc link đặt bàn trực tiếp.

## Đính chính so với các số đã báo trước đây

| Đã báo | Đúng |
|---|---|
| `to_dict` nhanh hơn khoảng 20 lần | Khoảng 4,5–5 lần; số cũ chưa được đo |
| Cấp lại IP cũ 0,015 ms, nhanh hơn tới 1000 lần | 2,2 ms, khoảng 4 lần; số cũ do đồng hồ giả đứng yên |
| Monitor làm chậm khoảng 410–500 ms trước khi sửa | 271–352 ms; lần đo cũ chạy chồng với bench khác |
| "0 rò rỉ" ở lần đo đầu | Chỉ đúng với HTTP; WebRTC có rò |
| Logic không thay đổi sau tối ưu | Sai: phát sinh lỗi 1 và 2, nay đã sửa |
| Đa tiến trình nhanh gấp đôi sau tối ưu | Không giữ được sau khi sửa lỗi 2 và 3; nay khoảng 6–19% |
| 0/200 cập nhật bị mất ở bản đầu | Không ổn định: 3 lượt hoàn tất đo lại mất 0, 3 và 50, do bench không kiểm mã thoát của tiến trình con |
| IP0 nhận tín hiệu xấu ở 13 site | 5 trong 13, gồm cả 5 tín hiệu BLOCK sai từ iframe |
| Điểm lệch tối đa 0,07 do hồi điểm theo thời gian | Là suy đoán hợp lý, chưa kiểm chứng riêng |
| Trễ "điểm được lưu" 0,33 ms | Chỉ là cập nhật trong bộ nhớ với 3 IP, không phải ghi file |
| Chuyển IP thành công trong lần đo mục tiêu đầu | Chỉ đổi proxy; địa chỉ thoát không đổi (nay đã sửa, mục 7.2) |

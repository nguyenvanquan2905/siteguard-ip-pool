# Script đo

Cài `pip install -e ".[dev]"`, rồi chạy `python benchmarks/<tên>.py`. Đóng các chương trình nặng và chạy từng script một: chạy chồng nhau làm sai số đo tốc độ.

| Script | Đo gì | Cần |
|---|---|---|
| `bench_core.py` | Ngưỡng điểm, hồi điểm, tốc độ, mô phỏng, đa tiến trình, health check | Không cần mạng |
| `stress.py <vòng>` | Nhiều tiến trình cùng ghi; đếm tiến trình chết và cập nhật mất | Không cần mạng |
| `sim_and_faults.py` | Mô phỏng bật/tắt pool, hoàn tác, ca phát hiện khó | Không cần mạng |
| `bench_live.py` | Phát hiện và định tuyến bằng Chrome với site giả | Chrome |
| `goals.py` | Điều phối và rò rỉ trên trang kiểm tra IP | Chrome, mạng, Windows |
| `exits.py [cổng SOCKS5]` | Chuyển IP có đổi địa chỉ thật không, thông tin khai báo | Chrome, mạng |
| `public_ip.py default` | Các trang xem IP và WebRTC | Chrome, mạng |
| `pages_tuned_set.py` | Bộ trang đã dùng để chỉnh `pages.py`: **không** còn độc lập | Mạng |
| `pages_holdout.py` | Bộ trang độc lập; chỉnh theo nó thì cần bộ mới | Mạng |

`cdp.py` và `infra.py` là thư viện dùng chung.

`exits.py` không có cổng SOCKS5 thì bỏ qua phép thử có IP thứ hai.

Kết quả ghi vào `benchmarks/results/`, trang tải về vào `benchmarks/real_pages/`; git bỏ qua cả hai. **Đừng chia sẻ `real_pages/`**: trang lỗi của một số site có in IP của bạn.

Trong `goals.py`, `dns_name_in_os_cache` không phải bằng chứng: đối chứng không proxy cũng cho `false`.

Số đã công bố: [docs/danh-gia-kha-thi.md](../docs/danh-gia-kha-thi.md). Báo cáo đo bằng bản script trước khi chuyển vào repo, trong dự án Booking. Các script so bản cũ/mới của báo cáo cần mã cũ nên không có ở đây.

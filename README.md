# siteguard-ip-pool

Quản lý nhóm IP đi ra cho trình duyệt tự động: giữ mỗi phiên trên một IP, chấm điểm IP theo từng site, cách ly IP bị chặn, kiểm tra proxy, và phát hiện bị chặn qua CDP. Tách từ module `browser_control/guard/ip_pool` của dự án Booking.

Module **không** giả dấu vân tay trình duyệt, không giải CAPTCHA. Khi site chặn, ứng dụng nên dừng, không thử lại ngay bằng IP khác. Chỉ dùng trên site cho phép tự động hóa.

## Cài đặt

```
pip install -e ".[dev]"      # thêm redis: ".[dev,redis]"
pytest
ruff check src tests
```

Cần Python 3.12 trở lên, và Chrome hoặc Chromium nếu dùng `ChromiumProxyRouter`.

## Dùng nhanh

Tạo `ips.json` (mỗi `proxy_url` là một proxy không mật khẩu, ra qua một IP tĩnh):

```json
{"ips": [{"ip_id": "IP01", "proxy_url": "http://127.0.0.1:8101",
          "country": "VN", "asn": "Viettel", "ip_type": "residential"}]}
```

```python
import asyncio
from pathlib import Path

from siteguard_ip_pool import Criteria, IpPoolSettings, build_ip_pool


async def main():
    pool = build_ip_pool(IpPoolSettings(inventory_path=Path("ips.json")))
    await pool.health.run_once()  # chưa kiểm tra thì chưa được cấp
    lease = await pool.sessions.acquire("phien-1", Criteria(country="VN"), site="vidu")
    if lease is None:
        return  # hết IP phù hợp
    route = await pool.router.open(lease, watch_hosts=["vidu.vn"])

    async def on_signal(signal, url):
        await pool.sessions.report_ip(lease.ip_id, signal, site="vidu")

    route.monitor.on_signal = on_signal
    try:
        print(route.browser_options["cdp_url"])  # gắn Playwright / browser-use vào đây
    finally:
        await route.close()
        await pool.sessions.release("phien-1")


asyncio.run(main())
```

## Cấu hình (biến môi trường)

| Biến | Mặc định | Ý nghĩa |
|---|---|---|
| `BC_IP_INVENTORY_PATH` | trống | File kho IP; trống thì `build_ip_pool` trả `None` (pool tắt) |
| `BC_IP_REDIS_URL` | trống | Dùng Redis thay file |
| `BC_IP_ROUTER` | `chromium` | `chromium` hoặc `static` |
| `BC_IP_MAX_SESSIONS_PER_IP` | 1 | Số phiên trên một địa chỉ thoát |
| `BC_IP_SESSION_TTL_SECONDS` | 7200 | Bỏ phiên không hoạt động |
| `BC_IP_HEALTH_INTERVAL_SECONDS` | 600 | 0 là tắt |
| `BC_IP_HEALTH_URL` | `https://ipinfo.io/json` | Dịch vụ cho biết IP, quốc gia, nhà mạng |
| `BC_IP_REQUIRE_VERIFIED` | `true` | Chỉ cấp IP đã kiểm tra (khi health check bật) |

## Các phần

| File | Việc |
|---|---|
| `models.py` | Bản ghi IP, tiêu chí, lease, tín hiệu |
| `inventory.py` | Kho IP (bộ nhớ, file JSON, Redis) và phân nhóm Active / Warning / Quarantine |
| `reputation.py` | Phân loại phản hồi và chấm điểm |
| `allocator.py`, `sessions.py` | Chọn IP, giữ phiên, chuyển IP |
| `health.py` | Kiểm tra proxy, đối chiếu quốc gia và nhà mạng |
| `routing.py` | Mở Chrome qua proxy, chặn rò WebRTC |
| `monitor.py`, `pages.py` | Phát hiện bị chặn qua CDP và nội dung trang |

## Trạng thái và giới hạn

Mức **nguyên mẫu**, chưa nên bật ở production. Số đo đầy đủ: [docs/danh-gia-kha-thi.md](docs/danh-gia-kha-thi.md).


- Chưa chứng minh hiệu quả trên site thật.
- Nhận diện trang chặn trả HTTP 200: 12/24 trên bộ thử chưa từng thấy, báo nhầm 5/20 trang cố tình dễ nhầm, 0/28 trang thật.
- Redis mới thử với client giả.
- Chỉ dùng IP **tĩnh**: với IP xoay, địa chỉ kiểm tra thấy có thể khác địa chỉ site thấy.
- Nếu dịch vụ ở `BC_IP_HEALTH_URL` lỗi, mọi IP có thể vào Quarantine.
- Log không che dữ liệu cá nhân như bản trong Booking; đừng đưa dữ liệu khách vào `session_id`.

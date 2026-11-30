"""Second page set, written after pages.py was frozen: the reported result.

Once pages.py is tuned on it, it stops being independent too. Needs a new set then."""

import pages_tuned_set as h

W, B, S, R, L = h.W, h.B, h.S, h.R, h.LOREM
h.POS = {
    "cf_turnstile_iframe": (
        S,
        W(
            "shop.vn",
            "<h1>shop.vn</h1><p>Verify you are human by completing the action below.</p><div id=cf-chl-widget></div>",
        ),
    ),
    "cf_1015": (
        R,
        W(
            "Rate limited",
            "<h1>Error 1015</h1><h2>You are being rate limited</h2><p>The owner of this website has banned you temporarily.</p>",
        ),
    ),
    "cf_1006": (
        B,
        W(
            "Access denied",
            "<h1>Error 1006</h1><p>The owner of this website has banned your IP address (1.2.3.4).</p>",
        ),
    ),
    "akamai_bm": (
        S,
        W("", "<div id='sec-if-cpt-container'></div><script src='/abc/xyz'></script>"),
    ),
    "kasada": (
        S,
        W("", "<script>window.KPSDK={};</script><script src='/149e9513/ips.js'></script>"),
    ),
    "wordfence": (
        B,
        W(
            "Your access to this site has been limited",
            "<h1>Your access to this site has been limited by the site owner</h1><p>Your access to this service has been limited. (HTTP response code 503)</p>",
        ),
    ),
    "wordfence_block": (
        B,
        W(
            "Blocked",
            "<h1>A potentially unsafe operation has been detected in your request to this site</h1>",
        ),
    ),
    "iis": (
        B,
        W(
            "403 - Forbidden: Access is denied.",
            "<h2>403 - Forbidden: Access is denied.</h2><h3>You do not have permission to view this directory.</h3>",
        ),
    ),
    "azure_fd": (
        B,
        W("", "<h2>Our services aren't available right now</h2><p>The request is blocked.</p>"),
    ),
    "barracuda": (
        B,
        W("Barracuda", "<h1>The requested page has been blocked</h1><p>Contact administrator</p>"),
    ),
    "fortiweb": (
        B,
        W(
            "Web Page Blocked!",
            "<h1>Web Page Blocked!</h1><p>The page cannot be displayed. Attack ID: 20000051</p>",
        ),
    ),
    "geo_en": (B, W("Not available", "<p>This content is not available in your country.</p>")),
    "plain_en": (
        B,
        W(
            "Blocked",
            "<p>We have detected suspicious activity from your network and your access is suspended.</p>",
        ),
    ),
    "ddosguard": (S, W("DDoS-Guard", "<h1>Checking your browser before accessing shop.vn</h1>")),
    "geetest": (
        S,
        W(
            "Xác thực",
            "<p>Vui lòng kéo thanh trượt để hoàn thành xác thực</p><div id='geetest'></div>",
        ),
    ),
    "shopee_like": (S, W("Verify", "<p>Slide to verify</p><div class='captcha-box'></div>")),
    "arkose": (
        S,
        W("Verification", "<iframe src='https://client-api.arkoselabs.com/fc/'></iframe>"),
    ),
    "recaptcha_full": (
        S,
        W(
            "shop",
            "<p>Please complete this step to continue</p><form><div class=g-recaptcha data-sitekey=x></div></form>",
        ),
    ),
    "vn_robot": (
        S,
        W("Xác thực", "<p>Tích vào ô bên dưới để chứng minh bạn không phải là người máy</p>"),
    ),
    "vn_img": (
        S,
        W("Bảo mật", "<p>Nhập mã captcha trong hình</p><form><input name=answer></form>"),
    ),
    "vn_block2": (B, W("Cảnh báo", "<p>Hệ thống đã chặn truy cập từ địa chỉ của bạn.</p>")),
    "vn_block3": (
        B,
        W("Lỗi", "<h1>Bạn không có quyền truy cập trang này</h1><p>Mã lỗi: WAF-1001</p>"),
    ),
    "vn_rate2": (R, W("Lỗi", "<p>Quá nhiều yêu cầu, hãy thử lại sau 1 phút.</p>")),
    "rate2": (
        R,
        W(
            "Whoa there",
            "<p>You have exceeded the number of allowed requests. Try again later.</p>",
        ),
    ),
}
h.NEG = {
    "newsletter_recaptcha": W(
        "Sắp mở",
        "<p>Nhận tin khai trương</p><form><input type=email></form><p>This site is protected by reCAPTCHA</p>",
    ),
    "phone_step_widget": W(
        "Đặt bàn",
        "<form><input type=tel><div class='g-recaptcha'></div><button>Tiếp</button></form>",
    ),
    "confirm_step_widget": W(
        "Xác nhận đặt bàn",
        "<p>19:00 thứ Sáu, 4 người</p><div class='g-recaptcha'></div><button>Xác nhận đặt bàn</button>",
    ),
    "spa_hcaptcha": W(
        "App", "<div id=__next></div><script src='https://js.hcaptcha.com/1/api.js'></script>"
    ),
    "deposit": W(
        "Thanh toán", "<h1>Giao dịch bị ngân hàng từ chối</h1><a href='/retry'>Thử lại</a>"
    ),
    "blacklist_notice": W(
        "Thông báo", "<p>Số điện thoại của bạn đã bị khóa vì không đến 3 lần.</p>"
    ),
    "guest_banned": W("Thông báo", "<p>Bạn bị cấm đặt bàn trong 7 ngày do hủy trễ.</p>"),
    "closed": W("Tạm đóng cửa", "<p>Nhà hàng tạm đóng cửa đến hết tháng.</p>"),
    "404": W("404", "<h1>Không tìm thấy trang</h1>"),
    "session_expired": W("Phiên hết hạn", "<p>Phiên làm việc đã hết hạn. Tải lại trang.</p>"),
    "cookie": W(
        "Nhà hàng", "<p>Chúng tôi dùng cookie.</p><button>Đồng ý</button><button>Từ chối</button>"
    ),
    "age": W("Xác nhận tuổi", "<p>Bạn đã đủ 18 tuổi?</p><button>Có</button><button>Không</button>"),
    "ip_video": W("Camera IP", "<p>Camera IP cao cấp, hàng không bị khóa vùng.</p>"),
    "vip_room": W("Phòng VIP", "<p>Phòng VIP không bị chặn tầm nhìn ra sông.</p>"),
    "hold": W(
        "Giữ bàn",
        "<p>Bàn của bạn được giữ 5 phút. Press and hold the table button to change it.</p>",
    ),
    "maintenance": W("Bảo trì", "<p>Hệ thống đang bảo trì.</p>"),
    "email_verify": W("Xác nhận email", "<p>Xác nhận bạn là chủ hộp thư bằng liên kết đã gửi.</p>"),
    "redirecting": W(
        "Chuyển hướng", "<p>Đang chuyển hướng...</p><script>location='/home'</script>"
    ),
    "quota_table": W(
        "Giới hạn",
        "<p>Bạn đã gửi quá nhiều yêu cầu đặt bàn cho tối nay, tối đa 2 bàn mỗi khách.</p>",
    ),
    "empty": "",
}
h.URLS = """https://www.djangoproject.com/ https://flask.palletsprojects.com/ https://nodejs.org/en https://www.rust-lang.org/
https://go.dev/ https://www.postgresql.org/ https://redis.io/ https://www.debian.org/ https://ubuntu.com/
https://www.mozilla.org/en-US/ https://www.apache.org/ https://getbootstrap.com/ https://tailwindcss.com/ https://vuejs.org/
https://angular.dev/ https://svelte.dev/ https://www.typescriptlang.org/ https://jquery.com/ https://httpbin.org/forms/post
https://the-internet.herokuapp.com/login https://quotes.toscrape.com/ https://books.toscrape.com/ https://www.scrapethissite.com/pages/
https://thanhnien.vn/ https://dantri.com.vn/ https://gitlab.com/users/sign_in https://stackoverflow.com/questions
https://caniuse.com/ https://squoosh.app/ https://tldraw.com/ https://www.openstreetmap.org/""".split()
h.main()

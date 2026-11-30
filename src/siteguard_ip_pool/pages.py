"""Block / challenge pages recognised by their content, e.g. served with HTTP 200.

Only a *thin* page without fields to fill in can be one: an article about CAPTCHAs is long,
a booking form with a CAPTCHA widget has fields. The HTML is the server's answer, so a
challenge that scripts draw later is not seen here (the attempt's outcome reports it).
"""

from __future__ import annotations

import re
from html.parser import HTMLParser

from siteguard_ip_pool.models import Signal

THIN_TEXT = 1200  # more visible text than this is real content
SHORT_TEXT = 400  # below this a phrase counts anywhere, not only in the title / headings

_BLOCK = re.compile(
    r"access (?:to this (?:page|site|website) (?:has been |is |was )?)?denied|"
    r"you have been (?:blocked|banned)|(?:request|access) (?:has been |was |is )?blocked|"
    r"request unsuccessful|request rejected|^(?:403|error 403)?\W*forbidden|error 1020|"
    r"your ip (?:address )?(?:has been |is |was )?(?:blocked|banned|blacklisted)|"
    r"(?:quyền )?truy cập (?:của bạn )?(?:đã )?bị (?:từ chối|chặn)|từ chối truy cập|"
    # not "yêu cầu bị từ chối": a full restaurant says that too
    r"\bip\b.{0,40}bị (?:tạm )?(?:chặn|khóa|khoá)|bạn (?:đã |đang )?bị (?:chặn|cấm)|"
    r"mod_security",
    re.I,
)
_RATE = re.compile(
    r"too many requests|rate limit(?:ed| exceeded)|quá nhiều yêu cầu|"
    r"requests too (?:quickly|fast)|(?:thao tác|truy cập) quá nhanh",
    re.I,
)
_IMAGE_CAPTCHA = re.compile(  # not "protected by reCAPTCHA" under an ordinary one-field form
    r"(?:nhập|điền|enter|type|solve)[^.]{0,30}(?:mã bảo vệ|captcha)|characters you see", re.I
)
_CHALLENGE = re.compile(
    r"just a moment|verify(?:ing)? (?:that )?you(?:'re|’re| are) (?:a )?(?:human|not a (?:ro)?bot)|"
    r"are you (?:a )?(?:robot|human)|robot check|human verification|not a robot|"
    r"checking (?:your browser|if the site connection is secure)|press (?:&|and) hold|"
    r"unusual (?:traffic|activity)|pardon our interruption|security (?:check(?!-)|verification)|"
    r"complete the captcha|solve the captcha|"
    r"xác (?:minh|nhận|thực) (?:rằng )?bạn (?:là (?:con )?người|không phải)|"
    r"không phải (?:là )?(?:robot|người máy)|"
    r"(?:nhập|hoàn thành|giải) (?:mã )?captcha|kiểm tra bảo mật|lưu lượng (?:truy cập )?bất thường",
    re.I,
)
_VENDOR = re.compile(
    r"_cf_chl_opt|captcha-delivery\.com|px-captcha|gokuProps|awsWafCookieDomainList|"
    r"sec-if-cpt-container|_Incapsula_Resource[^\"'>]*edet",
)
_WIDGET = re.compile(r"\b(?:g-recaptcha|h-captcha|cf-turnstile|px-captcha|frc-captcha)\b")
_WIDGET_SRC = re.compile(
    r"recaptcha/(?:api2|enterprise)/(?:anchor|bframe)|hcaptcha\.com|captcha-delivery\.com|"
    r"challenges\.cloudflare\.com|arkoselabs\.com",
)
_NO_FIELD = {"hidden", "submit", "button", "checkbox", "radio", "image", "reset"}
_HIDDEN_TAGS = {"script", "style", "template", "svg"}
_HEADINGS = {"title", "h1", "h2"}


class _Page(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.text: list[str] = []
        self.heads: list[str] = []
        self.fields = 0
        self.widget = False
        self.buttons = 0
        self.login = False
        self._hidden = 0
        self._head: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k: (v or "") for k, v in attrs}
        if tag in _HIDDEN_TAGS:
            self._hidden += 1
        elif tag in _HEADINGS:
            self._head = tag
            self.heads.append("")
        if tag == "button":
            self.buttons += 1
        if tag == "a" and re.search(r"log-?in|sign-?in|dang-?nhap", a.get("href", ""), re.I):
            self.login = True
        marks = f"{a.get('class', '')} {a.get('id', '')}"
        if _WIDGET.search(marks) and a.get("data-size") != "invisible":
            self.widget = True
        if tag == "iframe" and _WIDGET_SRC.search(a.get("src", "")):
            self.widget = True
        name = f"{a.get('name', '')} {a.get('id', '')}".lower()
        if tag in ("input", "select", "textarea") and "captcha" not in name:
            kind = a.get("type", "text").lower()
            if tag != "input" or kind not in _NO_FIELD:
                self.fields += 1

    def handle_endtag(self, tag: str) -> None:
        if tag in _HIDDEN_TAGS:
            self._hidden = max(0, self._hidden - 1)
        elif tag == self._head:
            self._head = None

    def handle_data(self, data: str) -> None:
        if self._hidden:
            return
        if self._head is not None:
            self.heads[-1] += data
        if self._head != "title":
            self.text.append(data)


def classify_page(html: str) -> Signal | None:
    """BLOCK / RATE_LIMIT / SUSPICIOUS when the page *is* a block or challenge, else None."""
    page = _Page()
    page.feed(html)
    page.close()
    text = " ".join(" ".join(page.text).split())
    if len(text) > THIN_TEXT or page.fields > 1:
        return None
    if page.fields == 1:  # an image CAPTCHA asks for one answer; so does an OTP form
        return Signal.SUSPICIOUS if _IMAGE_CAPTCHA.search(text) else None
    if page.login:
        return None  # "access denied, please log in" is about the account
    if (page.widget and page.buttons < 2) or (len(text) <= SHORT_TEXT and _VENDOR.search(html)):
        return Signal.SUSPICIOUS
    places = [" ".join(h.split()) for h in page.heads]
    if len(text) <= SHORT_TEXT:
        places.append(text)
    for pattern, signal in (
        (_BLOCK, Signal.BLOCK),
        (_RATE, Signal.RATE_LIMIT),
        (_CHALLENGE, Signal.SUSPICIOUS),
    ):
        if any(pattern.search(p) for p in places):
            return signal
    return None

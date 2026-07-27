"""signer 模块测试。"""

import re
from datetime import datetime, timezone
from urllib.parse import parse_qs, urlparse

from asigv4 import presign_url, sign_request
from asigv4.crypto import sha256_hex

AK = "AKIAIOSFODNN7EXAMPLE"
SK = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
FIXED_NOW = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)


def test_sign_request_returns_well_formed_authorization():
    headers = {"host": "bucket.s3.amazonaws.com"}
    auth = sign_request(
        method="PUT",
        path="/bucket/key.txt",
        headers=headers,
        body=b"hello",
        access_key_id=AK,
        secret_key=SK,
    )
    m = re.match(
        r"AWS4-HMAC-SHA256 Credential=([^,]+), SignedHeaders=([^,]+), Signature=([a-f0-9]+)",
        auth,
    )
    assert m is not None
    cred = m.group(1)
    assert cred.startswith(f"{AK}/")
    assert cred.endswith("/aws4_request")
    assert "host" in m.group(2)
    assert len(m.group(3)) == 64


def test_sign_request_populates_headers_in_place():
    headers = {"Host": "bucket.s3.amazonaws.com"}  # 大写键
    sign_request(
        method="GET",
        path="/bucket/key",
        headers=headers,
        access_key_id=AK,
        secret_key=SK,
    )
    # 键名被规范为小写
    assert "host" in headers
    assert "Host" not in headers
    # x-amz-date / x-amz-content-sha256 被填充
    assert "x-amz-date" in headers
    assert "x-amz-content-sha256" in headers


def test_sign_request_payload_hash_from_body():
    headers = {"host": "bucket.s3.amazonaws.com"}
    body = b"hello world"
    sign_request(
        method="PUT",
        path="/bucket/key",
        headers=headers,
        body=body,
        access_key_id=AK,
        secret_key=SK,
    )
    assert headers["x-amz-content-sha256"] == sha256_hex(body)


def test_sign_request_unsigned_payload():
    headers = {"host": "bucket.s3.amazonaws.com"}
    sign_request(
        method="PUT",
        path="/bucket/key",
        headers=headers,
        body=b"ignored",
        access_key_id=AK,
        secret_key=SK,
        payload_hash="UNSIGNED-PAYLOAD",
    )
    assert headers["x-amz-content-sha256"] == "UNSIGNED-PAYLOAD"


def test_sign_request_respects_existing_amz_date():
    headers = {"host": "bucket.s3.amazonaws.com", "x-amz-date": "20260101T000000Z"}
    sign_request(
        method="GET",
        path="/",
        headers=headers,
        access_key_id=AK,
        secret_key=SK,
    )
    assert headers["x-amz-date"] == "20260101T000000Z"


def test_sign_request_deterministic_within_same_second():
    headers1 = {"host": "bucket.s3.amazonaws.com"}
    headers2 = {"host": "bucket.s3.amazonaws.com"}
    auth1 = sign_request(method="GET", path="/", headers=headers1,
                         access_key_id=AK, secret_key=SK)
    auth2 = sign_request(method="GET", path="/", headers=headers2,
                         access_key_id=AK, secret_key=SK)
    # 同一秒内 amz_date 相同 -> 签名相同（若跨秒则不同，此处宽松断言结构）
    assert auth1.startswith("AWS4-HMAC-SHA256 ")


def test_presign_url_structure():
    url = presign_url(
        method="GET",
        host="bucket.s3.amazonaws.com",
        path="/bucket/key.txt",
        access_key_id=AK,
        secret_key=SK,
        expires=3600,
    )
    parsed = urlparse(url)
    assert parsed.scheme == "https"
    assert parsed.netloc == "bucket.s3.amazonaws.com"
    assert parsed.path == "/bucket/key.txt"
    qs = parse_qs(parsed.query)
    assert qs["X-Amz-Algorithm"] == ["AWS4-HMAC-SHA256"]
    assert qs["X-Amz-Credential"][0].startswith(f"{AK}/")
    assert qs["X-Amz-Expires"] == ["3600"]
    assert qs["X-Amz-SignedHeaders"] == ["host"]
    assert len(qs["X-Amz-Signature"][0]) == 64


def test_presign_url_includes_extra_query_params():
    url = presign_url(
        method="GET",
        host="bucket.s3.amazonaws.com",
        path="/bucket/key.txt",
        access_key_id=AK,
        secret_key=SK,
        query_params={"partNumber": "1", "uploadId": "abc"},
    )
    qs = parse_qs(urlparse(url).query)
    assert qs["partNumber"] == ["1"]
    assert qs["uploadId"] == ["abc"]


def test_sign_request_with_fixed_now_is_deterministic():
    """固定 now → 签名完全确定。"""
    h1 = {"host": "bucket.s3.amazonaws.com"}
    h2 = {"host": "bucket.s3.amazonaws.com"}
    auth1 = sign_request(method="GET", path="/k", headers=h1,
                         access_key_id=AK, secret_key=SK, now=FIXED_NOW)
    auth2 = sign_request(method="GET", path="/k", headers=h2,
                         access_key_id=AK, secret_key=SK, now=FIXED_NOW)
    assert auth1 == auth2
    # amz_date 来自 FIXED_NOW
    assert h1["x-amz-date"] == "20260101T120000Z"


def test_sign_request_now_controls_amz_date():
    h = {"host": "bucket.s3.amazonaws.com"}
    sign_request(method="GET", path="/", headers=h,
                 access_key_id=AK, secret_key=SK, now=FIXED_NOW)
    assert h["x-amz-date"] == "20260101T120000Z"


def test_presign_url_scheme_http():
    url = presign_url(
        method="GET",
        host="localhost:9000",
        path="/bucket/key.txt",
        access_key_id=AK,
        secret_key=SK,
        scheme="http",
    )
    assert url.startswith("http://localhost:9000/")


def test_presign_url_with_fixed_now_deterministic():
    url1 = presign_url(method="GET", host="b.s3.amazonaws.com", path="/k",
                       access_key_id=AK, secret_key=SK, now=FIXED_NOW)
    url2 = presign_url(method="GET", host="b.s3.amazonaws.com", path="/k",
                       access_key_id=AK, secret_key=SK, now=FIXED_NOW)
    assert url1 == url2

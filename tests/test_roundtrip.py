"""roundtrip 闭环测试：sign → verify，presign → verify。

这是核心正确性验证：自签自验必须通过，篡改后必须失败。
"""

import asyncio
from datetime import datetime, timezone
from urllib.parse import parse_qs, urlparse

import pytest

from asigv4 import (
    InvalidAuthorizationError,
    presign_url,
    RequestExpiredError,
    sign_request,
    SigV4Error,
    SigV4Verifier,
    SignatureMismatchError,
    UnknownAccessKeyError,
)

AK = "AKIAIOSFODNN7EXAMPLE"
SK = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
KEYS = {AK: SK}
FIXED_NOW = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)


def make_verifier(**kwargs):
    return SigV4Verifier(lambda ak: KEYS.get(ak), **kwargs)


# ---------- Authorization 头路径 ----------


async def test_roundtrip_header_sign_then_verify():
    verifier = make_verifier()
    body = b"hello world"
    headers = {"host": "bucket.s3.amazonaws.com"}
    auth = sign_request(
        method="PUT", path="/bucket/key.txt", headers=headers,
        body=body, access_key_id=AK, secret_key=SK,
    )
    headers["authorization"] = auth

    ak = await verifier.verify(
        method="PUT", path="/bucket/key.txt",
        headers=headers, query_params={}, body=body,
    )
    assert ak == AK


async def test_roundtrip_header_body_as_bytes_directly():
    """body 直接传 bytes，无需 async 包装。"""
    verifier = make_verifier()
    body = b"hello world"
    headers = {"host": "bucket.s3.amazonaws.com"}
    auth = sign_request(
        method="PUT", path="/bucket/key.txt", headers=headers,
        body=body, access_key_id=AK, secret_key=SK,
    )
    headers["authorization"] = auth

    ak = await verifier.verify(
        method="PUT", path="/bucket/key.txt",
        headers=headers, query_params={}, body=body,
    )
    assert ak == AK


async def test_roundtrip_header_body_as_callable():
    """body 传 callable，保持惰性。"""
    verifier = make_verifier()
    body = b"hello world"
    headers = {"host": "bucket.s3.amazonaws.com"}
    auth = sign_request(
        method="PUT", path="/bucket/key.txt", headers=headers,
        body=body, access_key_id=AK, secret_key=SK,
    )
    headers["authorization"] = auth

    async def body_provider():
        return body

    ak = await verifier.verify(
        method="PUT", path="/bucket/key.txt",
        headers=headers, query_params={}, body=body_provider,
    )
    assert ak == AK


async def test_roundtrip_header_unsigned_payload_no_body_read():
    """UNSIGNED-PAYLOAD 时 body callable 不应被调用。"""
    verifier = make_verifier()
    headers = {"host": "bucket.s3.amazonaws.com"}
    auth = sign_request(
        method="PUT", path="/bucket/key.txt", headers=headers,
        body=b"ignored", access_key_id=AK, secret_key=SK,
        payload_hash="UNSIGNED-PAYLOAD",
    )
    headers["authorization"] = auth

    call_count = 0

    async def body_provider():
        nonlocal call_count
        call_count += 1
        return b"should not be read"

    ak = await verifier.verify(
        method="PUT", path="/bucket/key.txt",
        headers=headers, query_params={}, body=body_provider,
    )
    assert ak == AK
    assert call_count == 0


async def test_roundtrip_header_streaming_payload_no_body_read():
    """STREAMING-* 时 body callable 不应被调用（分块上传场景）。"""
    verifier = make_verifier()
    headers = {"host": "bucket.s3.amazonaws.com"}
    streaming_hash = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD"
    auth = sign_request(
        method="PUT", path="/bucket/key.txt", headers=headers,
        body=b"ignored", access_key_id=AK, secret_key=SK,
        payload_hash=streaming_hash,
    )
    headers["authorization"] = auth

    call_count = 0

    async def body_provider():
        nonlocal call_count
        call_count += 1
        return b"should not be read"

    ak = await verifier.verify(
        method="PUT", path="/bucket/key.txt",
        headers=headers, query_params={}, body=body_provider,
    )
    assert ak == AK
    assert call_count == 0


async def test_roundtrip_header_get_no_body():
    verifier = make_verifier()
    headers = {"host": "bucket.s3.amazonaws.com"}
    auth = sign_request(
        method="GET", path="/bucket/key.txt", headers=headers,
        access_key_id=AK, secret_key=SK,
    )
    headers["authorization"] = auth

    ak = await verifier.verify(
        method="GET", path="/bucket/key.txt",
        headers=headers, query_params={},
    )
    assert ak == AK


async def test_roundtrip_header_with_query_params():
    verifier = make_verifier()
    headers = {"host": "bucket.s3.amazonaws.com"}
    qp = {"prefix": "logs/", "max-keys": "100"}
    auth = sign_request(
        method="GET", path="/bucket", headers=headers,
        query_params=qp, access_key_id=AK, secret_key=SK,
    )
    headers["authorization"] = auth

    ak = await verifier.verify(
        method="GET", path="/bucket",
        headers=headers, query_params=qp,
    )
    assert ak == AK


# ---------- 时间自由控制 ----------


async def test_deterministic_sign_and_verify_with_fixed_now():
    """固定 now 签名与校验 → 完全确定性闭环。"""
    verifier = make_verifier()
    headers = {"host": "bucket.s3.amazonaws.com"}
    auth1 = sign_request(
        method="GET", path="/k", headers=headers,
        access_key_id=AK, secret_key=SK, now=FIXED_NOW,
    )
    headers1 = {"host": "bucket.s3.amazonaws.com", "authorization": auth1,
                "x-amz-date": headers["x-amz-date"],
                "x-amz-content-sha256": headers["x-amz-content-sha256"]}

    # 相同 now 再次签名 → 完全一致（确定性）
    headers2 = {"host": "bucket.s3.amazonaws.com"}
    auth2 = sign_request(
        method="GET", path="/k", headers=headers2,
        access_key_id=AK, secret_key=SK, now=FIXED_NOW,
    )
    assert auth1 == auth2

    # 用同一 now 校验（skew = 0）
    ak = await verifier.verify(
        method="GET", path="/k", headers=headers1,
        query_params={}, now=FIXED_NOW,
    )
    assert ak == AK


async def test_clock_injection_for_verifier():
    """构造器注入 clock 固定时间。"""
    verifier = make_verifier(clock=lambda: FIXED_NOW)
    headers = {"host": "bucket.s3.amazonaws.com"}
    auth = sign_request(
        method="GET", path="/k", headers=headers,
        access_key_id=AK, secret_key=SK, now=FIXED_NOW,
    )
    headers["authorization"] = auth

    ak = await verifier.verify(
        method="GET", path="/k", headers=headers, query_params={},
    )
    assert ak == AK


async def test_max_skew_none_disables_check():
    """max_skew_seconds=None 彻底关闭偏差检查，旧时间也能过。"""
    verifier = make_verifier(max_skew_seconds=None)
    old_now = datetime(2020, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
    headers = {"host": "bucket.s3.amazonaws.com"}
    auth = sign_request(
        method="GET", path="/k", headers=headers,
        access_key_id=AK, secret_key=SK, now=old_now,
    )
    headers["authorization"] = auth

    # 用真实当前时间校验，偏差巨大但因 max_skew=None 不报错
    ak = await verifier.verify(
        method="GET", path="/k", headers=headers, query_params={},
    )
    assert ak == AK


async def test_skew_exceeds_raises():
    """max_skew 较小且签名时间过旧 → RequestExpiredError。"""
    verifier = make_verifier(max_skew_seconds=60)
    old_now = datetime(2020, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
    headers = {"host": "bucket.s3.amazonaws.com"}
    auth = sign_request(
        method="GET", path="/k", headers=headers,
        access_key_id=AK, secret_key=SK, now=old_now,
    )
    headers["authorization"] = auth
    with pytest.raises(RequestExpiredError):
        await verifier.verify(
            method="GET", path="/k", headers=headers, query_params={},
        )


async def test_verify_now_per_call_override():
    """verify(now=) per-call 覆盖构造器 clock。"""
    # 构造器用真实时间，但 per-call 用固定时间
    verifier = make_verifier()
    headers = {"host": "bucket.s3.amazonaws.com"}
    auth = sign_request(
        method="GET", path="/k", headers=headers,
        access_key_id=AK, secret_key=SK, now=FIXED_NOW,
    )
    headers["authorization"] = auth

    ak = await verifier.verify(
        method="GET", path="/k", headers=headers,
        query_params={}, now=FIXED_NOW,
    )
    assert ak == AK


# ---------- 预签名 URL 路径 ----------


async def test_roundtrip_presign_then_verify():
    verifier = make_verifier()
    url = presign_url(
        method="GET", host="bucket.s3.amazonaws.com", path="/bucket/key.txt",
        access_key_id=AK, secret_key=SK, expires=3600,
    )
    parsed = urlparse(url)
    qs = {k: v[0] for k, v in parse_qs(parsed.query).items()}

    ak = await verifier.verify(
        method="GET", path=parsed.path,
        headers={"host": "bucket.s3.amazonaws.com"},
        query_params=qs,
    )
    assert ak == AK


async def test_roundtrip_presign_with_extra_query_params():
    verifier = make_verifier()
    url = presign_url(
        method="GET", host="bucket.s3.amazonaws.com", path="/bucket/key.txt",
        access_key_id=AK, secret_key=SK,
        query_params={"partNumber": "1", "uploadId": "abc"},
    )
    parsed = urlparse(url)
    qs = {k: v[0] for k, v in parse_qs(parsed.query).items()}

    ak = await verifier.verify(
        method="GET", path=parsed.path,
        headers={"host": "bucket.s3.amazonaws.com"},
        query_params=qs,
    )
    assert ak == AK


async def test_presign_with_fixed_now_and_clock_deterministic():
    """固定时间的预签名 URL + 固定 clock 校验 → 确定性闭环。"""
    verifier = make_verifier(clock=lambda: FIXED_NOW)
    url = presign_url(
        method="GET", host="bucket.s3.amazonaws.com", path="/bucket/key.txt",
        access_key_id=AK, secret_key=SK, expires=3600, now=FIXED_NOW,
    )
    parsed = urlparse(url)
    qs = {k: v[0] for k, v in parse_qs(parsed.query).items()}

    ak = await verifier.verify(
        method="GET", path=parsed.path,
        headers={"host": "bucket.s3.amazonaws.com"},
        query_params=qs,
    )
    assert ak == AK


async def test_presign_expired_raises():
    """构造一个已过期的预签名 URL（expires 极小 + 等待）。"""
    verifier = make_verifier()
    url = presign_url(
        method="GET", host="bucket.s3.amazonaws.com", path="/bucket/key.txt",
        access_key_id=AK, secret_key=SK, expires=1,
    )
    await asyncio.sleep(2)  # 等 2 秒让 1 秒过期
    parsed = urlparse(url)
    qs = {k: v[0] for k, v in parse_qs(parsed.query).items()}
    with pytest.raises(RequestExpiredError):
        await verifier.verify(
            method="GET", path=parsed.path,
            headers={"host": "bucket.s3.amazonaws.com"},
            query_params=qs,
        )


async def test_presign_expired_with_fixed_clock():
    """用固定 clock 模拟过期，无需真实等待。"""
    sign_time = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
    verify_time = datetime(2026, 1, 1, 13, 0, 1, tzinfo=timezone.utc)  # 1 小时 1 秒后
    verifier = make_verifier(clock=lambda: verify_time)
    url = presign_url(
        method="GET", host="bucket.s3.amazonaws.com", path="/bucket/key.txt",
        access_key_id=AK, secret_key=SK, expires=3600, now=sign_time,
    )
    parsed = urlparse(url)
    qs = {k: v[0] for k, v in parse_qs(parsed.query).items()}
    with pytest.raises(RequestExpiredError):
        await verifier.verify(
            method="GET", path=parsed.path,
            headers={"host": "bucket.s3.amazonaws.com"},
            query_params=qs,
        )


# ---------- 失败场景 ----------


async def test_verify_missing_authorization_raises():
    verifier = make_verifier()
    with pytest.raises(InvalidAuthorizationError):
        await verifier.verify(
            method="GET", path="/bucket/key",
            headers={"host": "bucket.s3.amazonaws.com"},
            query_params={},
        )


async def test_verify_missing_amz_date_raises_invalid_auth():
    """缺失 x-amz-date 应抛 InvalidAuthorizationError（非 RequestExpiredError）。"""
    verifier = make_verifier()
    headers = {"host": "bucket.s3.amazonaws.com"}
    auth = sign_request(
        method="GET", path="/k", headers=headers,
        access_key_id=AK, secret_key=SK,
    )
    del headers["x-amz-date"]  # 移除日期
    headers["authorization"] = auth
    with pytest.raises(InvalidAuthorizationError):
        await verifier.verify(
            method="GET", path="/k", headers=headers, query_params={},
        )


async def test_verify_malformed_authorization_raises():
    verifier = make_verifier()
    with pytest.raises(InvalidAuthorizationError):
        await verifier.verify(
            method="GET", path="/bucket/key",
            headers={"host": "bucket.s3.amazonaws.com",
                     "authorization": "Bearer not-aws4"},
            query_params={},
        )


async def test_verify_tampered_body_raises():
    verifier = make_verifier()
    body = b"hello world"
    headers = {"host": "bucket.s3.amazonaws.com"}
    auth = sign_request(
        method="PUT", path="/bucket/key.txt", headers=headers,
        body=body, access_key_id=AK, secret_key=SK,
    )
    headers["authorization"] = auth

    with pytest.raises(SignatureMismatchError):
        await verifier.verify(
            method="PUT", path="/bucket/key.txt",
            headers=headers, query_params={}, body=b"TAMPERED",
        )


async def test_verify_wrong_secret_raises():
    verifier = make_verifier()
    headers = {"host": "bucket.s3.amazonaws.com"}
    auth = sign_request(
        method="GET", path="/bucket/key", headers=headers,
        access_key_id=AK, secret_key="wrong-secret",
    )
    headers["authorization"] = auth
    with pytest.raises(SignatureMismatchError):
        await verifier.verify(
            method="GET", path="/bucket/key",
            headers=headers, query_params={},
        )


async def test_verify_unknown_access_key_raises():
    verifier = make_verifier()
    headers = {"host": "bucket.s3.amazonaws.com"}
    auth = sign_request(
        method="GET", path="/bucket/key", headers=headers,
        access_key_id="UNKNOWN_KEY", secret_key="whatever",
    )
    headers["authorization"] = auth
    with pytest.raises(UnknownAccessKeyError):
        await verifier.verify(
            method="GET", path="/bucket/key",
            headers=headers, query_params={},
        )


async def test_verify_tampered_signature_raises():
    verifier = make_verifier()
    headers = {"host": "bucket.s3.amazonaws.com"}
    auth = sign_request(
        method="GET", path="/bucket/key", headers=headers,
        access_key_id=AK, secret_key=SK,
    )
    # 篡改 signature 末位
    tampered = auth[:-1] + ("0" if auth[-1] != "0" else "1")
    headers["authorization"] = tampered
    with pytest.raises(SigV4Error):
        await verifier.verify(
            method="GET", path="/bucket/key",
            headers=headers, query_params={},
        )


# ---------- 密钥解析器兼容性 ----------


async def test_async_secret_resolver_works():
    async def async_resolver(ak):
        return KEYS.get(ak)

    verifier = SigV4Verifier(async_resolver)
    headers = {"host": "bucket.s3.amazonaws.com"}
    auth = sign_request(
        method="GET", path="/bucket/key", headers=headers,
        access_key_id=AK, secret_key=SK,
    )
    headers["authorization"] = auth
    ak = await verifier.verify(
        method="GET", path="/bucket/key",
        headers=headers, query_params={},
    )
    assert ak == AK


async def test_header_case_insensitivity():
    """header 键名大小写混用应正常校验。"""
    verifier = make_verifier()
    body = b"data"
    headers = {"HOST": "bucket.s3.amazonaws.com"}
    auth = sign_request(
        method="PUT", path="/k", headers=headers,
        body=body, access_key_id=AK, secret_key=SK,
    )
    headers["Authorization"] = auth
    headers["X-Amz-Date"] = headers["x-amz-date"]
    headers["X-Amz-Content-SHA256"] = headers["x-amz-content-sha256"]

    ak = await verifier.verify(
        method="PUT", path="/k",
        headers=headers, query_params={}, body=body,
    )
    assert ak == AK


def test_verifier_repr():
    v = SigV4Verifier(lambda ak: None, max_skew_seconds=300)
    assert "max_skew_seconds=300" in repr(v)

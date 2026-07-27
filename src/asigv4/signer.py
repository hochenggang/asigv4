"""请求签名与预签名 URL 生成 —— 同步纯函数。

纯 CPU 运算保持同步，无 I/O；调用方可在 async 上下文中直接调用
（计算量极小，不会阻塞事件循环）。
"""

from datetime import datetime, timezone

from .canonical import (
    canonical_headers,
    canonical_query,
    canonical_request,
    canonical_uri,
    string_to_sign,
)
from .crypto import ALGORITHM, sha256_hex, signing_key, signature

__all__ = ["sign_request", "presign_url"]

# 默认参与签名的 header（host 必选，x-amz-date / x-amz-content-sha256 为本函数生成）
_DEFAULT_SIGNED_HEADERS = ["host", "x-amz-date", "x-amz-content-sha256"]


def _resolve_now(now: datetime | None) -> datetime:
    """now 为 None 时返回当前 UTC 时间，否则原样返回。"""
    if now is None:
        return datetime.now(timezone.utc)
    return now


def sign_request(
    *,
    method: str,
    path: str,
    headers: dict[str, str],
    query_params: dict[str, str] | None = None,
    body: bytes = b"",
    access_key_id: str,
    secret_key: str,
    region: str = "us-east-1",
    service: str = "s3",
    signed_headers: list[str] | None = None,
    payload_hash: str | None = None,
    now: datetime | None = None,
) -> str:
    """生成 Authorization 头完整值。

    会就地填充 headers：将键名统一小写，并 setdefault
    "x-amz-date" 与 "x-amz-content-sha256"（调用方据此即可发送/校验签名请求）。

    参数:
        method: HTTP 方法（GET / PUT / POST / DELETE ...）。
        path: 请求路径，如 "/bucket/key.txt"。
        headers: 请求头（会被就地规范化），至少含 "host"。键名大小写均可。
        query_params: 查询参数，无则省略。
        body: 请求体，仅在 payload_hash 为 None 时用于计算 SHA256。
        access_key_id / secret_key: 凭证。
        region / service: 区域与服务名。
        signed_headers: 参与签名的 header 名列表，默认
            ["host", "x-amz-date", "x-amz-content-sha256"]。
        payload_hash: payload 哈希；None 表示对 body 自动计算，
            传 "UNSIGNED-PAYLOAD" 表示不签名 body。
        now: 签名时间；None 表示当前 UTC 时间。传入 datetime 可固定签名时间
            （用于确定性测试、与 AWS 已知向量互操作、时钟偏移补偿）。

    返回:
        形如 "AWS4-HMAC-SHA256 Credential=AK/.../aws4_request,
        SignedHeaders=host;x-amz-date;x-amz-content-sha256, Signature=..." 的字符串。
    """
    # 就地规范化 headers：键名小写，便于调用方直接用于发送请求与校验
    normalized = {k.lower(): v for k, v in headers.items()}
    headers.clear()
    headers.update(normalized)
    hdrs = headers

    current = _resolve_now(now)
    amz_date = current.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = current.strftime("%Y%m%d")
    hdrs.setdefault("x-amz-date", amz_date)

    if payload_hash is None:
        payload_hash = sha256_hex(body)
    hdrs.setdefault("x-amz-content-sha256", payload_hash)

    if signed_headers is None:
        signed_headers = list(_DEFAULT_SIGNED_HEADERS)

    query = canonical_query(query_params or {})
    canon_headers, sh_str = canonical_headers(hdrs, signed_headers)
    canon_req = canonical_request(
        method, path, query, canon_headers, sh_str, payload_hash
    )

    scope = f"{date_stamp}/{region}/{service}/aws4_request"
    sts = string_to_sign(amz_date, scope, canon_req)
    sk = signing_key(secret_key, date_stamp, region, service)
    sig = signature(sk, sts)

    return (
        f"{ALGORITHM} Credential={access_key_id}/{scope}, "
        f"SignedHeaders={sh_str}, Signature={sig}"
    )


def presign_url(
    *,
    method: str,
    host: str,
    path: str,
    access_key_id: str,
    secret_key: str,
    region: str = "us-east-1",
    service: str = "s3",
    expires: int = 3600,
    headers: dict[str, str] | None = None,
    signed_headers: list[str] | None = None,
    query_params: dict[str, str] | None = None,
    now: datetime | None = None,
    scheme: str = "https",
) -> str:
    """生成预签名 URL。

    参数:
        method: HTTP 方法（通常为 GET / PUT）。
        host: 主机名，如 "bucket.s3.amazonaws.com"。
        path: 请求路径，如 "/bucket/key.txt"。
        access_key_id / secret_key: 凭证。
        region / service: 区域与服务名。
        expires: 有效期（秒），默认 3600。
        headers: 额外需参与签名的头（host 会自动注入）。
        signed_headers: 参与签名的 header 名列表，默认 ["host"]。
        query_params: 额外查询参数（会一并纳入签名）。
        now: 签名时间；None 表示当前 UTC 时间。传入 datetime 可固定签名时间。
        scheme: URL 协议，默认 "https"；传 "http" 可用于本地测试或 TLS 终止代理。

    返回:
        完整预签名 URL，形如
        "{scheme}://{host}{path}?X-Amz-Algorithm=...&X-Amz-Signature=..."。
    """
    hdrs = {k.lower(): v for k, v in (headers or {}).items()}
    hdrs["host"] = host

    if signed_headers is None:
        signed_headers = ["host"]

    current = _resolve_now(now)
    amz_date = current.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = current.strftime("%Y%m%d")
    scope = f"{date_stamp}/{region}/{service}/aws4_request"

    # 组装 X-Amz-* 查询参数（暂不含 Signature）
    presigned_params: dict[str, str] = {
        "X-Amz-Algorithm": ALGORITHM,
        "X-Amz-Credential": f"{access_key_id}/{scope}",
        "X-Amz-Date": amz_date,
        "X-Amz-Expires": str(expires),
        "X-Amz-SignedHeaders": ";".join(signed_headers),
    }
    if query_params:
        presigned_params.update(query_params)

    # 规范化查询串只算一次，复用于 canonical_request 与最终 URL 拼接
    query_string = canonical_query(presigned_params)
    canon_headers, sh_str = canonical_headers(hdrs, signed_headers)
    canon_req = canonical_request(
        method, path, query_string, canon_headers, sh_str, "UNSIGNED-PAYLOAD"
    )

    sts = string_to_sign(amz_date, scope, canon_req)
    sk = signing_key(secret_key, date_stamp, region, service)
    sig = signature(sk, sts)

    return f"{scheme}://{host}{canonical_uri(path)}?{query_string}&X-Amz-Signature={sig}"

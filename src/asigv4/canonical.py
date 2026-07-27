"""规范请求构建 —— 纯函数，无副作用。

实现遵循 AWS SigV4 规范：
https://docs.aws.amazon.com/IAM/latest/UserGuide/create-signed-request.html
"""

import re
from collections.abc import Mapping
from urllib.parse import quote

from .crypto import ALGORITHM, sha256_hex

__all__ = [
    "canonical_uri",
    "canonical_query",
    "canonical_headers",
    "canonical_request",
    "string_to_sign",
    "ALGORITHM",
]

# SigV4 规范：header value 中多个连续空格需压缩为单个空格
_MULTI_SPACE_RE = re.compile(r" +")


def canonical_uri(path: str) -> str:
    """规范 URI：URI 编码，保留 /，~ 还原。根路径返回 /。"""
    if not path or path == "/":
        return "/"
    return quote(path, safe="/").replace("%7E", "~")


def canonical_query(params: Mapping[str, str]) -> str:
    """规范查询串：按 key 排序，URI 编码（~ 还原），& 连接。"""
    items = sorted(
        (
            quote(k, safe="").replace("%7E", "~"),
            quote(str(v), safe="").replace("%7E", "~"),
        )
        for k, v in params.items()
    )
    return "&".join(f"{k}={v}" for k, v in items)


def canonical_headers(
    headers: Mapping[str, str], signed: list[str]
) -> tuple[str, str]:
    """构建规范头。

    返回 (canonical_headers_str, signed_headers_str)：
    - header 名小写，值 trim 首尾空格、多空格压缩为单空格
    - signed_headers 以 ; 连接
    """
    canon = "".join(
        f"{h}:{_MULTI_SPACE_RE.sub(' ', headers.get(h, '').strip())}\n"
        for h in signed
    )
    return canon, ";".join(signed)


def canonical_request(
    method: str,
    path: str,
    query: str,
    canon_headers: str,
    signed_headers: str,
    payload_hash: str,
) -> str:
    """组装规范请求字符串。"""
    return "\n".join(
        [
            method,
            canonical_uri(path),
            query,
            canon_headers,
            signed_headers,
            payload_hash,
        ]
    )


def string_to_sign(amz_date: str, scope: str, canonical_request_str: str) -> str:
    """组装待签名字符串。"""
    return "\n".join(
        [ALGORITHM, amz_date, scope, sha256_hex(canonical_request_str)]
    )

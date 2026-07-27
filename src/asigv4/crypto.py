"""SigV4 加密原语 —— 纯标准库实现。

不依赖 auth-aws4 / cryptography / pycryptodome，仅用 hmac + hashlib。
"""

import hashlib
import hmac

__all__ = ["sha256_hex", "hmac_sha256", "signing_key", "signature"]

# 算法标识，所有 SigV4 字符串均使用此值
ALGORITHM = "AWS4-HMAC-SHA256"


def sha256_hex(data: bytes | str) -> str:
    """返回数据的 SHA256 十六进制摘要。"""
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    """返回 HMAC-SHA256 原始字节。"""
    return hmac.new(key, data, hashlib.sha256).digest()


def signing_key(secret: str, date_stamp: str, region: str, service: str) -> bytes:
    """派生 SigV4 签名密钥。

    标准四步 HMAC 链：
        kDate    = HMAC("AWS4" + secret, date_stamp)
        kRegion  = HMAC(kDate, region)
        kService = HMAC(kRegion, service)
        kSigning = HMAC(kService, "aws4_request")
    """
    k_date = hmac_sha256(("AWS4" + secret).encode("utf-8"), date_stamp.encode("utf-8"))
    k_region = hmac_sha256(k_date, region.encode("utf-8"))
    k_service = hmac_sha256(k_region, service.encode("utf-8"))
    return hmac_sha256(k_service, b"aws4_request")


def signature(signing_key_bytes: bytes, string_to_sign: str) -> str:
    """用签名密钥计算最终签名，返回十六进制字符串。"""
    return hmac_sha256(signing_key_bytes, string_to_sign.encode("utf-8")).hex()

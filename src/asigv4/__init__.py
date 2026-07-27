"""asigv4 —— async AWS Signature V4.

框架无关、全异步、纯标准库的 SigV4 校验/签名库。

公共 API:
    - SigV4Verifier: 异步校验器
    - sign_request: 生成 Authorization 头
    - presign_url: 生成预签名 URL
    - SigV4Error 及其子类: 异常层次
"""

from .canonical import ALGORITHM
from .exceptions import (
    InvalidAuthorizationError,
    RequestExpiredError,
    SignatureMismatchError,
    SigV4Error,
    UnknownAccessKeyError,
)
from .signer import presign_url, sign_request
from .verifier import SigV4Verifier

__all__ = [
    "SigV4Verifier",
    "sign_request",
    "presign_url",
    "ALGORITHM",
    "SigV4Error",
    "InvalidAuthorizationError",
    "SignatureMismatchError",
    "RequestExpiredError",
    "UnknownAccessKeyError",
]

__version__ = "0.1.0"

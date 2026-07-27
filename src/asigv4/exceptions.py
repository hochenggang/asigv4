"""asigv4 异常层次。

所有校验/签名错误均为 SigV4Error 子类。调用方捕获基类 SigV4Error 即可统一处理
（推荐，避免泄露 access_key_id 是否存在等敏感信息）。
"""

__all__ = [
    "SigV4Error",
    "InvalidAuthorizationError",
    "SignatureMismatchError",
    "RequestExpiredError",
    "UnknownAccessKeyError",
]


class SigV4Error(Exception):
    """所有 SigV4 错误的基类。"""


class InvalidAuthorizationError(SigV4Error):
    """Authorization 头格式错误或缺失，或预签名 URL 参数不完整。"""


class SignatureMismatchError(SigV4Error):
    """签名不匹配。"""


class RequestExpiredError(SigV4Error):
    """请求时间偏差超限或预签名 URL 已过期。"""


class UnknownAccessKeyError(SigV4Error):
    """access_key_id 无法找到对应密钥。"""

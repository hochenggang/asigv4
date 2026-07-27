"""异步 SigV4 校验器。

框架无关：verify() 接受原始参数（method/path/headers/query_params），
body 读取通过 body 回调按需触发，由调用方控制节奏。

密钥查找通过 secret_key_resolver 回调注入，兼容同步与异步
（内部用 inspect.isawaitable 判别），dict 查表或 async DB 查询都能直接传入。

时间完全可控：
- 构造器 clock 注入自定义"当前时间"源（测试 / 时钟漂移补偿）
- verify(now=...) per-call 覆盖
- max_skew_seconds=None 彻底关闭偏差检查
"""

import hmac
import inspect
import logging
import re
from collections.abc import Awaitable, Callable, Mapping
from datetime import datetime, timezone

from .canonical import (
    canonical_headers,
    canonical_query,
    canonical_request,
    string_to_sign,
)
from .crypto import ALGORITHM, sha256_hex, signing_key, signature
from .exceptions import (
    InvalidAuthorizationError,
    RequestExpiredError,
    SignatureMismatchError,
    SigV4Error,
    UnknownAccessKeyError,
)

__all__ = ["SigV4Verifier"]

_LOGGER = logging.getLogger("asigv4")

# Authorization 头正则：AWS4-HMAC-SHA256 Credential=..., SignedHeaders=..., Signature=...
_AUTH_RE = re.compile(
    r"AWS4-HMAC-SHA256 Credential=([^,]+),\s*SignedHeaders=([^,]+),\s*Signature=([a-f0-9]+)"
)

_DATE_FMT = "%Y%m%dT%H%M%SZ"


def _parse_authorization(header: str) -> tuple[str, str, str, str, str, str] | None:
    """解析 Authorization 头。

    返回 (access_key_id, date_stamp, region, service, signed_headers, signature)，
    格式不合法返回 None。
    """
    m = _AUTH_RE.match(header)
    if not m:
        return None
    credential, signed_headers, sig = m.group(1), m.group(2), m.group(3)
    parts = credential.split("/")
    if len(parts) < 5:
        return None
    # credential = AK/date/region/service/aws4_request
    return parts[0], parts[1], parts[2], parts[3], signed_headers, sig


def _qp(query_params: Mapping[str, str], name: str) -> str | None:
    """大小写不敏感取查询参数。"""
    name_lower = name.lower()
    for k, v in query_params.items():
        if k.lower() == name_lower:
            return v
    return None


def _parse_amz_date(amz_date: str) -> datetime:
    """解析 x-amz-date 为 UTC datetime，失败抛 InvalidAuthorizationError。"""
    try:
        return datetime.strptime(amz_date, _DATE_FMT).replace(tzinfo=timezone.utc)
    except (ValueError, TypeError) as e:
        raise InvalidAuthorizationError(f"Invalid x-amz-date: {amz_date!r}") from e


def _within_skew(amz_date: str, now: datetime, max_skew: int) -> bool:
    """检查 amz_date 与 now 的偏差是否在 max_skew 秒内。"""
    req_time = _parse_amz_date(amz_date)
    skew = abs((now - req_time).total_seconds())
    return skew <= max_skew


class SigV4Verifier:
    """异步 SigV4 校验器。

    用法::

        verifier = SigV4Verifier(lambda ak: KEYS.get(ak))
        ak = await verifier.verify(
            method="GET", path="/bucket/key",
            headers={"host": "...", "authorization": "...", "x-amz-date": "..."},
            query_params={},
            body=request.body,   # bytes 或 callable，仅在需要时才读取
        )

    参数:
        secret_key_resolver: 密钥查找回调，签名 (access_key_id) -> str | None
            或 Awaitable[str | None]。同步/异步均可。
        max_skew_seconds: 请求时间偏差上限（秒），默认 900（与 AWS S3 一致）。
            传 None 彻底关闭偏差检查（完全自由控制）。
        clock: "当前时间"来源，签名 () -> datetime。None 表示真实 UTC 时间。
            传入 callable 可用于测试注入固定时钟、补偿已知时钟漂移。

    说明:
        region / service 始终从请求 credential 派生，不在构造器配置
        （避免误导：构造器设的值校验时从不被读取）。
    """

    def __init__(
        self,
        secret_key_resolver: Callable[[str], Awaitable[str | None] | str | None],
        *,
        max_skew_seconds: int | None = 900,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._resolver = secret_key_resolver
        self._max_skew = max_skew_seconds
        self._clock = clock if clock is not None else lambda: datetime.now(timezone.utc)

    def __repr__(self) -> str:
        return (
            f"SigV4Verifier(max_skew_seconds={self._max_skew!r}, "
            f"clock={self._clock!r})"
        )

    async def _resolve(self, access_key_id: str) -> str | None:
        """调用密钥查找回调，兼容同步/异步返回值。"""
        result = self._resolver(access_key_id)
        if inspect.isawaitable(result):
            result = await result
        return result

    async def _verify_signature(
        self,
        *,
        method: str,
        path: str,
        query_string: str,
        headers: Mapping[str, str],
        signed_headers: str,
        payload_hash: str,
        provided_signature: str,
        access_key_id: str,
        date_stamp: str,
        region: str,
        service: str,
    ) -> bool:
        """通用 SigV4 签名校验（Authorization 头与预签名 URL 共用）。"""
        secret = await self._resolve(access_key_id)
        if not secret:
            raise UnknownAccessKeyError(f"Unknown access key id: {access_key_id}")

        sh_list = signed_headers.split(";")
        canon_headers, sh_str = canonical_headers(headers, sh_list)
        canon_request = canonical_request(
            method, path, query_string, canon_headers, sh_str, payload_hash
        )
        amz_date = headers.get("x-amz-date", "")
        scope = f"{date_stamp}/{region}/{service}/aws4_request"
        sts = string_to_sign(amz_date, scope, canon_request)
        sk = signing_key(secret, date_stamp, region, service)
        calculated = signature(sk, sts)
        return hmac.compare_digest(calculated, provided_signature)

    async def _verify_presigned(
        self,
        *,
        method: str,
        path: str,
        headers: Mapping[str, str],
        query_params: Mapping[str, str],
        now: datetime,
    ) -> str:
        """验证预签名 URL，成功返回 access_key_id，失败抛 SigV4Error 子类。"""
        if _qp(query_params, "X-Amz-Algorithm") != ALGORITHM:
            raise InvalidAuthorizationError("Unsupported or missing X-Amz-Algorithm")

        credential = _qp(query_params, "X-Amz-Credential") or ""
        amz_date = _qp(query_params, "X-Amz-Date") or ""
        expires_str = _qp(query_params, "X-Amz-Expires") or "0"
        signed_headers = _qp(query_params, "X-Amz-SignedHeaders") or ""
        provided = _qp(query_params, "X-Amz-Signature") or ""

        if not all([credential, amz_date, signed_headers, provided]):
            raise InvalidAuthorizationError("Incomplete presigned URL parameters")

        # 过期校验（使用注入的 now）
        req_time = _parse_amz_date(amz_date)
        try:
            expires = int(expires_str)
        except ValueError as e:
            raise InvalidAuthorizationError(
                f"Invalid X-Amz-Expires: {expires_str!r}"
            ) from e
        if (now - req_time).total_seconds() > expires:
            raise RequestExpiredError("Presigned URL expired")

        parts = credential.split("/")
        if len(parts) < 5:
            raise InvalidAuthorizationError("Invalid X-Amz-Credential format")
        access_key_id, date_stamp, region, service = parts[0], parts[1], parts[2], parts[3]

        # 规范化查询串：剔除 X-Amz-Signature，按 key 排序编码
        params = {
            k: v for k, v in query_params.items() if k.lower() != "x-amz-signature"
        }
        query_string = canonical_query(params)

        # 预签名 URL 的 x-amz-date 通过查询参数传入，同步到 headers 供签名计算使用
        headers_with_date = dict(headers)
        headers_with_date["x-amz-date"] = amz_date

        ok = await self._verify_signature(
            method=method,
            path=path,
            query_string=query_string,
            headers=headers_with_date,
            signed_headers=signed_headers,
            payload_hash="UNSIGNED-PAYLOAD",
            provided_signature=provided,
            access_key_id=access_key_id,
            date_stamp=date_stamp,
            region=region,
            service=service,
        )
        if ok:
            return access_key_id
        _LOGGER.warning("Presigned URL signature mismatch: %s %s", method, path)
        raise SignatureMismatchError("Presigned URL signature mismatch")

    async def verify(
        self,
        *,
        method: str,
        path: str,
        headers: Mapping[str, str],
        query_params: Mapping[str, str],
        body: bytes | Callable[[], Awaitable[bytes]] | None = None,
        now: datetime | None = None,
    ) -> str:
        """校验请求签名。成功返回 access_key_id，失败抛 SigV4Error 子类。

        - 自动识别 Authorization 头校验 vs 预签名 URL 校验
          （检测 query_params 中是否存在 X-Amz-Signature）
        - body 仅在 payload 需哈希时才读取：
          - bytes → 直接用于哈希（已具象化，零额外成本）
          - callable → 仅在需要时 await（保持大文件惰性）
          - None → 视作空 body
          - UNSIGNED-PAYLOAD / STREAMING-* 始终跳过，大文件零开销
        - region / service 从请求 credential 派生，不依赖构造器配置

        参数:
            now: 本次校验使用的"当前时间"，覆盖构造器 clock。
                用于 per-call 时间控制（测试、一次性场景）。
        """
        # header 名统一小写
        hdrs = {k.lower(): v for k, v in headers.items()}
        current = now if now is not None else self._clock()

        # 预签名 URL 路径
        if _qp(query_params, "X-Amz-Signature"):
            return await self._verify_presigned(
                method=method, path=path, headers=hdrs,
                query_params=query_params, now=current,
            )

        # Authorization 头路径
        authorization = hdrs.get("authorization")
        if not authorization:
            raise InvalidAuthorizationError("Missing Authorization header")

        parsed = _parse_authorization(authorization)
        if not parsed:
            raise InvalidAuthorizationError("Malformed Authorization header")

        ak, date_stamp, region, service, signed_headers, sig = parsed
        sha = hdrs.get("x-amz-content-sha256", "UNSIGNED-PAYLOAD")

        # 时间偏差检查（max_skew_seconds=None 关闭）
        amz_date = hdrs.get("x-amz-date", "")
        if not amz_date:
            raise InvalidAuthorizationError("Missing x-amz-date header")
        if self._max_skew is not None:
            if not _within_skew(amz_date, current, self._max_skew):
                raise RequestExpiredError(
                    f"Request time skew exceeds {self._max_skew}s"
                )

        # 仅在 payload 需要校验时才读取 body，避免大文件阻塞事件循环
        if sha.startswith("STREAMING-") or sha == "UNSIGNED-PAYLOAD":
            payload_hash = sha
        elif isinstance(body, bytes):
            payload_hash = sha256_hex(body)
        elif body is not None:
            payload_hash = sha256_hex(await body())
        else:
            payload_hash = sha256_hex(b"")

        ok = await self._verify_signature(
            method=method,
            path=path,
            query_string=canonical_query(dict(query_params)),
            headers=hdrs,
            signed_headers=signed_headers,
            payload_hash=payload_hash,
            provided_signature=sig,
            access_key_id=ak,
            date_stamp=date_stamp,
            region=region,
            service=service,
        )
        if ok:
            return ak
        _LOGGER.warning("Signature mismatch: %s %s", method, path)
        raise SignatureMismatchError("Signature mismatch")

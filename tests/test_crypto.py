"""crypto 模块测试。"""

from asigv4.crypto import hmac_sha256, sha256_hex, signature, signing_key

# SHA256 空字符串 —— 公认常量
EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def test_sha256_empty_bytes():
    assert sha256_hex(b"") == EMPTY_SHA256


def test_sha256_empty_str():
    assert sha256_hex("") == EMPTY_SHA256


def test_sha256_known_value():
    # SHA256("abc") 的公认值
    assert sha256_hex(b"abc") == (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    )


def test_sha256_str_encoded_as_utf8():
    assert sha256_hex("abc") == sha256_hex(b"abc")


def test_hmac_sha256_returns_bytes():
    out = hmac_sha256(b"key", b"data")
    assert isinstance(out, bytes)
    assert len(out) == 32  # SHA256 摘要长度


def test_signing_key_is_32_bytes():
    sk = signing_key("secret", "20260727", "us-east-1", "s3")
    assert isinstance(sk, bytes)
    assert len(sk) == 32


def test_signing_key_deterministic():
    args = ("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "20260727", "us-east-1", "s3")
    assert signing_key(*args) == signing_key(*args)


def test_signing_key_changes_with_inputs():
    base = signing_key("s", "20260727", "us-east-1", "s3")
    assert signing_key("other", "20260727", "us-east-1", "s3") != base
    assert signing_key("s", "20260728", "us-east-1", "s3") != base
    assert signing_key("s", "20260727", "us-west-2", "s3") != base
    assert signing_key("s", "20260727", "us-east-1", "iam") != base


def test_signature_returns_hex_string():
    sk = signing_key("secret", "20260727", "us-east-1", "s3")
    sig = signature(sk, "string to sign")
    assert isinstance(sig, str)
    assert len(sig) == 64  # 32 字节 -> 64 hex 字符
    assert all(c in "0123456789abcdef" for c in sig)

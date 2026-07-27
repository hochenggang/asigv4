"""canonical 模块测试。"""

from asigv4.canonical import (
    canonical_headers,
    canonical_query,
    canonical_request,
    canonical_uri,
    string_to_sign,
)


def test_canonical_uri_root():
    assert canonical_uri("/") == "/"
    assert canonical_uri("") == "/"


def test_canonical_uri_encodes_path():
    assert canonical_uri("/bucket/key.txt") == "/bucket/key.txt"
    # 空格编码
    assert canonical_uri("/a b") == "/a%20b"
    # ~ 不被编码（还原）
    assert canonical_uri("/~user") == "/~user"
    # / 保留
    assert canonical_uri("/a/b/c") == "/a/b/c"


def test_canonical_query_empty():
    assert canonical_query({}) == ""


def test_canonical_query_sorted_and_encoded():
    out = canonical_query({"b": "2", "a": "1"})
    assert out == "a=1&b=2"


def test_canonical_query_special_chars():
    out = canonical_query({"k": "a b/c"})
    # 空格 -> %20，/ -> %2F，~ 还原
    assert out == "k=a%20b%2Fc"


def test_canonical_headers_basic():
    headers = {"host": "example.com", "x-amz-date": "20260727T120000Z"}
    canon, signed = canonical_headers(headers, ["host", "x-amz-date"])
    assert canon == "host:example.com\nx-amz-date:20260727T120000Z\n"
    assert signed == "host;x-amz-date"


def test_canonical_headers_trims_and_squeezes_spaces():
    headers = {"host": "  example   com  "}
    canon, signed = canonical_headers(headers, ["host"])
    assert canon == "host:example com\n"


def test_canonical_headers_missing_value_treated_as_empty():
    canon, signed = canonical_headers({"host": "x"}, ["host", "x-amz-date"])
    assert canon == "host:x\nx-amz-date:\n"


def test_canonical_request_structure():
    headers = {"host": "example.com", "x-amz-date": "20260727T120000Z"}
    canon_h, sh = canonical_headers(headers, ["host", "x-amz-date"])
    cr = canonical_request(
        "GET", "/", "", canon_h, sh,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    )
    # CanonicalHeaders 每项以 \n 结尾，故 headers 块后有一个空行（AWS 规范）
    assert cr == (
        "GET\n"
        "/\n"
        "\n"
        "host:example.com\nx-amz-date:20260727T120000Z\n"
        "\n"
        "host;x-amz-date\n"
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    )


def test_string_to_sign_format():
    sts = string_to_sign(
        "20260727T120000Z",
        "20260727/us-east-1/s3/aws4_request",
        "GET\n/\n\nhost:example.com\nhost\nUNSIGNED-PAYLOAD",
    )
    lines = sts.split("\n")
    assert lines[0] == "AWS4-HMAC-SHA256"
    assert lines[1] == "20260727T120000Z"
    assert lines[2] == "20260727/us-east-1/s3/aws4_request"
    # 第 4 行是 canonical request 的 sha256
    assert len(lines[3]) == 64

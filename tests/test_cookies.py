import pytest

from authwright.cookies import CookieSettings, parse_cookies, sign, unsign

SECRET = "0123456789abcdef0123456789abcdef"
# Created by better-auth 1.7.32 with the secret above.
TOKEN = "49ai1JIk85SGMKoGqNcDtc91iovKON78"
SIGNATURE = "eaUUL4eH5cLO7ahiPfA/Yl7Wd09IHhHbAsRDSOWu3l4="
HEADER = (
    "__Secure-better-auth.session_token=49ai1JIk85SGMKoGqNcDtc91iovKON78"
    ".eaUUL4eH5cLO7ahiPfA%2FYl7Wd09IHhHbAsRDSOWu3l4%3D"
)


def test_signature_matches_better_auth() -> None:
    assert sign(TOKEN, SECRET) == f"{TOKEN}.{SIGNATURE}"


def test_reads_a_cookie_from_better_auth() -> None:
    settings = CookieSettings(secret=SECRET, prefix="better-auth", secure=True)

    assert settings.read_signed(parse_cookies(HEADER), settings.session_token) == TOKEN


@pytest.mark.parametrize(
    "signed",
    [
        "",
        ".",
        TOKEN,
        f"{TOKEN}.",
        f".{SIGNATURE}",
        f"x{TOKEN[1:]}.{SIGNATURE}",
        f"{TOKEN}.f{SIGNATURE[1:]}",
        f"{TOKEN}.{SIGNATURE[:-1]}",
        f"{TOKEN}.é",
        sign(TOKEN, SECRET[::-1]),
        sign("", SECRET),
    ],
)
def test_wrong_signatures_are_rejected(signed: str) -> None:
    assert unsign(signed, SECRET) is None


@pytest.mark.parametrize(
    ("header", "expected"),
    [
        ("", {}),
        ("a=1; b=2", {"a": "1", "b": "2"}),
        ("a=1; a=2", {"a": "1"}),
        ("a=x=y", {"a": "x=y"}),
        ('a="1"; b="', {"a": "1", "b": '"'}),
        ("a=%2F%20", {"a": "/ "}),
        ("novalue; =1; b c=2; d=1\x002; e=3", {"e": "3"}),
    ],
)
def test_parse_cookies(header: str, expected: dict[str, str]) -> None:
    assert parse_cookies(header) == expected

import pytest

from authwright.redirects import is_safe_path


# The cases of better-auth's trusted-origins.test.ts.
@pytest.mark.parametrize(
    "url",
    [
        "/",
        "/dashboard?email=123@email.com",
        "/my-team/~settings/account",
        "/docs/!$&'()*+,;=:@~",
        "/café#profile",
        "/search?next=/settings?tab=security",
        "/callback?next=%2Fdashboard",
        "/#%2f%2fevil.com",
    ],
)
def test_paths_are_allowed(url: str) -> None:
    assert is_safe_path(url)


@pytest.mark.parametrize(
    "url",
    [
        "//evil.com",
        "///evil.com",
        "/\\evil.com",
        "/%2f/evil.com",
        "/%5C/evil.com",
        "/safe/%2F/evil.com",
        "/%2f/evil.com#section",
        "/..%2F..%2Fevil.com",
        "/\x00evil.com",
        "/\x7fevil.com",
        "/\x85evil.com",
        "/\t/evil.com",
        "/\n/evil.com",
        "/dashboard\n",
        " /dashboard",
        "dashboard",
        "https://evil.com",
        "javascript:alert('xss')",
        "data:text/html,<script>alert('xss')</script>",
    ],
)
def test_other_addresses_are_rejected(url: str) -> None:
    assert not is_safe_path(url)

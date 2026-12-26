import pytest

from authwright.adapter import Where


def test_in_needs_a_list() -> None:
    with pytest.raises(ValueError, match="'in' operator"):
        Where("id", "abc", "in")
    with pytest.raises(ValueError, match="'in' operator"):
        Where("id", ["abc"])


def test_none_has_no_order() -> None:
    with pytest.raises(ValueError, match="None"):
        Where("image", None, "lt")

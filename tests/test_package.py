from importlib.metadata import version
from importlib.resources import files

import authwright


def test_version_matches_package_metadata() -> None:
    assert authwright.__version__ == version("authwright")


def test_package_ships_type_information() -> None:
    assert files("authwright").joinpath("py.typed").is_file()

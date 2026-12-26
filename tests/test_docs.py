"""Runs every Python example of the README and the guides, and checks it with pyright."""

import ast
import asyncio
import inspect
import json
import re
import shutil
import subprocess
import sys
import tomllib
from collections.abc import AsyncGenerator, Awaitable, Callable, Coroutine, MutableMapping
from contextlib import asynccontextmanager
from pathlib import Path
from types import CodeType, FrameType, SimpleNamespace
from typing import Any

import pytest
from doc_examples import DEFAULTS, PAGES, ROOT, blocks_of, name_of, parse, program_of, setup_of
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from authwright import User

PYTHON_PAGES = [page for page in PAGES if blocks_of(page)]
_MESSAGE = SimpleNamespace(
    user=User(name="Ada", email="ada@example.com"),
    url="https://api.example.com/link",
    new_email="new@example.com",
)


def _run(page: Path, namespace: dict[str, Any]) -> None:
    exec(compile(setup_of(page) + DEFAULTS, "<setup>", "exec"), namespace)  # noqa: S102
    for block in blocks_of(page):
        # A page may show the models twice, in two ways. One table cannot be declared twice.
        if "class Base(" not in block.source and re.search(r"\(\w+Mixin, Base\)", block.source):
            exec("class Base(_DeclarativeBase): ...", namespace)  # noqa: S102
        code = compile(parse(block), str(page), "exec", flags=ast.PyCF_ALLOW_TOP_LEVEL_AWAIT)
        result = eval(code, namespace)  # noqa: S307
        if inspect.iscoroutine(result):
            asyncio.run(_finish(result))
        # As the reader would with a migration, so that the next block can use them.
        asyncio.run(_create_tables(namespace["Base"]))


async def _create_tables(base: Any) -> None:
    engine = create_async_engine("sqlite+aiosqlite:///page.db")
    async with engine.begin() as connection:
        await connection.run_sync(base.metadata.create_all)
    await engine.dispose()


async def _finish(result: Awaitable[object]) -> None:
    await result


def _functions(code: CodeType) -> set[CodeType]:
    """Every function written in an example. Class bodies run when the class is made."""
    found: set[CodeType] = set()
    for constant in code.co_consts:
        if isinstance(constant, CodeType):
            # Python 3.14 adds `__annotate__`, which is not part of the example.
            if constant.co_flags & inspect.CO_OPTIMIZED and constant.co_name != "__annotate__":
                found.add(constant)
            found |= _functions(constant)
    return found


_ORIGIN = {"origin": "http://localhost:8000"}


@asynccontextmanager
async def _client(app: Any, base_url: str = "http://localhost:8000") -> AsyncGenerator[AsyncClient]:
    async with AsyncClient(transport=ASGITransport(app), base_url=base_url) as http:
        yield http


async def _sign_up(http: AsyncClient, origin: str = "http://localhost:8000") -> str:
    body = {"name": "Ada", "email": "ada@example.com", "password": "password123"}
    response = await http.post("/api/auth/sign-up/email", json=body, headers={"origin": origin})
    assert response.status_code == 200, response.text
    return response.json()["user"]["id"]


async def _websocket(app: Any, origin: str) -> list[str]:
    """Connect as a browser on `origin` would. Return the kinds of message that come back."""
    scope = {
        "type": "websocket",
        "path": "/live",
        "scheme": "ws",
        "query_string": b"",
        "headers": [
            (b"host", b"localhost:8000"),
            (b"origin", origin.encode()),
            (b"cookie", b"a=b"),
        ],
    }
    sent: list[str] = []

    async def receive() -> dict[str, str]:
        return {"type": "websocket.connect"}

    async def send(message: MutableMapping[str, Any]) -> None:
        sent.append(message["type"])

    await app(scope, receive, send)
    return sent


async def _exercise_readme(ns: dict[str, Any]) -> None:
    async with _client(ns["app"]) as http:
        assert (await http.get("/me")).status_code == 401
        await _sign_up(http)
        assert (await http.get("/me")).json()["email"] == "ada@example.com"


async def _exercise_design(ns: dict[str, Any]) -> None:
    async with _client(ns["app"], "https://api.example.com") as http:
        await _sign_up(http, "https://app.example.com")
        assert (await http.get("/me")).json()["email"] == "ada@example.com"


async def _exercise_api_keys(ns: dict[str, Any]) -> None:
    async with _client(ns["app"]) as http:
        await _sign_up(http)
        created = await http.post("/api/auth/api-key/create", json={}, headers=_ORIGIN)
        http.cookies.clear()
        key = {"x-api-key": created.json()["key"]}
        assert (await http.get("/api/v1/me", headers=key)).status_code == 200


async def _exercise_cross_site(ns: dict[str, Any]) -> None:
    evil = {"origin": "https://evil.test", "cookie": "a=b"}
    async with _client(ns["app"]) as http:
        assert (await http.post("/things")).status_code == 200
        assert (await http.post("/things", headers=evil)).status_code == 403
    # Refused with a 403 instead of being accepted.
    refused = await _websocket(ns["app"], "https://evil.test")
    assert refused[0] == "websocket.http.response.start"
    # The body in the guide is a placeholder, so it is called directly.
    await ns["live"](None)


async def _exercise_roles(ns: dict[str, Any]) -> None:
    async with _client(ns["app"]) as http:
        user_id = await _sign_up(http)
        assert (await http.get("/admin/reports")).status_code == 403
        await ns["auth"].set_role(user_id, "admin")
        assert (await http.get("/admin/reports")).status_code == 200


def _exercise_callbacks(*names: str) -> "_Exercise":
    async def exercise(ns: dict[str, Any]) -> None:
        for name in names:
            await ns[name](_MESSAGE)

    return exercise


async def _exercise_passwords(ns: dict[str, Any]) -> None:
    bcrypt = ns["bcrypt"]
    hasher = ns["MigratingHasher"]()
    old = bcrypt.hashpw(b"password123", bcrypt.gensalt(rounds=4)).decode()
    assert await hasher.verify("password123", old)
    assert not await hasher.verify("wrong", old)
    assert await hasher.verify("password123", await hasher.hash("password123"))


async def _exercise_sqlite_pragma(ns: dict[str, Any]) -> None:
    async with ns["engine"].connect():
        pass


_Exercise = Callable[[dict[str, Any]], Coroutine[Any, Any, None]]

# Calls what a page only defines, so that the bodies run too.
_EXERCISES: dict[str, _Exercise] = {
    "README.md": _exercise_readme,
    "docs/design.md": _exercise_design,
    "docs/api-keys.md": _exercise_api_keys,
    "docs/cross-site-requests.md": _exercise_cross_site,
    "docs/roles-and-bans.md": _exercise_roles,
    "docs/email-verification.md": _exercise_callbacks("send_verification_email"),
    "docs/password-reset.md": _exercise_callbacks("send_reset_password"),
    "docs/profile.md": _exercise_callbacks("confirm_change", "send_verification"),
    "docs/passwords.md": _exercise_passwords,
    "docs/sqlalchemy.md": _exercise_sqlite_pragma,
}


@pytest.mark.parametrize("page", PYTHON_PAGES, ids=name_of)
def test_the_examples_run(page: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("AUTHWRIGHT_SECRET", "a-secret-that-is-long-enough-for-tests")
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "client-id")
    monkeypatch.setenv("GOOGLE_CLIENT_SECRET", "client-secret")
    monkeypatch.setenv("GITHUB_CLIENT_ID", "client-id")
    monkeypatch.setenv("GITHUB_CLIENT_SECRET", "client-secret")
    entered: set[tuple[str, int]] = set()

    def note(frame: FrameType, event: str, arg: object) -> None:
        if event == "call" and frame.f_code.co_filename == str(page):
            entered.add((frame.f_code.co_name, frame.f_code.co_firstlineno))

    namespace: dict[str, Any] = {"__name__": "example"}
    previous = sys.getprofile()
    sys.setprofile(note)
    try:
        _run(page, namespace)
        if exercise := _EXERCISES.get(name_of(page)):
            asyncio.run(exercise(namespace))
    finally:
        sys.setprofile(previous)
        # A connection left open would fail a later test, when it is collected.
        for value in namespace.values():
            if isinstance(value, AsyncEngine):
                asyncio.run(value.dispose())

    written = set[tuple[str, int]]()
    for block in blocks_of(page):
        code = compile(parse(block), str(page), "exec", flags=ast.PyCF_ALLOW_TOP_LEVEL_AWAIT)
        written |= {(f.co_name, f.co_firstlineno) for f in _functions(code)}
    assert written <= entered, f"Never called, add to _EXERCISES: {sorted(written - entered)}"


def test_the_examples_type_check(tmp_path: Path) -> None:
    pyright = shutil.which("pyright")
    assert pyright is not None
    for page in PYTHON_PAGES:
        module = re.sub(r"\W", "_", name_of(page)) + ".py"
        (tmp_path / module).write_text(program_of(page))
    settings = {
        "typeCheckingMode": "basic",
        "extraPaths": [str(ROOT / "src")],
        # A page may declare a name twice, to show two ways to write it.
        "reportRedeclaration": "none",
    }
    (tmp_path / "pyrightconfig.json").write_text(json.dumps(settings))
    command = [pyright, "--pythonpath", sys.executable, "--outputjson"]
    done = subprocess.run(command, cwd=tmp_path, capture_output=True, text=True)  # noqa: S603
    report = json.loads(done.stdout)
    assert report["summary"]["filesAnalyzed"] == len(PYTHON_PAGES)
    errors = [
        f"{Path(d['file']).name}: {d['message']}"
        for d in report["generalDiagnostics"]
        if d["severity"] == "error"
        # A snippet may await at the top level, as inside an `async` function.
        and '"await" allowed only within async function' not in d["message"]
    ]
    assert not errors, "\n".join(errors)


def test_the_extras_in_install_commands_exist() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    extras = set(project["optional-dependencies"])
    for page in PAGES:
        for named in re.findall(r"authwright\[([\w,-]+)\]", page.read_text()):
            assert set(named.split(",")) <= extras, f"{name_of(page)}: {named}"

"""Turns the Python examples of the README and the guides into programs that can run.

A page is one program, run from top to bottom as a reader would follow it. `SETUP` holds what a
page expects the application to have already: its objects, never an import that the reader needs
from authwright or another library.
"""

import ast
import re
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).parent.parent
PAGES = sorted([ROOT / "README.md", *(ROOT / "docs").rglob("*.md")])

_BLOCK = re.compile(r"^```(?:python|py)\n(.*?)^```$", re.MULTILINE | re.DOTALL)

# An application that is already set up, for pages that add to it.
_APP = """
from fastapi import FastAPI as _FastAPI
from sqlalchemy.ext.asyncio import async_sessionmaker as _sessionmaker
from sqlalchemy.ext.asyncio import create_async_engine as _engine
from sqlalchemy.orm import DeclarativeBase as _DeclarativeBase
from sqlalchemy.pool import NullPool as _NullPool

from authwright import Auth as _Auth
from authwright import EmailPassword as _EmailPassword
from authwright.fastapi import FastAPIAuth as _FastAPIAuth
from authwright.memory import MemoryAdapter as _MemoryAdapter


class Base(_DeclarativeBase): ...


class _Mailer:
    async def send(self, *, to: str, subject: str = "", text: str) -> None: ...


mailer = _Mailer()
app = _FastAPI()
# The test runs in a folder of its own.
engine = _engine("sqlite+aiosqlite:///page.db", poolclass=_NullPool)
session_factory = _sessionmaker(engine)
adapter = _MemoryAdapter()
auth = _Auth(
    secret="a-secret-that-is-long-enough-for-tests",
    base_url="http://localhost:8000",
    adapter=adapter,
    email_password=_EmailPassword(),
)
fastapi_auth = _FastAPIAuth(auth)
"""

# What one page expects besides that.
_MORE = {
    "docs/api-keys.md": 'key_id = "key"\n',
    "docs/roles-and-bans.md": 'user_id = "user"\n',
    "docs/profile.md": "async def send_verification_email(message: object) -> None: ...\n",
    "docs/design.md": """
class _Settings:
    auth_secret = "a-secret-that-is-long-enough-for-tests"


settings = _Settings()
""",
}


def name_of(page: Path) -> str:
    return page.relative_to(ROOT).as_posix()


@dataclass(frozen=True)
class Block:
    line: int
    source: str


def blocks_of(page: Path) -> list[Block]:
    text = page.read_text()
    return [
        Block(text.count("\n", 0, match.start()) + 2, match[1]) for match in _BLOCK.finditer(text)
    ]


def setup_of(page: Path) -> str:
    return _APP + _MORE.get(name_of(page), "")


class _FillIn(ast.NodeTransformer):
    """Read `Auth(..., x=1)` as "the arguments that an application already has, and x=1"."""

    def visit_Call(self, node: ast.Call) -> ast.Call:
        self.generic_visit(node)
        elided = [a for a in node.args if isinstance(a, ast.Constant) and a.value is Ellipsis]
        if not elided:
            return node
        function = ast.unparse(node.func)
        given: list[ast.expr | None] = [ast.Constant(k.arg) for k in node.keywords]
        defaults = ast.Call(ast.Name(f"_defaults_{function}", ast.Load()), [], [])
        merged = ast.Dict([None, *given], [defaults, *(k.value for k in node.keywords)])
        args = [a for a in node.args if a not in elided]
        return ast.copy_location(ast.Call(node.func, args, [ast.keyword(None, merged)]), node)


def parse(block: Block) -> ast.Module:
    tree = _FillIn().visit(ast.parse(block.source))
    ast.fix_missing_locations(tree)
    ast.increment_lineno(tree, block.line - 1)
    return tree


# Used by `_FillIn`. The tables are the ones of `_TABLES`.
DEFAULTS = """
def _defaults_Auth() -> dict:
    return dict(
        secret="a-secret-that-is-long-enough-for-tests",
        base_url="http://localhost:8000",
        adapter=adapter,
        email_password=_EmailPassword(),
    )


def _defaults_SQLAlchemyAdapter() -> dict:
    from authwright import sqlalchemy as tables

    models = {
        name: type(f"_{mixin}", (getattr(tables, mixin), Base), {})
        for name, mixin in (
            ("user", "UserMixin"),
            ("session", "SessionMixin"),
            ("account", "AccountMixin"),
            ("verification", "VerificationMixin"),
        )
    }
    return dict(session_factory=session_factory, **models)
"""


def program_of(page: Path) -> str:
    """The page as one module, for the type checker."""
    parts = [setup_of(page), DEFAULTS]
    parts += [ast.unparse(parse(block)) for block in blocks_of(page)]
    return "\n\n".join(parts)

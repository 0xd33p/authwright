from datetime import UTC, datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from authwright import Account, Session, User, Verification

NOW = datetime(2026, 1, 2, 3, 4, 5, 123456, tzinfo=UTC)


def test_json_matches_better_auth() -> None:
    user = User(id="u1", name="Ada", email="ada@example.com", created_at=NOW, updated_at=NOW)

    # Milliseconds, not microseconds: the better-auth client misreads longer fractions.
    assert user.model_dump(mode="json") == {
        "id": "u1",
        "createdAt": "2026-01-02T03:04:05.123Z",
        "updatedAt": "2026-01-02T03:04:05.123Z",
        "name": "Ada",
        "email": "ada@example.com",
        "emailVerified": False,
        "image": None,
    }


def test_email_is_lowercase() -> None:
    assert User(name="Ada", email="Ada@Example.COM").to_record()["email"] == "ada@example.com"


def test_ids_are_random() -> None:
    first, second = (User(name="Ada", email="a@example.com").id for _ in range(2))

    assert first != second
    assert len(first) == 32
    assert first.isalnum()


def test_datetimes_are_converted_to_utc() -> None:
    local = NOW.astimezone(timezone(timedelta(hours=7)))

    session = Session(user_id="u1", token="t", expires_at=local)

    assert session.expires_at == NOW
    assert session.expires_at.utcoffset() == timedelta(0)


def test_naive_datetimes_are_rejected() -> None:
    with pytest.raises(ValidationError):
        Session(user_id="u1", token="t", expires_at=NOW.replace(tzinfo=None))


def test_account_secrets_are_stored_but_never_shown() -> None:
    secrets = {
        "password": "hidden-1",
        "access_token": "hidden-2",
        "refresh_token": "hidden-3",
        "id_token": "hidden-4",
    }
    account = Account.model_validate(
        {"user_id": "u1", "provider_id": "credential", "account_id": "u1", **secrets}
    )

    assert "hidden" not in account.model_dump_json()
    assert "hidden" not in repr(account)
    assert secrets.items() <= account.to_record().items()


def test_tokens_are_not_in_repr() -> None:
    session = Session(user_id="u1", token="hidden", expires_at=NOW)
    verification = Verification(identifier="hidden", value="hidden", expires_at=NOW)

    assert "hidden" not in repr(session)
    assert "hidden" not in repr(verification)


def test_validation_errors_do_not_contain_the_input() -> None:
    with pytest.raises(ValidationError) as error:
        Session.model_validate({"user_id": "u1", "token": ["hidden"], "expires_at": NOW})

    assert "hidden" not in str(error.value)


def test_records_round_trip() -> None:
    user = User(name="Ada", email="ada@example.com")

    assert User.model_validate(user.to_record()) == user

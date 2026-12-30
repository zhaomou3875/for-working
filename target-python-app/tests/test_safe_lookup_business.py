from tests.test_sql_service_business import _connection
from app.safe_lookup import find_user_safely


def test_parameterized_lookup_returns_exact_user() -> None:
    assert find_user_safely(_connection(), "alice") == (1, "alice", "admin")


def test_parameterized_lookup_rejects_injection_payload() -> None:
    assert find_user_safely(_connection(), "' OR '1'='1") is None

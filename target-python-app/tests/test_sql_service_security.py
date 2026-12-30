from tests.test_sql_service_business import _connection
from app.sql_service import find_user


def test_sql_injection_payload_is_treated_as_data() -> None:
    assert find_user(_connection(), "' OR '1'='1") is None

from app.command_service import run_probe


def test_probe_returns_expected_output() -> None:
    assert run_probe("127.0.0.1") == "probe:127.0.0.1"

from app.command_service import run_probe


def test_shell_metacharacters_are_not_interpreted() -> None:
    payload = "127.0.0.1 & echo INJECTED"
    assert run_probe(payload) == f"probe:{payload}"

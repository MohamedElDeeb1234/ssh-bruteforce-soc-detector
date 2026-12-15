"""Upload validation tests."""

from src.validator import validate_upload

GOOD = b"Mar 10 09:00:05 h sshd[1]: Failed password for root from 192.0.2.1 port 22 ssh2\n"


def test_accepts_log_and_txt():
    assert validate_upload("auth.log", GOOD).ok
    assert validate_upload("AUTH.TXT", GOOD).ok


def test_rejects_wrong_extension():
    res = validate_upload("auth.exe", GOOD)
    assert not res.ok and "Unsupported file type" in res.errors[0]


def test_rejects_empty_file():
    res = validate_upload("auth.log", b"")
    assert not res.ok and any("empty" in e for e in res.errors)


def test_rejects_oversized_file():
    res = validate_upload("auth.log", GOOD * 10, max_bytes=100)
    assert not res.ok and any("maximum" in e for e in res.errors)


def test_rejects_binary_content():
    res = validate_upload("auth.log", b"\x00\x01\x02binary")
    assert not res.ok and any("binary" in e for e in res.errors)


def test_non_utf8_is_decoded_with_warning():
    res = validate_upload("auth.log", "Mar 10 09:00:05 h sshd[1]: caf\xe9".encode("latin-1"))
    assert res.ok and res.encoding == "latin-1" and res.warnings


def test_warns_when_no_sshd_lines():
    res = validate_upload("notes.txt", b"hello world\n")
    assert res.ok and any("sshd" in w for w in res.warnings)

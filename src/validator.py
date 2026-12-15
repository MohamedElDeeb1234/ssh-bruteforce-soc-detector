"""Upload validation.

Checks a file *before* it is parsed. The file content is only ever decoded as
text; it is never executed, imported or written anywhere except memory.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import PurePath

ALLOWED_EXTENSIONS = {".log", ".txt"}
MAX_FILE_BYTES = 10 * 1024 * 1024   # 10 MiB
MAX_LINES = 200_000
MAX_LINE_LENGTH = 8_192


@dataclass
class ValidationResult:
    ok: bool
    text: str = ""
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    encoding: str = ""
    size_bytes: int = 0
    line_count: int = 0


def validate_upload(filename: str, content: bytes, max_bytes: int = MAX_FILE_BYTES) -> ValidationResult:
    """Validate an uploaded file and decode it to text.

    Returns a ``ValidationResult``; ``ok`` is False when the file must be rejected.
    """
    res = ValidationResult(ok=False, size_bytes=len(content) if content is not None else 0)
    name = PurePath(filename or "").name

    ext = PurePath(name).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        res.errors.append(
            f"Unsupported file type '{ext or '(none)'}'. Only .log and .txt files are accepted.")
    if content is None or len(content) == 0:
        res.errors.append("The file is empty.")
    elif len(content) > max_bytes:
        res.errors.append(
            f"The file is {len(content) / 1_048_576:.1f} MiB; the maximum is {max_bytes / 1_048_576:.0f} MiB.")
    if res.errors:
        return res

    if b"\x00" in content[:65536]:
        res.errors.append("The file looks binary (contains NUL bytes) and is not a text log.")
        return res

    try:
        text = content.decode("utf-8-sig")
        res.encoding = "utf-8"
    except UnicodeDecodeError:
        text = content.decode("latin-1")
        res.encoding = "latin-1"
        res.warnings.append("File is not valid UTF-8; decoded as Latin-1. Some characters may look wrong.")

    lines = text.splitlines()
    res.line_count = len(lines)
    if res.line_count > MAX_LINES:
        res.errors.append(f"The file has {res.line_count:,} lines; the maximum is {MAX_LINES:,}.")
        return res
    long_lines = sum(1 for line in lines if len(line) > MAX_LINE_LENGTH)
    if long_lines:
        res.warnings.append(f"{long_lines} line(s) are longer than {MAX_LINE_LENGTH} characters and will likely be reported as malformed.")
    if not any("sshd" in line for line in lines):
        res.warnings.append("No 'sshd' entries were found. Is this an SSH authentication log (auth.log / secure)?")

    res.text = text
    res.ok = True
    return res

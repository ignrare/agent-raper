import io
import re
import subprocess
import tokenize
import tomllib
from pathlib import Path


QUOTED = r'''"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*' '''
C_STYLE = {".cpp", ".c", ".hpp", ".h", ".cc", ".rs", ".java", ".js", ".css"}
HASH_STYLE = {".cmake", ".ps1", ".sh", ".toml", ".yml", ".yaml"}


def has_comment(path, text):
    suffix = path.suffix.lower()
    if suffix == ".py":
        tokens = tokenize.generate_tokens(io.StringIO(text).readline)
        return any(token.type == tokenize.COMMENT for token in tokens)
    if suffix in C_STYLE:
        return bool(re.search(r"//|/\*", re.sub(QUOTED, "", text, flags=re.X)))
    if suffix in HASH_STYLE or path.name == "CMakeLists.txt" or path.name == ".clang-format":
        return "#" in re.sub(QUOTED, "", text, flags=re.X)
    if suffix in {".html", ".xml", ".svg"}:
        return "<!--" in text
    return False


def violations(path, text):
    if path.name == "rust-toolchain.toml":
        channel = tomllib.loads(text)["toolchain"]["channel"]
        if not re.fullmatch(r"\d+\.\d+\.\d+", channel):
            yield "pin the Rust version in channel and list targets separately"
    if "\u2014" in text:
        yield "forbidden dash"
    if has_comment(path, text):
        yield "source comment"


def self_test():
    cases = [
        ("rust-toolchain.toml", 'toolchain.channel = "1.99.1-x86_64-pc-windows-msvc"', True),
        ("rust-toolchain.toml", 'toolchain.channel = "1.99.1"', False),
        ("test.cpp", 'auto url = "https://example.test";', False),
        ("test.cpp", "int x; // note", True),
        ("test.rs", "#[test]", False),
        ("test.rs", "/* note */", True),
        ("test.py", "x = '#' ", False),
        ("test.py", "x = 0 # note", True),
        ("CMakeLists.txt", "# note", True),
        ("test.html", "<!-- note -->", True),
        ("test.txt", "\u2014", True),
    ]
    for name, text, expected in cases:
        if bool(list(violations(Path(name), text))) != expected:
            raise RuntimeError(f"Policy self-test failed for {name}")


def main():
    self_test()
    names = subprocess.check_output(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"]
    )
    failures = 0
    for name in names.decode("utf-8").split("\0"):
        if not name:
            continue
        path = Path(name)
        if not path.is_file():
            continue
        data = path.read_bytes()
        if b"\0" in data:
            continue
        for reason in violations(path, data.decode("utf-8-sig")):
            print(f"{path}: {reason}")
            failures += 1
    if failures:
        raise SystemExit(1)
    print("Source policy and self-tests passed.")


if __name__ == "__main__":
    main()

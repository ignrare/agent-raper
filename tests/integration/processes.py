import os
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path


@contextmanager
def fixture(java, classes, env, options=(), token=None, marker=None):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        child = subprocess.Popen(
            [java, "-Xms16m", "-Xmx64m", *options, "-cp", classes, "CleanFixture",
             *([token] if token else [])],
            cwd=root, env=env, stdin=subprocess.DEVNULL
        )
        try:
            deadline = time.monotonic() + 15
            ready = root / "ready"
            while not ready.exists() or ready.read_bytes() != b"clean-jvm-test":
                if child.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError("Clean JVM failed to start")
                time.sleep(0.05)
            if marker and not (root / marker).is_file():
                raise RuntimeError("The test agent did not start")
            yield str(child.pid), (root / "version").read_text().removeprefix("1.")
        finally:
            (root / "stop").touch()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=5)
                raise
            if child.returncode:
                raise RuntimeError(f"Fixture exited with {child.returncode}")


def main():
    javac, java, source, probe = map(Path, sys.argv[1:])
    java = java.resolve()
    probe = probe.resolve()
    env = {key: value for key, value in os.environ.items()
           if key.upper() not in {"JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS",
                                  "JDK_JAVAC_OPTIONS", "CLASSPATH"}}
    with tempfile.TemporaryDirectory() as classes:
        compiler = subprocess.run([javac, "-version"], env=env, check=True, capture_output=True, timeout=10)
        flags = [] if b"javac 1.8" in compiler.stdout + compiler.stderr else ["--release", "8", "-Xlint:-options"]
        subprocess.run([javac, *flags, "-d", classes, source], env=env, check=True, timeout=30)
        with fixture(java, classes, env) as (first, major):
            with fixture(java.with_name("javaw.exe"), classes, env) as (second, other):
                if major != other:
                    raise RuntimeError("Mismatched Java launchers")
                subprocess.run([probe, first, second, java, major], check=True, timeout=60, cwd=classes)
        subprocess.run([probe, first, second], check=True, timeout=10)


if __name__ == "__main__":
    main()

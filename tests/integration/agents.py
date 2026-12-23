import os
import subprocess
import sys
import tempfile
import uuid
import zipfile
from pathlib import Path

from processes import fixture


def main():
    javac, java, source, probe = (Path(arg).resolve() for arg in sys.argv[1:])
    env = {key: value for key, value in os.environ.items()
           if key.upper() not in {"JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS",
                                  "JDK_JAVAC_OPTIONS", "CLASSPATH"}}

    def run(command, **kwargs):
        timeout = 90 if command[0] == javac else 30
        subprocess.run(command, env=env, check=True, timeout=timeout, **kwargs)

    with tempfile.TemporaryDirectory() as temp:
        classes = Path(temp)
        tools = javac.parent.parent / "lib" / "tools.jar"
        cp = os.pathsep.join([temp, str(tools)]) if tools.exists() else temp
        flags = [] if tools.exists() else ["--release", "8", "-Xlint:-options"]
        run([javac, *flags, "-d", temp, source, source.with_name("FixtureAgent.java")])
        run([javac, "-cp", cp, "-d", temp, source.with_name("FixtureLoader.java")])
        jar = classes / "fixture.jar"
        with zipfile.ZipFile(jar, "w") as archive:
            archive.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n"
                             "Premain-Class: FixtureAgent\nAgent-Class: FixtureAgent\n"
                             "Can-Retransform-Classes: true\n\n")
            archive.write(classes / "FixtureAgent.class", "FixtureAgent.class")
        with fixture(java, temp, env) as (pid, major):
            if major not in {"8", "17", "21","25"}:
                return
            run([probe, pid, "clean"])
        with fixture(java, temp, env, ["-XX:+UnlockDiagnosticVMOptions", "-XX:-LogEvents"]) as (pid, _):
            run([probe, pid, "no_logs"])
        vm_flags = classes / "fixture.flags"
        vm_flags.write_text("+UseSerialGC\n", encoding="ascii")
        options = [f"-javaagent:{jar}=private-value", f"-XX:Flags={vm_flags}", "-XX:+DisableAttachMechanism"]
        if major != "8":
            argfile = classes / "fixture.args"
            argfile.write_text("-Dfixture.argfile=private-value\n", encoding="ascii")
            options.append("@" + str(argfile))
        startup = dict(env, JAVA_TOOL_OPTIONS="-Dfixture.environment=private-value")
        with fixture(java, temp, startup, options, marker="startup") as (pid, _):
            run([probe, pid, "startup"])
        token = uuid.uuid4().hex
        with fixture(java, temp, env, token=token) as (pid, _):
            run([javac.with_name("java.exe"), "-cp", cp, "FixtureLoader", pid, token], cwd=temp)
            run([probe, pid, "dynamic"])


if __name__ == "__main__":
    main()

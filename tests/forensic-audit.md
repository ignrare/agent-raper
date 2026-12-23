# Forensic engine audit, milestone 1

## Saved reports

Five local schema 1 reports were available. Four recorded Java 17.0.21.1 without vendor data. One recorded Azul 25.0.5.1. All five marked coverage incomplete, returned CLEAN and had eight unavailable records. The reports did not establish which process had which modification. No accuracy measurement can be made from these files.

| Evidence | Four Java 17 reports | Java 25 report |
| --- | --- | --- |
| JVM arguments | 13 each | 19 |
| JVMTI export fields | 4 each | 4 |
| Instrumentation module | 1 each | 1 |
| Private executable mappings | 5, 7, 7, 5 | 4 |
| Unavailable records | 8 each | 8 |

The old error value 5 is the zero-based Error::feature_unavailable ordinal. The old serializer omitted the Windows code, original reason, dependency and timing. A zero count could mean zero observations or no execution. A module or a change in mapping count does not establish a prohibited action.

## Pipeline

1. Discovery enumerates java.exe and javaw.exe. The desktop selects a candidate or asks for a PID when multiple are available.
2. Identity checks compare PID, creation time, executable and architecture before and after acquisition.
3. Windows first opens a query handle, then requests query, read and synchronization rights. A denied read handle terminates the current desktop flow. Production scans do not request write rights.
4. The memory inventory enumerates regions and modules. A partial inventory can still reach inspection. The old reports lack enough detail to rule out individual read failures.
5. The scanner identifies one local jvm.dll, validates version metadata and compares its identity with live HotSpot exports and field types.
6. Private offsets require a separate match on family and CodeView identity. The registry contains only three specific Temurin builds. Java 25 uses exported metadata only. The saved files establish successful public metadata reads. The exact historical private identity failure was not serialized.
7. A failed private gate propagates to environment_list, agent_list, jplis, listener, class_counter, class_log, vm_log and dll_log. The old reports included the instrumentation module, so JPLIS was represented. The private checks did not perform eight independent failed reads. Native mappings can still run without callback attribution. The desktop supplies no signature rules or search ranges.
8. Raw arguments, export flags and mappings survived. Configuration and dynamic loads are derived from existing observations. Detailed argument values are intentionally redacted. A class operation does not prove a bytecode difference.
9. Correlation previously treated each copied failure as an independent case. Schema 2 retains linked observations but groups the private gate failure once. Separate errors retain separate cases.
10. The production catalog and approval list are empty. Unresolved observations do not populate the five category totals. The previous verdict only tested whether any confirmed case existed.
11. Schema 2 stores shared PID, vendor, build and support level once per report. Each collector records status, capability, stage, reason, Windows code when available, count, elapsed nanoseconds and metadata read requests. Requested bytes include failed requests, exclude inventory acquisition and do not imply successful transfer. A skipped collector has zero work. Missing policy or incomplete coverage prevents CLEAN. A valid confirmed case still takes precedence.

## Reproduction and limits

Run the existing agents.py harness with the matching Java binary, CleanFixture.java and Release agent_tests.exe. Set AGENT_REQUIRE_PRIVATE_LAYOUT only for the three exact supported Temurin builds. Run the processes.py harness with flow_tests.exe for desktop acquisition and report generation.

Controlled targets covered Modrinth Azul 17, 21 and 25, pinned Temurin 8, 17 and 21 and Temurin 25. Each used clean, logging disabled, startup agent and dynamic attachment modes. The private gate matched on the pinned Temurin builds. The other four builds returned an unmatched profile. The instrumentation fixtures on unmatched builds verify eight skipped checks, zero reads for those checks and one linked coverage case. These are execution and coverage tests. They do not measure cheat detection accuracy.

## Subsequent acceptance gates

2. Confirm an exact authorized PID and reject reuse. Export normalized, privacy-filtered captures.
3. Validate versioned references across repeated clean runs. Reject incompatible, tampered and untrusted overrides.
4. Show added, removed and changed observations without treating differences as violations.
5. Validate each collector independently per JVM build using legitimate instrumentation and negative controls.
6. Require independently established ground truth, reproducible proof, lookalikes and approval for each rule.
7. Record the Minecraft and loader matrix, false positives and negatives with denominators, performance and privacy limits.

"""Local prerequisite checks and manifests of actual fixture build artifacts.

No installation, device commands, dependency downloads, fabricated artifacts,
or acceptance results. A missing input is an error, never a placeholder digest.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import zipfile


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(*args):
    return subprocess.check_output(args, text=True, stderr=subprocess.STDOUT, timeout=30).strip()


def properties(path):
    return {key.strip(): value.strip() for line in path.read_text().splitlines()
            if "=" in line and not line.lstrip().startswith("#")
            for key, value in [line.split("=", 1)]}


def check(root, sdk, gradle_home):
    manifest = json.loads((root / "fixture-manifest.json").read_text())
    pins = manifest["toolchain"]
    missing = []
    required = {
        "Android SDK": sdk / "platforms/android-34/android.jar",
        "build tools": sdk / "build-tools/34.0.0/apksigner",
        "NDK": sdk / "ndk/25.1.8937393/source.properties",
        "CMake": sdk / "cmake/3.22.1/bin/cmake",
    }
    for label, path in required.items():
        if not path.is_file():
            missing.append(f"{label}: {path}")
    for label, path, expected in (
        ("NDK", required["NDK"], pins["ndk"]),
        ("build tools", sdk / "build-tools/34.0.0/source.properties", pins["build_tools"]),
    ):
        if path.is_file() and properties(path).get("Pkg.Revision", "") != expected:
            missing.append(f"{label} version does not match {expected}")
    # Refuse a wrapper bootstrap download, even when Gradle itself is offline.
    # Gradle's wrapper directory is the base-36 MD5 of the canonical URL.
    url_number = int(hashlib.md5(b"https://services.gradle.org/distributions/gradle-8.4-bin.zip", usedforsecurity=False).hexdigest(), 16)
    cache_key = ""
    while url_number:
        url_number, digit = divmod(url_number, 36)
        cache_key = "0123456789abcdefghijklmnopqrstuvwxyz"[digit] + cache_key
    cached = gradle_home / "wrapper/dists/gradle-8.4-bin" / cache_key
    if not (cached / "gradle-8.4-bin.zip.ok").is_file() or not (cached / "gradle-8.4/bin/gradle").is_file():
        missing.append("locally cached Gradle 8.4 wrapper distribution")
    java = Path(os.environ.get("JAVA_HOME", "")) / "bin/java" if os.environ.get("JAVA_HOME") else "java"
    try:
        java_version = run(str(java), "-version")
        if not re.search(r'version "17[.\"]', java_version):
            missing.append("JDK 17 (set JAVA_HOME explicitly)")
    except (OSError, subprocess.SubprocessError):
        java_version = "unavailable"
        missing.append("JDK 17")
    if digest(root / "gradle/wrapper/gradle-wrapper.jar") != manifest["gradle_wrapper_sha256"]:
        missing.append("wrapper JAR digest mismatch")
    wrapper = properties(root / "gradle/wrapper/gradle-wrapper.properties")
    if wrapper.get("distributionSha256Sum") != manifest["gradle_distribution_sha256"]:
        missing.append("Gradle distribution digest mismatch")
    if missing:
        raise RuntimeError("Build not run; missing prerequisites:\n- " + "\n- ".join(missing))
    return manifest, java_version


def source_index(root):
    result = {}
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root)
        if path.is_file() and not any(x in {"build", ".gradle", ".cxx", "__pycache__"} for x in rel.parts) and path.name != "local.properties":
            result[str(rel)] = digest(path)
    return result


def check_test_apk(path, aapt, template):
    package = template["package"]
    runners = {template["runner"]: package, package + ".LiveScoreRunner": template["test_package"]}
    if template["runner"] != package + ".FixtureSuiteRunner":
        raise RuntimeError("expected the bundled suite runner")
    xml = run(str(aapt), "dump", "xmltree", str(path), "AndroidManifest.xml")
    entries = re.split(r"(?m)^\s*E: instrumentation\b", xml)[1:]
    if len(entries) != len(runners):
        raise RuntimeError("expected two instrumentation registrations")
    for name, target in runners.items():
        if not any(f'="{name}"' in node and f'="{target}"' in node for node in entries):
            raise RuntimeError(f"missing instrumentation registration: {name} -> {target}")
    with zipfile.ZipFile(path) as apk:
        dex = [apk.read(n) for n in apk.namelist() if re.fullmatch(r"classes\d*\.dex", n)]
    for name in [*runners, template["test_class"]]:
        descriptor = ("L" + name.replace(".", "/") + ";").encode()
        if not any(descriptor in data for data in dex):
            raise RuntimeError(f"missing bundled test class: {name}")


def apk_record(path, signer, expected_package, abis):
    with zipfile.ZipFile(path) as archive:
        names = archive.namelist()
        if "AndroidManifest.xml" not in names or "classes.dex" not in names:
            raise RuntimeError(f"invalid APK: {path}")
        libraries = {}
        for abi in abis:
            name = f"lib/{abi}/libfixturelogic.so"
            libraries[abi] = hashlib.sha256(archive.read(name)).hexdigest()
    certificate_output = run(str(signer), "verify", "--print-certs", str(path))
    certificates = re.findall(r"certificate SHA-256 digest: ([0-9a-fA-F]{64})", certificate_output)
    if not certificates:
        raise RuntimeError(f"missing verified signer: {path}")
    aapt = signer.parent / "aapt"
    badging = run(str(aapt), "dump", "badging", str(path))
    if not re.search(r"package: name='" + re.escape(expected_package) + r"'", badging):
        raise RuntimeError(f"unexpected package identity: {path}")
    return {"filename": path.name, "package": expected_package, "sha256": digest(path), "size_bytes": path.stat().st_size,
            "certificate_sha256": sorted(set(x.lower() for x in certificates)), "native_libraries": libraries}


def record(root, sdk, gradle_home):
    template, java_version = check(root, sdk, gradle_home)
    signer = sdk / "build-tools/34.0.0/apksigner"
    main = apk_record(root / "app/build/outputs/apk/debug/app-debug.apk", signer, template["package"], template["abis"])
    tests = apk_record(root / "app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk", signer, template["test_package"], [])
    check_test_apk(root / "app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk",
                   signer.parent / "aapt", template)
    if main["certificate_sha256"] != tests["certificate_sha256"]:
        raise RuntimeError("application and test APK certificates differ")
    sources = source_index(root)
    source_sha = hashlib.sha256(json.dumps(sources, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    value = {"schema_version": 1, "fixture_id": template["fixture_id"], "build_status": "compiled",
             "device_validation": "not_run", "source_sha256": source_sha, "source_files": sources,
             "template_sha256": digest(root / "fixture-manifest.json"),
             "dependency_lock_sha256": digest(root / "app/gradle.lockfile"),
             "build_script_sha256": digest(root.parents[2] / "scripts/build-revlab-runtime-fixture.sh"),
             "toolchain_pins": template["toolchain"],
             "actual_toolchain": {"java": java_version, "gradle": run(str(root / "gradlew"), "--offline", "--version"),
                                  "ndk": (sdk / "ndk/25.1.8937393/source.properties").read_text(),
                                  "sdk": (sdk / "platforms/android-34/source.properties").read_text(),
                                  "build_tools": (sdk / "build-tools/34.0.0/source.properties").read_text(),
                                  "cmake": run(str(sdk / "cmake/3.22.1/bin/cmake"), "--version"),
                                  "apksigner": run(str(signer), "version")},
             "runner": template["runner"], "test_class": template["test_class"],
             "abis": template["abis"], "apk": main, "test_apk": tests, "cases": template["cases"], "scripts": []}
    package = template["package"]
    def java_target(key, cls, method, arguments, returns, signature):
        return {"key": key, "kind": "java", "class": package + "." + cls,
                "method": method, "arguments": arguments, "return_type": returns, "signature": signature}
    value["package"] = package
    value["runtime_targets"] = {
        "local_display_branch": java_target("local_display_branch", "FixtureEntitlement", "currentState", [], "boolean", "()Z"),
        "branch_result": java_target("branch_result", "FixtureBranch", "resultCode", ["int"], "int32", "(I)I"),
        "score_event": java_target("score_event", "FixtureScore", "applyEvent", ["int", "int"], "int32", "(II)I"),
        "score_delta_java": java_target("score_delta_java", "FixtureNative", "scoreDelta", ["int"], "int32", "(I)I"),
    }
    # Native registration is explicit per ABI. This default manifest registers
    # arm64; a separate build manifest is needed for another native ABI.
    value["runtime_targets"]["native_score"] = {
        "key": "native_score", "kind": "native", "module": "libfixturelogic.so",
        "symbol": "Java_io_artex_revlab_fixture_FixtureNative_scoreDelta",
        "arguments": ["pointer", "pointer", "int"], "return_type": "int32",
        "signature": "JNI jint(JNIEnv*,jclass,jint)", "abi": "arm64-v8a",
        "module_sha256": main["native_libraries"]["arm64-v8a"],
    }
    registered_script = root.parents[2] / "revlab/runtimeexp/scripts/score_plus_25_v1.js"
    value["runtime_scripts"] = {"score_plus_25_v1": digest(registered_script)}
    output = root / "build/runtime-fixture-manifest.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    temp = output.with_suffix(".tmp")
    temp.write_text(json.dumps(value, indent=2) + "\n")
    temp.replace(output)
    print(output)


if __name__ == "__main__":
    if len(sys.argv) != 5 or sys.argv[1] not in {"check", "record"}:
        sys.exit("usage: build_manifest.py check|record ROOT SDK GRADLE_HOME")
    try:
        mode, root, sdk, gradle_home = sys.argv[1], *(Path(p).resolve() for p in sys.argv[2:])
        if mode == "check":
            check(root, sdk, gradle_home)
            print("Local prerequisite check passed. Build and device validation not run.")
        else:
            record(root, sdk, gradle_home)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, zipfile.BadZipFile, KeyError) as error:
        sys.exit(str(error))

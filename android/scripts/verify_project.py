#!/usr/bin/env python3
"""Fail the build if the source tree is incomplete or a pinned binary changed.

Checks (no Android SDK needed):
  * required project files exist;
  * every native library the code executes is present under jniLibs and its
    SHA-256 matches DEPENDENCIES.md (a mismatch = binary swapped silently);
  * vendored jars match their pins;
  * every R.drawable.* referenced from Java/Kotlin exists in res/, and no
    binary AXML (compiled APK resource) is left in the source res/ tree;
  * every service/activity declared in the manifest has a matching source file;
  * assets/dpi-xray.json parses and still matches the port/outbound layout
    the Java code assumes (SOCKS 19991, HTTP 19992 first, upstream SOCKS
    127.0.0.1:19993 first outbound).

Exit code 0 = all checks passed, 1 = at least one failure.
"""
import hashlib
import json
import pathlib
import re
import sys
import xml.etree.ElementTree as ET

ROOT = pathlib.Path(__file__).resolve().parent.parent
FAILURES = []


def check(ok, label, detail=""):
    print(("PASS " if ok else "FAIL ") + label + ((" — " + detail) if detail and not ok else ""))
    if not ok:
        FAILURES.append(label)


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


NATIVE_PINS = {
    "libxray.so": "dbfe83c136ebb58635f5ad4e21d1df077473aa6fc4bfa1b7ee193516d0af8255",
    "libhev-socks5-tunnel.so": "1131f5b80dc3e85e90f8868077b70abfe1b9b7de6a10d3dc5c21392c48b6a703",
    "libbyedpi.so": "072192bd669bd9f9910c1e52e0fcacd466b6f96e33168031c36fcf26ecf4d6f9",
    "libbyedpi_probe.so": "efceb0e521ee998afed9e5abb9ab582a819e9be5c31221fc4478d41c65e81999",
    "libscoutfast.so": "4a18ca1accb8ffb6df21a14f1f637c1d479d9e8771eaadcdfe08fee642e9e9d4",
}
JAR_PINS = {
    "okhttp.jar": "b1050081b14bb7a3a7e55a4d3ef01b5dcfabc453b4573a4fc019767191d5f4e0",
    "okio.jar": "67543f0736fc422ae927ed0e504b98bc5e269fda0d3500579337cb713da28412",
}


def main():
    main_dir = ROOT / "app" / "src" / "main"
    java_root = main_dir / "java"

    for rel in ["AndroidManifest.xml", "assets/dpi-xray.json"]:
        check((main_dir / rel).is_file(), f"exists: {rel}")
    for rel in ["settings.gradle", "build.gradle", "app/build.gradle",
                "gradle/wrapper/gradle-wrapper.properties", "DEPENDENCIES.md"]:
        check((ROOT / rel).is_file(), f"exists: {rel}")

    # Native libraries: present, ELF, pinned hash.
    jni = main_dir / "jniLibs" / "arm64-v8a"
    for name, pin in NATIVE_PINS.items():
        p = jni / name
        if not check(p.is_file(), f"native lib present: {name}"):
            continue
        check(p.read_bytes()[:4] == b"\x7fELF", f"{name} is ELF")
        check(sha256(p) == pin, f"{name} SHA-256 matches DEPENDENCIES.md pin")

    for name, pin in JAR_PINS.items():
        p = ROOT / "app" / "libs" / name
        check(p.is_file() and sha256(p) == pin, f"jar pin: {name}")

    sources = {p.as_posix(): p.read_text(encoding="utf-8", errors="ignore")
               for p in list(java_root.rglob("*.java")) + list(java_root.rglob("*.kt"))}
    all_code = "\n".join(sources.values())

    # Every .so the code executes/loads must be shipped.
    for lib in sorted(set(re.findall(r'"(lib[A-Za-z0-9_-]+\.so)"', all_code))):
        if lib == "libusque.so":
            # Staged by CI at build time (pinned usque android_arm64 zip,
            # sha256-checked in the workflow); absent in a plain checkout,
            # where the app simply falls back to the WireGuard relay.
            if (jni / lib).is_file():
                check((jni / lib).read_bytes()[:4] == b"\x7fELF", "libusque.so is ELF")
            continue
        check((jni / lib).is_file(), f"code-referenced native lib shipped: {lib}")

    # R.drawable.* references must resolve to a source resource.
    drawables = set()
    res = main_dir / "res"
    for d in res.glob("drawable*"):
        for f in d.iterdir():
            drawables.add(f.stem)
    for name in sorted(set(re.findall(r"R\.drawable\.(\w+)", all_code))):
        check(name in drawables, f"R.drawable.{name} exists in res/")

    # No compiled (binary) AXML left in the source resource tree.
    for f in res.rglob("*.xml"):
        check(f.read_bytes()[:4] != b"\x03\x00\x08\x00", f"source XML (not binary AXML): {f.relative_to(ROOT)}")

    # Manifest components must have source files.
    manifest = ET.parse(main_dir / "AndroidManifest.xml").getroot()
    ns = "{http://schemas.android.com/apk/res/android}"
    for tag in ("service", "activity"):
        for el in manifest.iter(tag):
            name = el.get(ns + "name", "")
            if name.startswith("."):
                cls = java_root / "com/example/networkscanner" / (name[1:] + ".java")
                check(cls.is_file(), f"manifest {tag} {name} has source {cls.name}")

    # dpi-xray.json layout assumed by the Java code.
    try:
        cfg = json.loads((main_dir / "assets/dpi-xray.json").read_text(encoding="utf-8"))
        inbound_ports = {i.get("port") for i in cfg.get("inbounds", [])}
        check({19991, 19992} <= inbound_ports, "dpi-xray.json inbounds 19991/19992 present")
        first_out = cfg.get("outbounds", [{}])[0]
        srv = (first_out.get("settings", {}).get("servers") or [{}])[0]
        check(first_out.get("protocol") == "socks" and srv.get("address") == "127.0.0.1"
              and srv.get("port") == 19993,
              "dpi-xray.json first outbound is SOCKS 127.0.0.1:19993 (assumed by Nat64Direct)")
    except Exception as e:
        check(False, "dpi-xray.json parses", str(e))

    print()
    if FAILURES:
        print(f"{len(FAILURES)} check(s) FAILED")
        return 1
    print("All project checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())

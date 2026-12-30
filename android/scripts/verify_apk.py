#!/usr/bin/env python3
"""Inspect a built APK before it is sent anywhere.

Usage: verify_apk.py [--no-native] <path-to.apk>

--no-native (CI emulator smoke APK): native libraries are EXPECTED to be
absent; everything else is still required.

Fails (exit 1) when required entries are missing: manifest, dex, all five
native libraries, the dpi-xray.json asset, notification/launcher drawables.
Reports (does not fail) when .so entries are compressed — the app executes
them from nativeLibraryDir, so legacy packaging / ZIP_STORED is expected —
and whether a signature block is present.
"""
import pathlib
import sys
import zipfile

REQUIRED_LIBS = {
    "lib/arm64-v8a/libxray.so",
    "lib/arm64-v8a/libhev-socks5-tunnel.so",
    "lib/arm64-v8a/libbyedpi.so",
    "lib/arm64-v8a/libbyedpi_probe.so",
    "lib/arm64-v8a/libscoutfast.so",
}


def main():
    args = [a for a in sys.argv[1:] if a != "--no-native"]
    expect_native = len(sys.argv[1:]) == len(args)
    if len(args) != 1:
        print(__doc__)
        return 2
    apk = pathlib.Path(args[0])
    if not apk.is_file():
        print(f"FAIL no such file: {apk}")
        return 1
    failures = []
    with zipfile.ZipFile(apk) as z:
        names = set(z.namelist())
        infos = {i.filename: i for i in z.infolist()}

    def req(cond, label):
        print(("PASS " if cond else "FAIL ") + label)
        if not cond:
            failures.append(label)

    req("AndroidManifest.xml" in names, "contains AndroidManifest.xml")
    req(any(n.startswith("classes") and n.endswith(".dex") for n in names), "contains classes*.dex")
    req("assets/dpi-xray.json" in names, "contains assets/dpi-xray.json")
    for lib in sorted(REQUIRED_LIBS):
        if expect_native:
            req(lib in names, f"contains {lib}")
        else:
            req(lib not in names, f"no native lib (smoke): {lib}")
    req(any("ic_stat_vpn" in n for n in names), "contains ic_stat_vpn drawable")
    req(any("ic_launcher" in n for n in names), "contains ic_launcher drawable")

    if expect_native:
        # MASQUE relay (usque) is staged by CI with continue-on-error: its
        # absence degrades Discord to the WireGuard relay, so warn only.
        if "lib/arm64-v8a/libusque.so" in names:
            print("PASS contains lib/arm64-v8a/libusque.so (MASQUE relay)")
        else:
            print("WARN no libusque.so (MASQUE unavailable, WireGuard fallback)")
        if "assets/masque-config.json" in names:
            print("PASS contains assets/masque-config.json (MASQUE account)")
        else:
            print("WARN no assets/masque-config.json (MASQUE unavailable, WireGuard fallback)")
    compressed = [lib for lib in sorted(REQUIRED_LIBS)
                  if lib in infos and infos[lib].compress_type != zipfile.ZIP_STORED]
    if compressed:
        print("WARN compressed .so (expected ZIP_STORED with legacy packaging): "
              + ", ".join(compressed))
    signed = any(n.startswith("META-INF/") and n.rsplit(".", 1)[-1] in ("SF", "RSA", "EC")
                 for n in names)
    print(("PASS signature block present" if signed
           else "WARN no signature block found (unsigned build?)"))

    print()
    if failures:
        print(f"{len(failures)} required check(s) FAILED")
        return 1
    print("APK structure OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())

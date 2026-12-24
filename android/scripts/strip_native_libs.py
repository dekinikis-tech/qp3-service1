#!/usr/bin/env python3
"""Remove lib/ entries from an APK (for the CI emulator smoke build).

Usage: strip_native_libs.py <apk> <out.apk>

The x86_64 emulator cannot install the real arm64-only APK, so the smoke
build ships the same code/UI without native libraries. Entry order and
compression of the remaining entries are preserved as ZIP_DEFLATED copies;
signatures in the source APK are dropped here and the caller re-signs the
result (apksigner) before use.
"""
import sys
import zipfile


def main():
    if len(sys.argv) != 3:
        print(__doc__)
        return 2
    src, dst = sys.argv[1], sys.argv[2]
    removed = 0
    with zipfile.ZipFile(src) as zin, zipfile.ZipFile(dst, "w", zipfile.ZIP_DEFLATED) as zout:
        for item in zin.infolist():
            if item.filename.startswith("lib/"):
                removed += 1
                continue
            zout.writestr(item, zin.read(item.filename))
    print(f"stripped {removed} lib/ entr{'y' if removed == 1 else 'ies'}: {src} -> {dst}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

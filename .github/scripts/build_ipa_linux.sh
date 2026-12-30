#!/usr/bin/env bash
set -euo pipefail

BASEDIR="${BASEDIR:-$(pwd)}"
PREBUILT_APP="${PREBUILT_APP:-/tmp/dopamine-prebuilt/extracted/Payload/Dopamine.app}"
RES_DIR="${BASEDIR}/Application/Dopamine/Resources"
OUT_APP="${BASEDIR}/Application/Dopamine.app.build"

# Take the complete app from the working Ed-dyn iPad 9 iOS 27 release:
# Dopamine executable, basebin.tar, exploit frameworks (Terminus, momentarius,
# opainject, ...), packages, bootstraps and signatures stay unchanged.
# This script applies only the Sileo fix.

if [ ! -d "${PREBUILT_APP}" ]; then
    echo "Base app not found at ${PREBUILT_APP}" >&2
    exit 1
fi

for res in giveMeRoot-sileo-fixed.bin sileo-persona-fixed.bin dhinakg-keyring.deb; do
    if [ ! -f "${RES_DIR}/${res}" ]; then
        echo "Missing Sileo resource: ${RES_DIR}/${res}" >&2
        exit 1
    fi
done

echo "Copying Ed-dyn release app"
rm -rf "${OUT_APP}" "${BASEDIR}/Application/Payload"
cp -R "${PREBUILT_APP}" "${OUT_APP}"

# DOBootstrapper checks these helper files by size and hash. Copy them from
# source without re-signing anything, so the bundled bytes stay identical.
echo "Applying Sileo fix"
for res in giveMeRoot-sileo-fixed.bin sileo-persona-fixed.bin dhinakg-keyring.deb; do
    cp -f "${RES_DIR}/${res}" "${OUT_APP}/${res}"
done

# A sideload signing tool can re-sign the Mach-O files inside the app bundle on
# the device, which changes sileo-persona-fixed.bin and fails the hash check in
# DOBootstrapper. Put the patched Sileo executable into sileo.deb instead:
# dpkg then installs the patched binary directly and DOBootstrapper sees the
# installed Sileo as the patched build, so the bundle file hash is not needed.
echo "Patching Sileo binary into sileo.deb"
python3 - "${OUT_APP}/sileo.deb" "${RES_DIR}/sileo-persona-fixed.bin" <<'PY'
import io, lzma, pathlib, sys, tarfile

deb_path = pathlib.Path(sys.argv[1])
fixed_path = pathlib.Path(sys.argv[2])
fixed = fixed_path.read_bytes()

raw = deb_path.read_bytes()
if not raw.startswith(b"!<arch>\n"):
    raise SystemExit("not an ar archive: " + str(deb_path))
members = []
off = 8
while off + 60 <= len(raw):
    header = raw[off:off + 60]
    name = header[:16].decode().strip().rstrip("/")
    size = int(header[48:58].decode().strip())
    data = raw[off + 60:off + 60 + size]
    members.append((header, name, data))
    off += 60 + size + (size & 1)

out = [b"!<arch>\n"]
for header, name, data in members:
    if name.startswith("data.tar"):
        if data[:6] == b"\xfd7zXZ\x00":
            comp = "xz"
        elif data[:2] == b"\x1f\x8b":
            comp = "gz"
        else:
            raise SystemExit("unsupported data.tar compression: " + name)
        src = tarfile.open(fileobj=io.BytesIO(data), mode="r:" + comp)
        buf = io.BytesIO()
        dst = tarfile.open(fileobj=buf, mode="w:" + comp)
        replaced = False
        for info in src.getmembers():
            f = src.extractfile(info) if info.isfile() else None
            body = f.read() if f else None
            if info.isfile() and info.name.endswith("/Applications/Sileo.app/Sileo"):
                body = fixed
                info.size = len(body)
                info.mode = 0o755
                replaced = True
            dst.addfile(info, io.BytesIO(body) if body is not None else None)
        dst.close()
        if not replaced:
            raise SystemExit("Sileo executable not found in " + name)
        data = buf.getvalue()
        header = (name + "/").ljust(16)[:16].encode() + header[16:48] + str(len(data)).encode().ljust(10) + header[58:]
    out.append(header)
    out.append(data)
    if len(data) & 1:
        out.append(b"\n")
deb_path.write_bytes(b"".join(out))
print("  sileo.deb now installs the patched Sileo executable")
PY

echo "Packaging IPA"
cd "${BASEDIR}/Application"
rm -rf Payload Dopamine.ipa Dopamine.tipa
mkdir Payload
mv "${OUT_APP}" Payload/Dopamine.app
zip -qry Dopamine.ipa Payload
rm -rf Payload
cp Dopamine.ipa Dopamine.tipa

echo "IPA created: ${BASEDIR}/Application/Dopamine.ipa"
unzip -l "${BASEDIR}/Application/Dopamine.ipa" | grep -E "Dopamine.app/(Dopamine|basebin.tar|sileo-persona-fixed.bin|giveMeRoot-sileo-fixed.bin|dhinakg-keyring.deb)$" || true

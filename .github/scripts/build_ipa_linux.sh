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

for res in sileo.deb giveMeRoot-sileo-fixed.bin sileo-persona-fixed.bin dhinakg-keyring.deb; do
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
# sileo.deb in the repo already contains the patched Sileo executable and a
# GNU-format data.tar, so iOS 27 dpkg accepts it. Copy it into the app so
# Dopamine installs the fixed Sileo directly.
echo "Applying Sileo fix"
for res in sileo.deb giveMeRoot-sileo-fixed.bin sileo-persona-fixed.bin dhinakg-keyring.deb; do
    cp -f "${RES_DIR}/${res}" "${OUT_APP}/${res}"
done

# sileo.deb must contain the fixed Sileo executable and the fixed giveMeRoot
# helper. A stock giveMeRoot rejects the rootless Sileo path, so root commands
# and package installs fail.
python3 - "${RES_DIR}/sileo.deb" "${RES_DIR}/sileo-persona-fixed.bin" "${RES_DIR}/giveMeRoot-sileo-fixed.bin" <<'PY'
import io, lzma, sys, tarfile

deb, sileo_bin, helper_bin = sys.argv[1:4]
data = open(deb, 'rb').read()
off = 8
payload = None
while off < len(data):
    hdr = data[off:off + 60]
    name = hdr[:16].decode().strip().rstrip('/')
    size = int(hdr[48:58])
    body = data[off + 60:off + 60 + size]
    if name.startswith('data.tar'):
        raw = lzma.decompress(body) if 'xz' in name else body
        payload = raw
    off += 60 + size + (size % 2)
assert payload, 'sileo.deb has no data.tar'
tar = tarfile.open(fileobj=io.BytesIO(payload), mode='r:')
found = {}
for info in tar.getmembers():
    if info.name.endswith('/Sileo.app/Sileo'):
        found['Sileo'] = tar.extractfile(info).read()
    elif info.name.endswith('/Sileo.app/giveMeRoot'):
        found['giveMeRoot'] = tar.extractfile(info).read()
for key, path in (('Sileo', sileo_bin), ('giveMeRoot', helper_bin)):
    if found.get(key) != open(path, 'rb').read():
        raise SystemExit('sileo.deb does not contain the fixed ' + key)
print('sileo.deb has the fixed Sileo and giveMeRoot')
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

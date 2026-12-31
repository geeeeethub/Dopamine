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

#!/usr/bin/env bash
set -euo pipefail

# Runs on macOS (GitHub Actions macos-latest).
# Compiles the Sileo Installer app and packs SileoInstaller.ipa.
# The runtime libraries come unchanged from the working Ed-dyn release app.
# The Sileo files come from the repo resources.

BASEDIR="${BASEDIR:-$(pwd)}"
PREBUILT_APP="${PREBUILT_APP:-/tmp/dopamine-prebuilt/extracted/Payload/Dopamine.app}"
SRC_DIR="${BASEDIR}/SileoInstaller"
RES_DIR="${BASEDIR}/Application/Dopamine/Resources"
BUILD_DIR="${SRC_DIR}/build"
APP="${BUILD_DIR}/Payload/SileoInstaller.app"
IPA="${SRC_DIR}/SileoInstaller.ipa"

if [ ! -d "${PREBUILT_APP}" ]; then
    echo "Ed-dyn app not found at ${PREBUILT_APP}" >&2
    exit 1
fi

for lib in libjailbreak.dylib libchoma.dylib; do
    if [ ! -f "${PREBUILT_APP}/${lib}" ]; then
        echo "Missing runtime library: ${PREBUILT_APP}/${lib}" >&2
        exit 1
    fi
done

for res in sileo.deb sileo-persona-fixed.bin giveMeRoot-sileo-fixed.bin dhinakg-keyring.deb; do
    if [ ! -f "${RES_DIR}/${res}" ]; then
        echo "Missing Sileo resource: ${RES_DIR}/${res}" >&2
        exit 1
    fi
done

case "$(uname -s)" in
    Darwin)
        IOS_SDK="${IOS_SDK:-$(xcrun --sdk iphoneos --show-sdk-path)}"
        IOS_CC="${IOS_CC:-$(xcrun --sdk iphoneos --find clang)}"
        ;;
    *)
        # Linux build with the Theos toolchain (L1ghtmann clang + ld64 + ldid)
        THEOS="${THEOS:-${HOME}/theos}"
        IOS_SDK="${IOS_SDK:-${THEOS}/sdks/iPhoneOS16.5.sdk}"
        IOS_CC="${IOS_CC:-${THEOS}/toolchain/linux/iphone/bin/clang}"
        ;;
esac
LDID_BIN="${LDID:-ldid}"
if ! command -v "${LDID_BIN}" >/dev/null 2>&1 && [ -x "${THEOS:-}/toolchain/linux/iphone/bin/ldid" ]; then
    LDID_BIN="${THEOS}/toolchain/linux/iphone/bin/ldid"
fi
if ! command -v "${LDID_BIN}" >/dev/null 2>&1 && [ ! -x "${LDID_BIN}" ]; then
    echo "ldid not found" >&2
    exit 1
fi
if [ ! -d "${IOS_SDK}" ]; then
    echo "iOS SDK not found: ${IOS_SDK}" >&2
    exit 1
fi
if [ ! -x "${IOS_CC}" ] && ! command -v "${IOS_CC}" >/dev/null 2>&1; then
    echo "Compiler not found: ${IOS_CC}" >&2
    exit 1
fi

rm -rf "${BUILD_DIR}" "${IPA}"
mkdir -p "${APP}"

echo "Compiling SileoInstaller with ${IOS_CC} and SDK ${IOS_SDK}"
"${IOS_CC}" -target arm64-apple-ios15.0 -isysroot "${IOS_SDK}" \
    -fobjc-arc -O2 -Wall \
    -I"${SRC_DIR}/src" \
    -L"${PREBUILT_APP}" -ljailbreak \
    -framework UIKit -framework Foundation \
    -o "${APP}/SileoInstaller" \
    "${SRC_DIR}"/src/*.m

cp "${SRC_DIR}/Info.plist" "${APP}/Info.plist"
printf 'APPL????' > "${APP}/PkgInfo"

# Runtime libraries from the working Ed-dyn IPA, unchanged.
cp "${PREBUILT_APP}/libjailbreak.dylib" "${APP}/libjailbreak.dylib"
cp "${PREBUILT_APP}/libchoma.dylib" "${APP}/libchoma.dylib"
if [ -f "${PREBUILT_APP}/libxpf.dylib" ]; then
    cp "${PREBUILT_APP}/libxpf.dylib" "${APP}/libxpf.dylib"
fi

# Bootstrap tools and libraries that dpkg, uicache and killall need to start.
# They stay inside the app bundle and are only copied to the bootstrap when a
# file is missing or empty there.
echo "Extracting bootstrap tools and libraries"
BOOTSTRAP_TAR="${PREBUILT_APP}/bootstrap_1900.tar.zst"
if [ ! -f "${BOOTSTRAP_TAR}" ]; then
    BOOTSTRAP_TAR="${PREBUILT_APP}/bootstrap_1800.tar.zst"
fi
if [ ! -f "${BOOTSTRAP_TAR}" ]; then
    echo "Missing bootstrap archive in ${PREBUILT_APP}" >&2
    exit 1
fi
BSTAGE="${BUILD_DIR}/bootstrap-stage"
mkdir -p "${BSTAGE}"
BOOTSTRAP_FILES=(
    "usr/bin/dpkg"
    "usr/bin/dpkg-deb"
    "usr/bin/uicache"
    "usr/bin/killall"
    "usr/bin/dash"
    "usr/bin/rm"
    "usr/bin/tar"
    "usr/bin/diff"
    "usr/lib/libintl.8.dylib"
    "usr/lib/libiosexec.1.dylib"
    "usr/lib/liblzma.5.dylib"
    "usr/lib/libmd.0.dylib"
    "usr/lib/libz-ng.2.1.6.dylib"
    "usr/lib/libzstd.1.5.5.dylib"
    "usr/lib/libedit.0.dylib"
    "usr/lib/libncursesw.6.dylib"
)
tar_paths=()
for rel in "${BOOTSTRAP_FILES[@]}"; do
    tar_paths+=("./var/jb/${rel}")
done
if command -v zstd >/dev/null 2>&1; then
    zstd -dc "${BOOTSTRAP_TAR}" | tar -xf - -C "${BSTAGE}" "${tar_paths[@]}"
else
    tar --zstd -xf "${BOOTSTRAP_TAR}" -C "${BSTAGE}" "${tar_paths[@]}"
fi
for rel in "${BOOTSTRAP_FILES[@]}"; do
    mkdir -p "${APP}/BootstrapFiles/$(dirname "${rel}")"
    cp "${BSTAGE}/var/jb/${rel}" "${APP}/BootstrapFiles/${rel}"
    chmod 0755 "${APP}/BootstrapFiles/${rel}"
done
echo "  bootstrap tools and libraries added"

# Bundled jailbreak packages from the Ed-dyn app, unchanged. Dopamine installs
# them during bootstrap, and tools like Sileo need them (for example, the
# libkrw0-dopamine plugin satisfies the libkrw0-plugin dependency).
for deb in libkrw-dopamine.deb libroot.deb basebin-link.deb launchctl_1_1.2.0_iphoneos-arm64.deb; do
    if [ ! -f "${PREBUILT_APP}/${deb}" ]; then
        echo "Missing bundled package: ${PREBUILT_APP}/${deb}" >&2
        exit 1
    fi
    cp "${PREBUILT_APP}/${deb}" "${APP}/${deb}"
done

# Patched Sileo helper and keyring from the repo resources.
cp "${RES_DIR}/giveMeRoot-sileo-fixed.bin" "${APP}/giveMeRoot-sileo-fixed.bin"
cp "${RES_DIR}/dhinakg-keyring.deb" "${APP}/dhinakg-keyring.deb"

# Put the patched Sileo executable into sileo.deb, so dpkg installs the patched
# Sileo directly. A sideload signing tool can re-sign files in the app bundle,
# but it does not change files inside the Debian package.
echo "Patching Sileo binary into sileo.deb"
python3 - "${RES_DIR}/sileo.deb" "${RES_DIR}/sileo-persona-fixed.bin" "${APP}/sileo.deb" <<'PY'
import io, pathlib, sys, tarfile

src_path = pathlib.Path(sys.argv[1])
fixed_path = pathlib.Path(sys.argv[2])
out_path = pathlib.Path(sys.argv[3])
fixed = fixed_path.read_bytes()

raw = src_path.read_bytes()
if not raw.startswith(b"!<arch>\n"):
    raise SystemExit("not an ar archive: " + str(src_path))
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
        # Use GNU tar format. The dpkg on iOS 27 rejects PAX 'x' headers.
        dst = tarfile.open(fileobj=buf, mode="w:" + comp, format=tarfile.GNU_FORMAT)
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
out_path.write_bytes(b"".join(out))
print("  sileo.deb now contains the patched Sileo executable")
PY

echo "Signing app"
# Only the new executable is signed here. The Ed-dyn runtime libraries and the
# Sileo helper keep their original signatures and bytes.
"${LDID_BIN}" -S"${SRC_DIR}/SileoInstaller.entitlements" "${APP}/SileoInstaller"

echo "Packaging IPA"
cd "${BUILD_DIR}"
zip -qry "${IPA}" Payload

echo "IPA created: ${IPA}"
unzip -l "${IPA}" | grep -E "SileoInstaller.app/(SileoInstaller|libjailbreak.dylib|sileo.deb|giveMeRoot-sileo-fixed.bin|Info.plist)$" || true

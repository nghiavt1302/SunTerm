#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET="aarch64-apple-darwin"
APP_NAME="SunTerm"
BIN_NAME="sunterm"
DIST_DIR="${ROOT_DIR}/dist"
APP_BUNDLE="${DIST_DIR}/${APP_NAME}.app"
DMG_PATH="${DIST_DIR}/${APP_NAME}-arm64.dmg"
ZIP_PATH="${DIST_DIR}/${APP_NAME}-arm64.zip"
CHECKSUMS_PATH="${DIST_DIR}/SHA256SUMS.txt"
DMG_STAGING="${DIST_DIR}/dmg-staging"

VERSION="$(sed -n '/^\[workspace\.package\]/,/^\[/{s/^version *= *"\([^"]*\)".*/\1/p;}' "${ROOT_DIR}/Cargo.toml" | head -n1)"
if [[ -z "${VERSION}" ]]; then
    echo "error: could not read version from Cargo.toml" >&2
    exit 1
fi

echo "==> Building ${APP_NAME} v${VERSION} release binary for ${TARGET}..."
cargo build --release --target "${TARGET}" --bin "${BIN_NAME}"

BIN_PATH="${ROOT_DIR}/target/${TARGET}/release/${BIN_NAME}"
if [[ ! -f "${BIN_PATH}" ]]; then
    echo "error: expected binary not found at ${BIN_PATH}" >&2
    exit 1
fi

echo "==> Assembling ${APP_BUNDLE}..."
rm -rf "${APP_BUNDLE}" "${DMG_PATH}" "${ZIP_PATH}" "${CHECKSUMS_PATH}" "${DMG_STAGING}"
mkdir -p "${APP_BUNDLE}/Contents/MacOS" "${APP_BUNDLE}/Contents/Resources"

cp "${BIN_PATH}" "${APP_BUNDLE}/Contents/MacOS/${BIN_NAME}"
chmod +x "${APP_BUNDLE}/Contents/MacOS/${BIN_NAME}"
cp "${ROOT_DIR}/assets/Info.plist" "${APP_BUNDLE}/Contents/Info.plist"
/usr/libexec/PlistBuddy -c "Set :CFBundleShortVersionString ${VERSION}" "${APP_BUNDLE}/Contents/Info.plist"
printf 'APPL????' > "${APP_BUNDLE}/Contents/PkgInfo"

if [[ -f "${ROOT_DIR}/assets/SunTerm.icns" ]]; then
    cp "${ROOT_DIR}/assets/SunTerm.icns" "${APP_BUNDLE}/Contents/Resources/SunTerm.icns"
fi

echo "==> Applying ad-hoc codesign..."
codesign --force --deep --sign - \
    --entitlements "${ROOT_DIR}/assets/Entitlements.plist" \
    "${APP_BUNDLE}"
codesign --verify --verbose=2 "${APP_BUNDLE}"

echo "==> Packaging ${ZIP_PATH}..."
ditto -c -k --keepParent "${APP_BUNDLE}" "${ZIP_PATH}"

echo "==> Packaging ${DMG_PATH}..."
mkdir -p "${DMG_STAGING}"
cp -R "${APP_BUNDLE}" "${DMG_STAGING}/"
ln -s /Applications "${DMG_STAGING}/Applications"

hdiutil create \
    -volname "${APP_NAME}" \
    -srcfolder "${DMG_STAGING}" \
    -ov \
    -format UDZO \
    "${DMG_PATH}"

rm -rf "${DMG_STAGING}"

echo "==> Generating ${CHECKSUMS_PATH}..."
(cd "${DIST_DIR}" && shasum -a 256 "${APP_NAME}-arm64.zip" "${APP_NAME}-arm64.dmg" > SHA256SUMS.txt)

echo "==> Done:"
echo "    Version: ${VERSION}"
echo "    App:     ${APP_BUNDLE}"
echo "    ZIP:     ${ZIP_PATH}"
echo "    DMG:     ${DMG_PATH}"
echo "    Sums:    ${CHECKSUMS_PATH}"

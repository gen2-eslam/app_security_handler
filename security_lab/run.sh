#!/bin/bash
# Builds the two lab apps, runs scenarios.json on one test device, and compares.
#
#   security_lab/run.sh <serial>          everything
#   security_lab/run.sh <serial> build    only builds
#   security_lab/run.sh <serial> test     only installs, tests and uninstalls
#
# It only starts, stops, installs and uninstalls the two apps of this lab, and changes no
# setting. Use it on an emulator or on a device that is only for tests.
set -euo pipefail

serial=${1:?Name the test device, as in: adb devices}
part=${2:-all}
lab=$(cd "$(dirname "$0")" && pwd)
app="$lab/protected_app"
protected_apk="$app/build/app/outputs/apk/release/app-release.apk"
companion_apk="$app/build/companion/outputs/apk/release/companion-release.apk"

if [[ $part != test ]]; then
  case $(adb -s "$serial" shell getprop ro.product.cpu.abi) in
    arm64*) platform=android-arm64 ;;
    x86_64*) platform=android-x64 ;;
    *) platform=android-arm ;;
  esac
  cd "$app"
  flutter pub get
  # Writes local.properties and the Gradle wrapper.
  flutter build apk --release --config-only
  cd android
  # LAB_GRADLE_ARGS=--offline uses only what is already on this computer.
  # shellcheck disable=SC2086
  ./gradlew ${LAB_GRADLE_ARGS:-} -Ptarget-platform="$platform" \
    :app:assembleRelease :companion:assembleRelease
fi

if [[ $part != build ]]; then
  cleanup() {
    for package in com.appsecurity.lab.protected com.appsecurity.lab.companion; do
      adb -s "$serial" uninstall "$package" >/dev/null 2>&1 || true
    done
    if adb -s "$serial" shell pm list packages com.appsecurity.lab | grep -q .; then
      echo "A lab app is still installed on $serial." >&2
    fi
  }
  trap cleanup EXIT
  adb -s "$serial" install -r "$protected_apk"
  adb -s "$serial" install -r "$companion_apk"
  dart run "$lab/run.dart" "$serial"
fi

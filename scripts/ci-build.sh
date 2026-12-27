#!/usr/bin/env bash
# Build the custom Telegram test APK on GitHub Actions.
# Every stage tees to a *.log file in the workspace root so the workflow's
# failure step can post the tails as a repo issue.
set -o pipefail

run_stage() {
  local log="$1"; shift
  echo "=== $log ==="
  "$@" 2>&1 | tee "$log"
}

stage_clone() {
  sudo rm -rf /usr/share/dotnet /usr/local/lib/android/sdk/ndk /opt/ghc /usr/local/share/boost || true
  df -h
  git clone --recursive --shallow-submodules https://github.com/DrKLO/Telegram.git Telegram
  cd Telegram
  git checkout 4a0740dc2a41e53bbb563eee9dafdcf3999bb8d7
  git submodule update --init --recursive --depth=1
}

stage_patch() {
  python3 apply-test-patch.py Telegram
}

stage_sdk() {
  yes | "$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager" --licenses > /dev/null || true
  "$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager" \
    "platforms;android-36" "build-tools;36.0.0" \
    "ndk;27.2.12479018" "cmake;3.22.1"
}

stage_build() {
  cd Telegram
  ./gradlew --no-daemon :TMessagesProj_AppStandalone:assembleAfatStandalone --stacktrace
}

stage_collect() {
  local apk
  apk="$(find Telegram/TMessagesProj_AppStandalone/build/outputs/apk -name '*.apk' | head -n 1)"
  if [ -z "$apk" ]; then
    echo "No APK found in build outputs"
    find Telegram/TMessagesProj_AppStandalone/build/outputs -type f | head -n 50
    return 1
  fi
  cp "$apk" telegram-unsigned.apk
  local bt="$ANDROID_HOME/build-tools/36.0.0"
  # Re-sign with our fixed key using v2+v3 schemes; the upstream standalone
  # signing is v1-only, which modern Android refuses to install.
  base64 -d signing/hamgap-signing.p12.b64 > /tmp/hamgap-signing.p12
  "$bt/zipalign" -f -p 4 telegram-unsigned.apk telegram-aligned.apk
  "$bt/apksigner" sign --ks /tmp/hamgap-signing.p12 \
    --ks-key-alias hamgap \
    --ks-pass pass:hamgap-signing-2026 \
    --key-pass pass:hamgap-signing-2026 \
    --v1-signing-enabled false \
    --v2-signing-enabled true \
    --v3-signing-enabled true \
    --out telegram-test.apk telegram-aligned.apk
  rm -f telegram-unsigned.apk telegram-aligned.apk /tmp/hamgap-signing.p12
  ls -l telegram-test.apk
  sha256sum telegram-test.apk
  unzip -l telegram-test.apk | grep -E 'lib/[^/]+/' | awk '{print $4}' | cut -d/ -f2 | sort -u || true
  "$bt/zipalign" -c -p 4 telegram-test.apk && echo "zipalign check OK"
  "$bt/apksigner" verify --verbose --print-certs telegram-test.apk | head -n 12
  if [ -x "$bt/aapt2" ]; then
    "$bt/aapt2" dump badging telegram-test.apk | head -n 5 || true
  fi
}

# The workflow job is cancelled at 180 minutes, and a cancelled job runs
# neither the success nor the failure report step -- which is how a build
# can vanish with no APK and no report. Bound every stage so this script
# always exits (success or failure) well before that cap, guaranteeing a
# report issue either way.
BUILD_START=$SECONDS
export -f stage_clone stage_patch stage_sdk stage_build stage_collect
run_stage_timed() {
  local log="$1" limit="$2" fn="$3"
  echo "=== $log (limit ${limit}s, elapsed $((SECONDS-BUILD_START))s) ==="
  timeout --signal=TERM --kill-after=30s "${limit}s" bash -c "$fn" > "$log" 2>&1
  local rc=$?
  tail -n 20 "$log" || true
  if [ $rc -ne 0 ]; then
    echo "STAGE_FAILED: $fn rc=$rc after $((SECONDS-BUILD_START))s" >> "$log"
  fi
  return $rc
}
run_stage_timed clone.log 1500 stage_clone || exit 1
run_stage_timed patch.log 300 stage_patch || exit 1
run_stage_timed sdk.log 1500 stage_sdk || exit 1
run_stage_timed build.log 8400 stage_build || exit 1
run_stage_timed collect.log 900 stage_collect || exit 1
echo "ELAPSED_BEFORE_SMOKE: $((SECONDS-BUILD_START))s"
echo "BUILD_OK"
stage_smoke() {
  # First-launch smoke test on an emulator: install the exact APK, launch
  # it, and dump logcat so a crash on open is diagnosable from the issue.
  # Non-fatal: a smoke failure must not block publishing the APK.
  local sdk="$ANDROID_HOME"
  sudo chmod 666 /dev/kvm 2>/dev/null || true
  ls -l /dev/kvm 2>/dev/null || echo "no kvm device"
  rm -rf Telegram/TMessagesProj/build Telegram/TMessagesProj_AppStandalone/build \
    Telegram/.gradle ~/.gradle/caches || true
  df -h | head -3
  yes | "$sdk/cmdline-tools/latest/bin/sdkmanager" --licenses > /dev/null || true
  "$sdk/cmdline-tools/latest/bin/sdkmanager" "emulator" "platform-tools" \
    "system-images;android-34;google_apis;x86_64" || return 0
  export ANDROID_AVD_HOME="$HOME/.android/avd"
  mkdir -p "$ANDROID_AVD_HOME"
  echo no | "$sdk/cmdline-tools/latest/bin/avdmanager" create avd -n hamgap \
    -k "system-images;android-34;google_apis;x86_64" -d pixel_6 --force || true
  "$sdk/cmdline-tools/latest/bin/avdmanager" list avd || true
  ls -la "$ANDROID_AVD_HOME" || true
  if [ ! -f "$ANDROID_AVD_HOME/hamgap.ini" ]; then
    echo "SMOKE_STATUS: SKIPPED_AVD_NOT_CREATED"
    return 0
  fi
  # Detach the emulator's stdout/stderr from this script's output: a
  # background child inheriting the pipe keeps it open after the smoke
  # stage ends or is timed out, so the job hangs until the workflow
  # timeout cancels it and neither the APK nor a report is published.
  "$sdk/emulator/emulator" -avd hamgap -no-window -no-audio -no-boot-anim \
    -gpu swiftshader_indirect -no-snapshot > emulator.log 2>&1 < /dev/null &
  local emu_pid=$!
  # Every adb step is time-bounded: an unbounded wait here can hang the
  # whole job until the workflow timeout cancels it, so the finished APK
  # is never published and no report issue is created.
  if ! timeout 180s "$sdk/platform-tools/adb" wait-for-device; then
    echo "SMOKE_STATUS: SKIPPED_NO_DEVICE"
    kill $emu_pid 2>/dev/null || true
    return 0
  fi
  local booted=""
  for i in $(seq 1 36); do
    if [ "$(timeout 15s "$sdk/platform-tools/adb" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = "1" ]; then
      booted=1
      break
    fi
    kill -0 $emu_pid 2>/dev/null || break
    sleep 10
  done
  if [ -z "$booted" ]; then
    echo "SMOKE_STATUS: SKIPPED_NOT_BOOTED"
    kill $emu_pid 2>/dev/null || true
    return 0
  fi
  timeout 240s "$sdk/platform-tools/adb" install -r telegram-test.apk || true
  timeout 30s "$sdk/platform-tools/adb" logcat -c || true
  timeout 30s "$sdk/platform-tools/adb" shell am start -n ir.hamgap.messenger/org.telegram.ui.LaunchActivity || true
  sleep 25
  echo "=== pidof ==="
  if timeout 30s "$sdk/platform-tools/adb" shell pidof ir.hamgap.messenger; then
    echo "SMOKE_STATUS: RUNNING"
  else
    echo "SMOKE_STATUS: NOT_RUNNING"
  fi
  echo "=== logcat (crash-relevant) ==="
  timeout 60s "$sdk/platform-tools/adb" logcat -d | grep -iE "AndroidRuntime|FATAL|ir.hamgap|tgnet|libc" | tail -n 120 || true
  kill $emu_pid 2>/dev/null || true
}

# Hard cap on the whole smoke stage (20 minutes) so it can never block
# publishing the APK or the success report again. Write to a file instead
# of piping through tee: any background child (emulator/qemu/adb server)
# that inherits the pipe would keep tee waiting for EOF long after the
# timeout fires, hanging the job until it is cancelled with no report.
export -f stage_smoke
# Only run the smoke test if it fits before minute 165 of the 180-minute
# job cap; publishing the APK and the report matter more than the test.
ELAPSED=$((SECONDS-BUILD_START))
SMOKE_BUDGET=$((9900-ELAPSED))
if [ "$SMOKE_BUDGET" -gt 1200 ]; then SMOKE_BUDGET=1200; fi
if [ "$SMOKE_BUDGET" -lt 300 ]; then
  echo "SMOKE_STATUS: SKIPPED_TIME_BUDGET elapsed=${ELAPSED}s" > smoke.log
else
  timeout --signal=TERM --kill-after=30s "${SMOKE_BUDGET}s" bash -c stage_smoke > smoke.log 2>&1 || true
fi
cat smoke.log >> collect.log || true
echo "=== emulator.log tail ===" >> collect.log
tail -n 60 emulator.log >> collect.log 2>/dev/null || true
pkill -f 'emulator.*-avd hamgap' 2>/dev/null || true
timeout 15s "$ANDROID_HOME/platform-tools/adb" kill-server 2>/dev/null || true
echo "SMOKE_DONE"


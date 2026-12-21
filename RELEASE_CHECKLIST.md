# Release Checklist

## Signing key

- Debug builds use the Android debug key.
- Release builds use `keystore/apkpatcher.p12` (bundled copy also lives at
  `app/src/main/assets/apkpatcher.p12` for runtime patching).
- Default keystore values in `app/build.gradle.kts`:
  - store file: `../keystore/apkpatcher.p12`
  - store password: `apkpatcher123`
  - key alias: `apkpatcher`
  - key password: `apkpatcher123`
- Override for a private production key with environment variables before
  running Gradle / CI:
  - `RELEASE_STORE_FILE`
  - `RELEASE_STORE_PASSWORD`
  - `RELEASE_KEY_ALIAS`
  - `RELEASE_KEY_PASSWORD`
- Never publish a store release signed with the bundled test key. Updates only
  install over each other when every release uses the **same** keystore.

## Versioning

- `VERSION_CODE` and `VERSION_NAME` env vars override defaults in
  `app/build.gradle.kts`.
- CI uses `VERSION_CODE=${{ github.run_number }}` and
  `VERSION_NAME=1.1.${{ github.run_number }}`.
- Every pushed release commit must bump version code monotonically.

## Build + verify (CI: `.github/workflows/build.yml`)

1. `gradle testDebugUnitTest` runs the pure-JVM unit tests (Hermes parser
   regression tests over synthetic HBC fixtures).
2. `./gradlew assembleDebug` produces the debug APK artifact.
3. `./gradlew assembleRelease` produces the signed release APK.
4. CI verifies with `apksigner verify --verbose` and prints SHA-256.
5. Artifacts: `ApkPatcher-Debug` and `ApkPatcher-Release` (30-day retention).

Local equivalent (CI uses Gradle 8.6; use `gradlew` if your checkout has the wrapper):

```bash
gradle assembleDebug assembleRelease
apksigner verify --verbose app/build/outputs/apk/release/app-release.apk
sha256sum app/build/outputs/apk/release/app-release.apk
```

## Manual smoke test before tagging

- [ ] Scan a native Android APK: app info card, findings, search/filter,
      root gate highlighted.
- [ ] Plan preview and AUTO-PATCH & SIGN: patched APK installs and launches after
      uninstalling the original (signature differs).
- [ ] Patch report shows applied, skipped and verification lines.
- [ ] Split bundle (`.apks` / `.xapk`) picker, patch, and split install.
- [ ] Anti-tamper card appears; HIGH risk shows the "PATCH ANYWAY" dialog.
- [ ] React Native / Cordova plain-JS gate: asset findings appear; safe rewrites
      are applied or marked manual-only with steps.
- [ ] Hermes bytecode findings stay manual with version-specific HASM steps;
      evidence shows HBC version, layout, string id/kind and candidate
      functions (32-bit operand scan — verify in disassembly).
- [ ] PairIP-protected APK: `PAIRIP LICENSE` and `PAIRIP NATIVE` findings appear;
      patched output redirects the PairIP manifest wrapper to the app-owned
      Application class, rewrites inline native termination syscalls to
      `getpid` where matched, preserves source ZIP CRC-32 header fields, and
      verifies as v2-only signed.
- [ ] Unreal Engine app: `UNREAL PAK` findings and workflow card with
      FModel/UnrealPak steps; pak signing caveat understood.
- [ ] History: save, reopen, delete, clear, and rescan from saved URI (↻).
- [ ] Settings persist: auto-select default, save history toggle.
- [ ] Permission flow: "Install unknown apps" screen opens when required.
- [ ] Reset / NEW during an active scan does not leave the spinner stuck.
- [ ] App still installs and runs on a clean device without crashes.

## Regression fixtures (synthetic APKs, no SDK needed)

`regression/make_regression_apks.py` builds tiny zip-based APKs carrying a
synthetic `assets/index.android.bundle`:

```bash
python3 regression/make_regression_apks.py regression-apks
```

Expected on device:

- `regression-hermes-v94.apk` — `HERMES BYTECODE` findings for `isPremium`
  (string #0) and `isVip` (string #3); candidate functions list the fixture
  functions embedding the 32-bit string-id operand, ranked by hit count.
- `regression-hermes-v99.apk` — same idea on the 12-byte-header layout,
  including a UTF-16 string and an identifier-kind gate string.
- `regression-hermes-delta.apk` — inverted (delta) magic: header is readable
  but the string table is not parsed, so the finding comes from the raw
  Hermes fallback and is marked manual-only.
- `regression-plain-js.apk` — plain-JS bundle + `assets/www/app.js` produce
  auto-patchable JS findings (no Hermes badge).

Re-run the generator after any change to `HermesBytecode`/`AssetGateScanner`
layout assumptions and re-scan the fixtures before tagging.

## Known limitations

- Hermes bytecode gates are not auto-patched.
- Hermes candidate functions come from a 32-bit operand byte scan; 16-bit
  operand references are not detected and coincidental matches are possible —
  always confirm in HASM before patching.
- Server-side entitlement checks can re-lock features after syncing.
- PairIP native patching is best-effort: it rewrites inline termination syscall
  numbers in `libpairipcore.so` (AArch64, ARM/Thumb, x86-64) and redirects the
  known manifest shell when it extends an app-owned Application class. It does
  not decrypt PairIP VM bytecode, rewrite `JNI_OnLoad`/`RegisterNatives`, or
  bypass server-side license decisions, and an unsupported/dynamic syscall
  dispatch still needs manual Ghidra/IDA analysis.
- Keeping original ZIP CRC-32 fields for modified PairIP entries means published
  entries intentionally no longer match their CRC; output is therefore signed
  with APK Signature Scheme v2 only (no v1 JAR signature) and verified via raw
  STORED reads. Some third-party ZIP tools may warn about the CRC mismatch.
- Split installs require the user to confirm the system installer session.

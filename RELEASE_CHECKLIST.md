# Release Checklist

## Signing key (the ApkPatcher app itself)

There is no keystore committed to this repo (`.gitignore` excludes
`*.p12`/`*.jks`/`*.keystore`) and no bundled test key.

- Debug builds use the Android debug key.
- Release signing is configured in `app/build.gradle.kts` from environment
  variables, with local fallbacks:
  - `RELEASE_STORE_FILE` — PKCS12 path (relative paths resolve against the
    root project); fallback `build/ci-release.p12` (gitignored via `build/`)
  - `RELEASE_STORE_PASSWORD` — fallback `ci-temporary-password`
  - `RELEASE_KEY_ALIAS` — fallback `apkpatcher-ci`
  - `RELEASE_KEY_PASSWORD` — fallback: value of `RELEASE_STORE_PASSWORD`
- CI (`.github/workflows/build.yml`) supplies these from secrets
  (`RELEASE_KEYSTORE_BASE64` plus the three variables above). When the
  secrets are absent it generates a **temporary** key in `$RUNNER_TEMP` and
  warns: that APK cannot be updated over a previously signed release.
- Never publish a release signed with a temporary/fallback key. Updates only
  install over each other when every release uses the **same** keystore.

## Signing patched output APKs (runtime, on-device)

Separately from the app's own release key, patched target APKs are signed on
the device by `DeviceApkSigner` with a persistent, non-exportable Android
Keystore key (alias `com.apkpatcher.device.apk-signing.v1`). It survives
ApkPatcher updates but is lost if the app is uninstalled or its data cleared,
so patched APKs re-signed after that will not install as updates over earlier
patched outputs.

## Versioning

- `VERSION_CODE` and `VERSION_NAME` env vars override defaults in
  `app/build.gradle.kts` (fallback versionCode `2`, versionName `1.1`).
- CI uses `VERSION_CODE=${{ github.run_number }}` and
  `VERSION_NAME=1.1.${{ github.run_number }}`.
- Every pushed release commit must bump version code monotonically.

## Build + verify (CI: `.github/workflows/build.yml`)

1. CI is manual (`workflow_dispatch` only — pushing does not trigger it).
   Run **Build Android CI** from the Actions tab.
2. JDK 17 (temurin) and Gradle 8.11.1 via the wrapper
   (`./gradlew`; `gradle/actions/setup-gradle` caches it without pinning).
3. One invocation: `./gradlew lintDebug lintRelease testDebugUnitTest
   assembleDebug assembleRelease --stacktrace` (lint aborts on errors and
   treats warnings as errors in both debug and release). The unit tests are
   pure-JVM (dex patcher hardening,
   Hermes/JS/DotNet/PairIP parsers over synthetic fixtures, manifest
   renamer including styled string pools, container import).
4. The signing-key step (above) exports `RELEASE_*` into `$GITHUB_ENV`
   before the build.
5. CI verifies with `apksigner verify --verbose --print-certs` and writes
   `app-release.apk.sha256`.
6. Artifacts: `ApkPatcher-Debug` (14-day retention) and
   `ApkPatcher-Release` (30-day retention, APK + SHA-256 file).

Local equivalent (needs JDK 17 and Android SDK platform 35):

```bash
./gradlew lintDebug lintRelease testDebugUnitTest assembleDebug assembleRelease
apksigner verify --verbose --print-certs app/build/outputs/apk/release/app-release.apk
sha256sum app/build/outputs/apk/release/app-release.apk
```

Local release signing: place a PKCS12 at `build/ci-release.p12` (with the
fallback alias/passwords above) or set the `RELEASE_*` env vars —
`assembleRelease` fails signing if the store file does not exist.

Note: release builds currently run with `isMinifyEnabled = false`, so
`app/proguard-rules.pro` is inert today; it already contains the keep rules
dexlib2, Gson, its history model classes, and the Room entity will need if
shrinking is ever enabled.

## Manual smoke test before tagging

- [ ] Scan a native Android APK: app info card, findings, search/filter,
      root gate highlighted.
- [ ] Plan preview and AUTO-PATCH & SIGN: patched APK installs and launches after
      uninstalling the original (signature differs).
- [ ] Patch report shows applied, skipped and verification lines.
- [ ] Split bundle (`.apks` / `.xapk`) picker, patch, and split install.
- [ ] Split bundle with a gate in a dynamic-feature split: the finding is
      patched in that split (report shows it under the split name), not
      skipped against the base APK.
- [ ] Anti-tamper card appears; HIGH risk shows the "PATCH ANYWAY" dialog.
- [ ] React Native / Cordova plain-JS gate: asset findings appear; safe rewrites
      are applied or marked manual-only with steps.
- [ ] Hermes bytecode gate with a walker-verified LoadConstFalse plan is
      auto-patchable (flip/body-replace) and the patched bundle re-verifies;
      evidence shows HBC version, layout, string id/kind, candidate functions
      (32-bit operand scan — verify in disassembly) and a nearby caller-site
      proximity hint when the direct xref function itself has no safe plan.
- [ ] Hermes bytecode gate without a safe plan stays manual with
      version-specific HASM steps.
- [ ] PairIP-protected APK: `PAIRIP LICENSE` and `PAIRIP NATIVE` findings appear;
      patched output redirects the PairIP manifest wrapper to the app-owned
      Application class, rewrites inline native termination syscalls to
      `getpid` where matched, preserves source ZIP CRC-32 header fields, and
      verifies as v2-only signed.
- [ ] Unreal Engine app: `UNREAL PAK` findings and workflow card with
      FModel/UnrealPak steps; pak signing caveat understood.
- [ ] History: save, reopen, delete, clear, and rescan from saved URI (↻).
- [ ] Settings persist: auto-select default, save history toggle, theme
      mode/style choices.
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

- Hermes auto-patching only rewrites a walker-verified pure getter body
  (`LoadConstFalse`/`Move`/`Ret`) or one LoadConstFalse site. When a gate
  string's direct xref function has no safe plan (e.g. an accessor that calls
  a helper), AUTO-PATCH falls back to the nearest function-table neighbour
  with a verified LoadConstFalse plan (caller-site proximity heuristic) —
  table proximity is only a hint, so confirm in HASM if it picks the wrong
  gate. Other functions stay manual.
- Hermes candidate functions come from a 32-bit operand byte scan; 16-bit
  operand references are surfaced as weaker hints in steps/evidence, and
  coincidental matches are possible — always confirm in HASM before patching.
- Server-side entitlement checks can re-lock features after syncing.
- PairIP native patching is best-effort: it rewrites inline termination syscall
  numbers in `libpairipcore.so` (AArch64, ARM/Thumb, x86-64, x86-32 `int 0x80`) and redirects the
  known manifest shell when it extends an app-owned Application class. It does
  not decrypt PairIP VM bytecode, rewrite `JNI_OnLoad`/`RegisterNatives`, or
  bypass server-side license decisions, and an unsupported/dynamic syscall
  dispatch still needs manual Ghidra/IDA analysis. PairIP VM-encryption
  key-import builds (`com.pairip.vmencryption.*`, AES-GCM bytecode encrypted
  behind a Play/Keystore gate) deliberately keep `StartupLauncher`,
  `InitContextProvider` and the manifest untouched so the app can load; the
  advisory finding explains why that gate cannot be bypassed locally.
- Keeping original ZIP CRC-32 fields for modified PairIP entries means published
  entries intentionally no longer match their CRC; output is therefore signed
  with APK Signature Scheme v2 only (no v1 JAR signature) and verified via raw
  STORED reads. Some third-party ZIP tools may warn about the CRC mismatch.
- Split installs require the user to confirm the system installer session.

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
the device by `DeviceApkSigner`. Three identities, in priority order:

- **Imported keystore** (Settings, unlock with password): the PKCS12 bytes
  live in `filesDir/keystores/imported.p12.wrapped`, wrapped with an
  Android-Keystore AES-256-GCM key (`KeystoreVault`), so unlocking needs
  both this device and the keystore password. Older plaintext
  `imported.p12` files migrate to the wrapped form on first unlock.
- **Portable key** (Settings, "Create & use portable signing key"): a
  software RSA-2048 identity generated on-device (self-signed cert built
  in pure DER, no BouncyCastle), stored wrapped like an import. Unlike the
  device key it is exportable, so it survives reinstalls.
- **Built-in device key** (default): persistent, non-exportable Android
  Keystore key (alias `com.apkpatcher.device.apk-signing.v1`). It survives
  ApkPatcher updates but is lost on uninstall or data clear, and — being
  non-exportable by platform design — can never be backed up that way.

Signing with a different identity than the one that signed an already
installed patched copy fails as an update; uninstall first (the installer
pre-check now says so with the certificate comparison). "Export unlocked
key" re-encrypts the active imported/portable key under a new password for
backup and re-import on any install.

## Versioning

- `VERSION_CODE` and `VERSION_NAME` env vars override defaults in
  `app/build.gradle.kts` (fallback versionCode `2`, versionName `1.1`).
- CI uses `VERSION_CODE=${{ github.run_number }}` and
  `VERSION_NAME=1.1.${{ github.run_number }}`.
- Every pushed release commit must bump version code monotonically.

## Build + verify (CI: `.github/workflows/build.yml`)

1. CI is manual (`workflow_dispatch` only — pushing does not trigger it).
   Run **Android CI** from the Actions tab.
2. Two parallel jobs (JDK 17 temurin; `gradle/actions/setup-gradle` owns
   the Gradle cache): **Lint** runs `./gradlew lintDebug lintRelease
   --stacktrace`; **Build** runs `./gradlew testDebugUnitTest
   assembleDebug assembleRelease --stacktrace`. Lint aborts on errors and
   treats warnings as errors in both variants, and Kotlin compiles with
   `allWarningsAsErrors` — an unused import fails the build. The unit
   tests are pure-JVM (dex patcher hardening, Hermes/JS/DotNet/PairIP
   parsers over synthetic fixtures, manifest renamer including styled
   string pools, container import).
3. The debug and release KSP tasks are serialized in
   `app/build.gradle.kts` (`kspReleaseKotlin` depends on
   `kspDebugKotlin`): both Room processors share `room.schemaLocation`,
   and running them in parallel corrupts `app/schemas/5.json` mid-read
   (KSP `JsonDecodingException` EOF). The exported schema is committed;
   on any entity change, bump the database version, add an explicit
   migration, and commit the regenerated schema. Destructive fallback
   applies on downgrade only — upgrades never wipe history.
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
dexlib2, the kotlinx.serialization model classes, and the Room entity will
need if shrinking is ever enabled.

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
      Application class (where applicable), rewrites inline native termination
      syscalls to `getpid` where matched, and verifies cleanly after repack
      and re-signing. A PairIP patch over strong signature/integrity risks
      asks for explicit confirmation before stripping manifest components.
- [ ] Unreal Engine app: `UNREAL PAK` findings and workflow card with
      FModel/UnrealPak steps; pak signing caveat understood.
- [ ] History: save, reopen, delete, clear, and rescan from saved URI (↻).
- [ ] Settings persist: auto-select default, save history toggle, theme
      mode/style choices, keystore label, update-check opt-in (off by
      default; no network call on launch until enabled).
- [ ] Signing identity still installs as an update: device key across app
      updates; imported/portable key after export, reinstall, and re-import
      (Settings shows the SHA-256 fingerprint to compare).
- [ ] Permission flow: "Install unknown apps" screen opens when required.
- [ ] Reset / NEW during an active scan does not leave the spinner stuck.
- [ ] App still installs and runs on a clean device without crashes.

## Regression fixtures (synthetic, built in-code)

Synthetic fixtures are built in-code by the unit tests — no SDK or generator
scripts needed: `HermesBytecodeTest` builds HBC files byte-for-byte in temp
files (v94 16-byte headers, v99 12-byte headers + UTF-16 string, delta magic,
plain-JS bundle), and the .NET fixture is committed at
`app/src/test/resources/dotnet/gate-assembly.dll`.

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
- The repacker writes real CRC-32 values for rewritten entries (STORED dex
  entries carry the computed CRC of the new bytes), sets the UTF-8 filename
  flag for non-ASCII names, preserves unmodified entries' DOS timestamps,
  and rejects archives over 65,535 entries instead of truncating the
  count (no Zip64).
- Split installs require the user to confirm the system installer session.
- `allowBackup=false` plus full backup/D2D exclusions in
  `data_extraction_rules.xml`: nothing (history, settings, keystore) is
  backed up or transferred between devices. The imported keystore file is
  wrapped by a device-bound Keystore key, so the .p12 backup is the only
  portable copy of that identity.
- The saved session snapshot carries an analyzer version: findings from an
  older analyzer build are discarded on restore rather than patched by a
  newer patcher (bump `SESSION_ANALYZER_VERSION` when analyzer semantics
  change incompatibly).

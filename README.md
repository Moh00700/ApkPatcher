# ApkPatcher

ApkPatcher is an on-device Android app that scans an APK, split-APK bundle
(`.apks`, `.xapk`) for premium, VIP, subscription and paywall gates, then
patches the gates on a copy you own, re-signs it and checks the result.

Use it only on apps that you own or that you are allowed to modify.

## What it does

- **Dex analysis.** Finds entitlement gates by evidence: strong names
  (`isPremium`, `isVip`, …), premium string literals, Play Billing and purchase
  SDK touch points, SharedPreferences / Remote Config gates, reactive holders
  (StateFlow, LiveData, Rx), sealed tiers, suspicious structural getters and
  caller-side SDK gates.
- **Auto-patch.** Rewrites the selected gates (return true, caller-side true,
  enum/sealed-tier spoof, prefs or JSON default flip, branch flip, ad helper
  off, …) with `dexlib2`, repacks, keeps STORED entries intact, signs with the
  device key or an imported PKCS12 key and verifies the signature.
- **Asset and engine support.**
  - React Native: plain JS bundles are auto-patched; Hermes bytecode gates are
    found and rewritten for common `GetById` + `LoadConstFalse` patterns.
  - Lua: plain `.lua` gates are auto-patched; `.luac` / LuaJIT bytecode is
    reported with manual steps.
  - Flutter: debug `kernel_blob.bin`, release `libapp.so` strings, workflow
    hints (blutter, Frida).
  - Unity IL2CPP metadata, Unity Mono / Xamarin .NET DLLs (simple boolean gate
    methods are auto-patched), Godot PCK, Unreal `.pak` / IoStore.
  - Cordova / Ionic web assets.
- **Protection checks.** Detects signature, integrity and packer checks and
  shows them before patching. After patching, the report warns about detected
  signature checks, confirms the APK signature and checks zip alignment.
- **Workflow.** History with search and filters, patch presets and groups,
  batch selection, custom RVA patches, manual steps with one-tap copy, Frida
  hook generation, text / JSON patch report export, share and export of the
  patched APK, engine workflow cards with copyable commands and steps.
- **UI.** Material 3 Compose UI with 12 themes (including Nord and Aurora),
  dark / light / system style, adaptive bottom bar or side rail, accessible
  controls and result cards with a confidence chip and a short "why" line.

## Requirements

- JDK 17
- Android SDK with platform 35 and build-tools 35.0.0
- `minSdk` 26, `targetSdk` 35

## Build and test

```sh
./gradlew assembleDebug          # debug APK
./gradlew testDebugUnitTest      # unit and Robolectric tests
./gradlew lintDebug lintRelease  # Android lint (warnings are errors)
```

The release build needs signing variables. See
[RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md) and `.github/workflows/build.yml`.
CI runs lint, unit tests, debug build and signed release build.

## Project layout

```
app/src/main/java/com/apkpatcher/
  analyzer/   gate analyzers, engine scanners, asset/.NET/native patchers
  patcher/    ApkPatcher, manifest renamer, device APK signer
  data/       Room scan history
  ui/         Compose screens, theme, dialogs, widgets
  util/       APK container, file utilities
app/src/test/ unit tests and synthetic fixtures
regression/   scripts that build the test fixtures
```

## Tests

`app/src/test` contains pure-JVM and Robolectric tests. Synthetic APKs are
built in the tests, one per engine: Android dex (direct and caller-side
gates), bundle / split APKs, React Native JS and Hermes, Lua, Unity IL2CPP,
Unity Mono, Flutter, Xamarin, Godot, Unreal and Cordova. The committed .NET
fixture is `app/src/test/resources/dotnet/gate-assembly.dll` (built with
`regression/make_dotnet_fixture.py`).

## Limitations

- Patched APKs use a new signature. Uninstall the original app before you
  install the patched copy.
- Server-side checks can re-verify purchases after a local patch.
- Engine auto-patch covers common patterns only. Complex native, engine and
  obfuscated gates keep manual steps.
- Encrypted or signed game packs (Unity, Unreal, Godot) can reject modified
  data.
- Lua and Hermes patching is tested on synthetic fixtures, not on real store
  apps.

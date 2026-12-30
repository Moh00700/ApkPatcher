Dr. Unslopovich's diagnosis — after treatment
Verdict: The Settings screen still wears the tile, but every row now speaks the same accent, and the particle layer finally knows when to sit still.
Stack: Native Android, Jetpack Compose (Material 3), single-activity; phone layout with a navigation rail at ≥600dp widths.
Reviewed: Code only (no running app available in this environment; before/after screenshots could not be captured), first-run path Start → Scan → Patch plus Settings appearance.
Score: 18/24 Outpatient  Task path 3 · Truth 4 · Native fit ~3 · States ~3 · Access ~2 · Specificity 3
Performance: Not profiled. Static leads addressed in code (settings/start virtualization, particle focus gating); still unmeasured on a device.

Changed by screen
- Settings (AppDialogs.kt): root scroll Column is now a LazyColumn with one item per section, so off-screen sections no longer compose on open; password-field and dialog states hoisted above the list so scrolling cannot lose them. All row accents unified to scheme.primary (17 assignments). Dynamic color row sparkles → new PaletteIcon; battery-aware particles sparkles → new BatteryIcon (sparkles kept for the ambient effect row, where it means something). Clear-cache now confirms first, matching clear-history.
- Start (StartTab.kt): root scroll Column is now a LazyColumn with one item per card (import, loaded app, update card, alerts, batch queue, capabilities), so the batch queue no longer composes every row up front.
- Everywhere (UiIcons.kt): ambient particles no longer read the infinite-transition phase while the window is unfocused, stopping per-frame invalidation in the background; still held still under system remove-animations and still tapers under battery pressure.
- Defaults (ScannerViewModel.kt:216, SettingsRepository.kt): ambient particles default OFF for fresh installs and settings reset; existing stored choices are unchanged.

Dimensions: Task path 3 -> 3 · Truth 4 -> 4 · Native fit ~3 -> ~3 · States ~3 -> ~3 · Access ~2 -> ~2 · Specificity 3 -> 3
Scores kept honest: without screenshots or a device run, visual dimensions stay estimates; specificity is unchanged because the settings tiles remain — only their rainbow accents and two generic icons are gone.

Ask first
- Wiring record: handler `onClick onClearCache` (was AppDialogs.kt:1173) changed shape on purpose — the row now opens a confirmation dialog and the same handler runs from its confirm button. Nothing was dropped; the recorder tracks the assignment pattern, not the call.

Not checked
- No screenshots captured (no device/emulator in this environment), so no fresh-look sub-agent pass and no visual verification of light/dark or large-text rendering. Compose compile is CI-only; detector re-run after treatment: 5 remaining hits, all intentional or waived (ambient-row sparkles + its definition, risk legend swatch, brand wordmark weight in ScannerScreen/Theme).

Rewritten
- app/src/main/java/com/apkpatcher/ui/ScanTab.kt:1156 "Bytes are applied as-is when you patch — double-check the target instruction." -> "Bytes are applied as-is when you patch. Double-check the target instruction." (em-dash)
- app/src/main/java/com/apkpatcher/ui/TamperCard.kt:206 "Local patches unlock on-device features — effects, limits and paywall UI. ..." -> "Local patches unlock on-device features (effects, limits and paywall UI). ..." (em-dash)

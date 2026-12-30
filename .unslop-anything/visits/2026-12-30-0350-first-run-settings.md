Dr. Unslopovich's diagnosis
Verdict: A very specific patching tool wearing one templated Settings screen, with a full-screen particle loop running behind every list.
Stack: Native Android, Jetpack Compose (Material 3), single-activity; phone layout with a navigation rail at ≥600dp widths.
Reviewed: Code only (no running app available in this environment), first-run path Start → Scan → Patch plus Settings appearance. Top tasks: import an APK and scan it; review findings and patch.
Score: 18/24 Outpatient  Task path 3 · Truth 4 · Native fit ~3 · States ~3 · Access ~2 · Specificity 3
Performance: Not profiled. Static leads: Settings is one plain scroll Column composing every section up front (suspected slow open); ambient particles default on and redraw on an infinite 16s loop behind all scrolling lists (suspected frame/battery cost).

Noticeable
- app/src/main/java/com/apkpatcher/ui/AppDialogs.kt:568 SettingsContent renders the entire settings screen as one `Column` + `verticalScroll`. Every section and row composes on open, even the ones far off-screen, so opening Settings does hundreds of rows of work before the first frame settles (suspected, not profiled) -> make the settings sections LazyColumn items.
- app/src/main/java/com/apkpatcher/ui/UiIcons.kt:570 ambient particles run on an infinite 16s `rememberInfiniteTransition` full-screen Canvas, on by default (ScannerViewModel.kt:216 `confettiEnabled = true`, up to 90 particles at UiIcons.kt:331), behind every scrolling list in the app. Battery tapering, a user toggle, and honoring the system remove-animations setting all exist and help, but the default state is a permanent animation tax on the main task surfaces (suspected, not profiled) -> pause the loop while lists scroll or the window is unfocused, and consider defaulting the effect off.
- app/src/main/java/com/apkpatcher/ui/AppDialogs.kt:703 (and 16 siblings) every Settings row puts its icon in the same tinted rounded tile, each row in a different accent hue (17 `accent =` assignments rotating teal/purple/orange/green/blue). The colors carry no meaning; this is the now-default icon-tile look, and the one surface where the app could be any settings screen. -> one accent for all row icons (or none, with the tile dropped); keep the distinct icons themselves.

Minor
- app/src/main/java/com/apkpatcher/ui/AppDialogs.kt:703, :789, :848 the same SparklesIcon (defined UiIcons.kt:184) stands for ambient particles, dynamic color, and battery-aware particles. A sparkle fits particles; on the other two rows it is the generic "feature" glyph. -> give dynamic color a palette/wallpaper icon and battery-aware particles a battery icon; keep sparkles for the ambient effect only.
- app/src/main/java/com/apkpatcher/ui/StartTab.kt:104 the batch queue renders with `forEach` inside the plain scroll Column (unbounded as the user enqueues files); the update-alerts list at StartTab.kt:317 is the same pattern at smaller scale. The installed-app picker (StartTab.kt:550) and findings list (ScanTab.kt:528) correctly use keyed LazyColumn items. -> LazyColumn for the batch section if queues grow past a screenful.
- app/src/main/java/com/apkpatcher/ui/AppDialogs.kt:1173 Clear cache executes immediately on tap, while Clear-all-history asks first (AppDialogs.kt:234). The subtitle does state that clearing unloads the current app, and re-importing recovers it, so this is consistency polish, not a safety hole. -> same confirmation dialog for cache clearing.
- app/src/main/java/com/apkpatcher/ui/ScanTab.kt:1156, app/src/main/java/com/apkpatcher/ui/TamperCard.kt:206 em dashes join clauses in long instructional copy (the same habit runs through analyzer-generated hint strings). -> periods or commas; the sentences are stronger without the dash.

Waived
- app/src/main/java/com/apkpatcher/ui/ScannerScreen.kt:749 FontWeight.Black in the "ApkPatcher" wordmark: brand lockup next to the launcher glyph, not heading weight creep. (Recorded here; no chart exists yet to accept it formally.)
- app/src/main/java/com/apkpatcher/ui/RiskSummaryCard.kt:124 detector `status-dot` hit verified as a legend swatch paired with label and count text — meaning is not carried by color alone.

Worth keeping
- BottomNav.kt: labeled tabs with Role.Tab selectable semantics, the patch badge is a count in text (not color alone), a NavigationRail takes over at ≥600dp, and BackHandler (ScannerScreen.kt:341) closes Settings, returns to Start, and otherwise exits — no custom back behavior to unlearn.
- Designed states throughout ScanTab: distinct copy for scanning (with live phase + elapsed time), no findings, and filter-empty (ScanTab.kt:542); errors surface as a dismissible card with the real cause. No "Oops" anywhere in the UI sources.
- Findings (ScanTab.kt:528) and the installed-app picker (StartTab.kt:550) are keyed LazyColumns; section labels are sentence-case real headings with heading semantics (ScannerScreen.kt:794), not tracked caps.
- The particle system respects the system remove-animations setting, tapers or pauses under battery pressure, and can be turned off — the criticism above is about the default, not the machinery.
- Hand-drawn Canvas icon set (UiIcons.kt), 12 product themes plus dynamic color, and domain copy that could belong to no other app: the neighbor test passes on content even where Settings' chrome goes generic.

Not checked
- Performance not profiled (no device or emulator available in this environment; all performance items above are static leads, marked suspected).
- Anything visual: layout at large text size, dark theme appearance, clipping in fixed-height rows, predictive-back behavior, and screen-reader order were not verified on a running app. Native fit, States and input, and Access scores are estimates (~) from code.
- Copy outside the UI layer (analyzer-generated hints/steps) was only spot-checked; the em-dash habit is widespread there.
- No chart exists for this project (no .unslop-anything/chart.md) — brand decisions above are inferred from the code and prior rounds, not yet recorded. Offered: run `chart` to record platforms, top tasks, and accepted exceptions.

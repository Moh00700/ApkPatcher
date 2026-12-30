package com.apkpatcher

import android.os.Build
import com.apkpatcher.ui.isRecommendedGate
import com.apkpatcher.util.AppLog
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Builds the diagnostics export bundle. Extracted from
 * ScannerViewModel (god-file split); reads the ViewModel's public
 * state and contains no behavior of its own.
 */
internal object DiagnosticsBuilder {

fun build(vm: ScannerViewModel, redact: Boolean = true): String {
    val raw = buildString {
    appendLine("ApkPatcher diagnostics")
    appendLine("Generated: ${SimpleDateFormat("yyyy-MM-dd HH:mm:ss Z", Locale.US).format(Date())}")
    appendLine("App version: ${vm.selfVersionString()}")
    appendLine(
        "Android: ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT}), " +
            "${Build.MANUFACTURER} ${Build.MODEL}"
    )
    appendLine(
        "Battery: ${vm.batteryLevelPercent.intValue}% " +
            (if (vm.batteryCharging.value) "(charging)" else "(on battery)") +
            (if (vm.powerSaveMode.value) ", power saver on" else "")
    )
    appendLine()
    appendLine("Settings")
    appendLine("  theme: ${vm.themeModeState.value} / ${vm.themeStyleState.value}, dynamicColor=${vm.dynamicColorState.value}")
    appendLine("  particles: effect=${vm.backgroundEffectState.value}, enabled=${vm.confettiEnabled.value}, batteryAware=${vm.batteryAwareParticles.value}, sizeScale=${vm.particleSizeScale.floatValue}, glowScale=${vm.particleGlowScale.floatValue}")
    appendLine("  haptics: ${vm.hapticsEnabled.value}")
    appendLine("  autoSelectAll: ${vm.autoSelectAll.value}, vm.spoofInstallSource: ${vm.spoofInstallSource.value}, vm.includeThirdParty: ${vm.includeThirdParty.value}, vm.saveHistory: ${vm.saveHistory.value}")
    appendLine("  learnPerPackage: ${vm.learnPerPackage.value} (${vm.learnedPackageCount.intValue} package(s) remembered)")
    appendLine("  keystore imported: ${vm.keystoreActive.value}")
    vm.keystoreFingerprint.value?.let { appendLine("  keystore SHA-256 fingerprint: $it") }
    appendLine()
    appendLine("Current scan")
    appendLine("  target: ${vm.targetName.value ?: "(none)"}")
    appendLine("  package: ${vm.appInfoState.value?.packageName ?: "(none)"} ${vm.appInfoState.value?.versionName ?: ""}")
    appendLine("  findings: ${vm.results.size}, patchable: ${vm.results.count { it.patchable }}, recommended: ${vm.results.count { isRecommendedGate(it) }}")
    appendLine("  by type: ${vm.results.groupingBy { it.type }.eachCount().entries.sortedBy { it.key.name }.joinToString { "${it.key}=${it.value}" }}")
    appendLine("  tamper risks: ${vm.tamperRisks.value.groupingBy { it.kind }.eachCount().entries.sortedBy { it.key.name }.joinToString { "${it.key}=${it.value}" }.ifBlank { "(none)" }}")
    appendLine("  server-enforced: ${vm.results.count { it.serverEnforced }}, risky: ${vm.results.count { it.risky }}, third-party: ${vm.results.count { it.thirdParty }}")
    appendLine("  scan phase: ${vm.scanPhase.value.ifBlank { "(idle)" }}, progress: ${(vm.scanProgress.floatValue * 100).toInt()}%, elapsedMs: ${vm.scanElapsedMs.longValue}")
    appendLine("  learned memory: ${vm.packageMemory.values.sumOf { e -> e.applied.values.sum() }} applied outcome(s), ${vm.packageMemory.values.sumOf { e -> e.skipped.values.sum() }} skipped outcome(s)")
    appendLine("  memory watchdog trips: ${vm.memoryWatchdogTrips.intValue}")
    appendLine("  scan cache entries: ${vm.scanCacheDir().listFiles()?.count { it.name.endsWith(".json") } ?: 0}")
    vm.errorMessage.value?.let { appendLine("  last error: $it") }
    vm.lastError.value?.let {
        appendLine(
            "  last sealed error: ${it::class.simpleName} cause=${it.causeMessage}"
        )
    }
    appendLine()
    appendLine("Recent structured log")
    appendLine(AppLog.exportText(limit = 100).ifBlank { "(empty)" })
    appendLine()
    val report = vm.patchReport.value
    if (report != null) {
        appendLine("Last patch report")
        appendLine(report.toText())
    } else {
        appendLine("Last patch report: (none this session)")
    }
    }
    return if (redact) redact(vm, raw) else raw
}

/**
 * Strips identifying details (target package/file, keystore fingerprint and
 * absolute paths) from the diagnostics text. Applied by default; the user
 * can turn it off for fuller bug reports. Device model and versions stay —
 * they are what make the export useful for triage.
 */
fun redact(vm: ScannerViewModel, text: String): String {
    var out = text
    val replacements = listOfNotNull(
        vm.appInfoState.value?.packageName?.takeIf { it.isNotBlank() },
        vm.targetName.value?.takeIf { it.isNotBlank() },
        vm.keystoreFingerprint.value?.takeIf { it.isNotBlank() },
        vm.keystoreFileName.value?.takeIf { it.isNotBlank() }
    )
    for (value in replacements) {
        out = out.replace(value, "<redacted>")
    }
    // Absolute paths anywhere in the text (logs, patch report).
    out = Regex("""/(?:[\w.\-]+/)+[\w.\-]*""").replace(out, "<path>")
    return out
}
}

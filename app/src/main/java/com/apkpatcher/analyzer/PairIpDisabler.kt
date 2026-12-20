package com.apkpatcher.analyzer

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.jf.dexlib2.DexFileFactory
import org.jf.dexlib2.Opcodes
import java.io.File

/**
 * Best-effort PairIP license-check neutralisation.
 *
 * PairIP ships plain-dex wrapper classes under `com.pairip.*`. The local
 * license flow is started from `com.pairip.licensecheck.*`
 * (`LicenseClient.initialize/connect/checkLicense`, `StartupLauncher`, ...),
 * while the native `libpairipcore.so` runs VM / integrity checks. This
 * scanner emits patchable findings only for the license-check entry methods:
 *
 *  - void `initialize` / `connect` / `checkLicense` / `start` / `retry` -> body
 *    becomes `return-void` (NEUTRALIZE)
 *  - positive boolean license-state getters (`isLicensed`, `isValid`, ...) ->
 *    every return is redirected to true
 *
 * It does not touch `com.pairip.VMRunner` or lifecycle methods of
 * `com.pairip.application.Application`. Native patching is handled separately
 * by [PairIpNativePatcher], which inspects `libpairipcore.so` and can redirect
 * the manifest application class when the PairIP wrapper extends an app-owned
 * Application. If a build performs its checks purely in server-side or VM
 * code, the advisory finding explains that.
 */
object PairIpDisabler {
    private const val PAIRIP_PREFIX = "Lcom/pairip/"
    private const val LICENSE_PREFIX = "Lcom/pairip/licensecheck/"

    private val LICENSE_CLASSES = setOf(
        "Lcom/pairip/licensecheck/LicenseClient;",
        "Lcom/pairip/licensecheck/StartupLauncher;",
        "Lcom/pairip/licensecheck/LicenseCheck;",
        "Lcom/pairip/licensecheck/LicenseChecker;"
    )

    private val VOID_CHECK_NAMES = setOf(
        "initialize", "connect", "checklicense", "checklicensestate",
        "requestlicensecheck", "startlicensecheck", "verifylicense",
        "validatelicense", "launch", "start", "retry", "startupcheck"
    )

    private val BOOL_CHECK_NAMES = setOf(
        "islicensed", "islicensevalid", "isvalid", "haslicense",
        "islicensechecksuccessful", "islicensecheckpassed", "ispaid", "ispremium"
    )

    suspend fun scan(apkFile: File, onResult: (AnalysisResult) -> Unit) = withContext(Dispatchers.IO) {
        val container = try {
            DexFileFactory.loadDexContainer(apkFile, Opcodes.getDefault())
        } catch (_: Exception) {
            return@withContext
        }

        val entries = try {
            container.dexEntryNames
        } catch (_: Exception) {
            listOf("classes.dex")
        }

        var detected = false
        val seen = HashSet<String>()
        val emitted = ArrayList<AnalysisResult>()

        for (entryName in entries) {
            val dex = try {
                container.getEntry(entryName)?.dexFile
            } catch (_: Exception) {
                null
            } ?: continue

            for (cls in dex.classes) {
                if (!cls.type.startsWith(PAIRIP_PREFIX)) continue
                detected = true

                val targetClass = cls.type in LICENSE_CLASSES ||
                    (cls.type.startsWith(LICENSE_PREFIX) && !cls.type.endsWith("LicenseActivity;"))
                if (!targetClass) continue

                val dotted = cls.type.replace('/', '.').removePrefix("L").removeSuffix(";")
                for (method in cls.methods) {
                    if (method.implementation == null) continue
                    val name = method.name
                    val ret = method.returnType.toString()
                    val params = method.parameterTypes.joinToString("") { it.toString() }
                    val signature = "${cls.type}->$name($params)$ret"
                    if (!seen.add(signature)) continue

                    val kind = when {
                        ret == "V" && name.lowercase() in VOID_CHECK_NAMES -> "neutralize"
                        ret == "Z" && name.lowercase() in BOOL_CHECK_NAMES -> "force_true"
                        else -> continue
                    }
                    emitted.add(result(cls.type, dotted, name, params, ret, signature, kind))
                }
            }
        }

        if (emitted.isNotEmpty()) {
            emitted.forEach(onResult)
        } else if (detected) {
            onResult(advisory())
        }
    }

    private fun result(
        classType: String,
        dotted: String,
        name: String,
        params: String,
        returnType: String,
        signature: String,
        kind: String
    ): AnalysisResult {
        val neutralize = kind == "neutralize"
        val action = if (neutralize) {
            "AUTO-PATCH replaces the body with a single `return-void`, so no license request is made from this entry point."
        } else {
            "AUTO-PATCH redirects every boolean return to true."
        }
        val steps = listOf(
            "$dotted.$name is a bundled PairIP license-check method under `com.pairip.*` (not your app's own code).",
            action,
            "PairIP's native VM/integrity checks in `libpairipcore.so` run separately. If `lib/*/libpairipcore.so` is present, also select the PairIP Native finding: AUTO-PATCH rewrites inline termination syscalls to getpid, keeps original ZIP CRC fields for modified entries and redirects the manifest application class when the PairIP wrapper extends an app-owned Application. Server-side license decisions are still not bypassed.",
            "If you see `com.pairip.licensecheck.LicenseActivity` or a license error dialog, inspect `com.pairip.licensecheck.*` in jadx and disable the remaining callback/retry path manually."
        )
        return AnalysisResult(
            type = AnalysisResult.Type.PAIRIP_GUARD,
            location = "$dotted.$name($params)",
            method = name,
            confidence = 96,
            description = "PairIP license-check entry point (bundled `com.pairip` wrapper). Neutralising it stops the local license verification and its retry path; native VM checks and server-side licensing are not bypassed.",
            patchHint = if (neutralize) {
                "Replace $name with `return-void` so the PairIP license check never runs."
            } else {
                "Force $name to return true."
            },
            className = dotted,
            classType = classType,
            methodSignature = signature,
            returnType = returnType,
            steps = steps,
            patchable = true,
            evidence = listOf(
                "PairIP wrapper class $dotted",
                "license-check entry method $name",
                "scope: bundled guard (not app-owned code)"
            )
        )
    }

    private fun advisory(): AnalysisResult = AnalysisResult(
        type = AnalysisResult.Type.PAIRIP_GUARD,
        location = "com.pairip.* (classes.dex)",
        method = "",
        confidence = 80,
        description = "PairIP classes were found, but no plain-dex license-check entry points (`LicenseClient` / `StartupLauncher` methods) were detected. This PairIP build likely performs its license/VM checks natively: select any PAIRIP NATIVE finding to patch `libpairipcore.so` and redirect the manifest application class where possible.",
        patchHint = "Native/VM-only PairIP variant: use the PAIRIP NATIVE finding for best-effort native + manifest patching.",
        className = "com.pairip",
        steps = listOf(
            "Open the APK in jadx and inspect `com.pairip.*` to see which classes exist (LicenseClient, StartupLauncher, VMRunner).",
            "If `lib/*/libpairipcore.so` exists, the native scanner emits a PAIRIP NATIVE finding; AUTO-PATCH rewrites inline termination syscalls, preserves original ZIP CRC metadata and redirects a PairIP Application wrapper to its app-owned superclass when available.",
            "Server-side license decisions and native integrity paths without inline syscalls still require manual Ghidra/IDA analysis and cannot be guaranteed locally."
        ),
        patchable = false,
        evidence = listOf("PairIP classes present under com.pairip.*", "no plain-dex license entry point matched")
    )
}

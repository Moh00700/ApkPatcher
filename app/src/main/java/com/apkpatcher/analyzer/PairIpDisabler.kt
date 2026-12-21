package com.apkpatcher.analyzer

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.jf.dexlib2.DexFileFactory
import org.jf.dexlib2.Opcodes
import java.io.File

/**
 * Best-effort PairIP license-check / signature-check neutralisation.
 *
 * PairIP ships plain-dex wrapper classes under `com.pairip.*`. The local
 * license flow is started from `com.pairip.licensecheck.*` (and the newer
 * `com.pairip.licensecheck3.*`) classes:
 *
 *  - `LicenseContentProvider.onCreate()` creates a `LicenseClient` and calls
 *    `initializeLicenseCheck()` before `Application.onCreate()`.
 *  - `performLocalInstallerCheck()` checks whether the APK was installed by
 *    the Play Store; on failure it calls `handleError()` and opens
 *    `LicenseActivity` ("Get this app from Play").
 *  - `connectToLicensingService()` / `validateResponse()` / `verifySignature()`
 *    talk to the Play licensing service and validate its response.
 *  - `com.pairip.SignatureCheck` verifies the APK signature / integrity.
 *
 * This scanner emits patchable findings for those entry methods:
 *
 *  - void check methods -> body becomes `return-void` (NEUTRALIZE)
 *  - boolean / int checks (`performLocalInstallerCheck`, `verifySignatureMatches`,
 *    positive license-state getters, ...) -> every return is redirected to
 *    true / 1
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
    private const val LICENSE_V3_PREFIX = "Lcom/pairip/licensecheck3/"
    private const val SIGNATURE_CHECK_CLASS = "Lcom/pairip/SignatureCheck;"
    private const val BOXED_BOOLEAN = "Ljava/lang/Boolean;"

    private val LICENSE_CLASSES = setOf(
        "Lcom/pairip/licensecheck/LicenseClient;",
        "Lcom/pairip/licensecheck/StartupLauncher;",
        "Lcom/pairip/licensecheck/LicenseCheck;",
        "Lcom/pairip/licensecheck/LicenseChecker;",
        "Lcom/pairip/licensecheck/LicenseResponseHelper;",
        "Lcom/pairip/licensecheck/ResponseValidator;",
        "Lcom/pairip/licensecheck3/LicenseClientV3;",
        "Lcom/pairip/licensecheck3/ResponseValidator;",
        SIGNATURE_CHECK_CLASS
    )

    /** Void methods that should become `return-void`. */
    private val NEUTRALIZE_NAMES = setOf(
        "initialize", "connect", "checklicense", "checklicensestate",
        "requestlicensecheck", "startlicensecheck", "verifylicense",
        "validatelicense", "launch", "start", "retry", "startupcheck",
        "initializelicensecheck", "connecttolicensingservice",
        "startpaywallactivity", "handleerror", "processresponse",
        "validateresponse", "verifysignature", "verifyintegrity"
    )

    /** Boolean / int methods whose success value should be forced. */
    private val FORCE_TRUE_NAMES = setOf(
        "islicensed", "islicensevalid", "isvalid", "haslicense",
        "islicensechecksuccessful", "islicensecheckpassed", "ispaid", "ispremium",
        "performlocalinstallercheck", "verifysignaturematches"
    )

    /**
     * Method names whose return type decides the patch: void -> neutralize,
     * boolean/int/boxed -> force true/1. Covers both old and new PairIP builds.
     */
    private val RETURN_TYPE_DRIVEN_NAMES = setOf(
        "checklicense", "initializelicensecheck", "connecttolicensingservice",
        "startpaywallactivity", "handleerror", "processresponse",
        "validateresponse", "verifysignature", "verifyintegrity",
        "performlocalinstallercheck", "verifysignaturematches"
    )

    private fun isTargetClass(classType: String): Boolean =
        classType in LICENSE_CLASSES ||
            ((classType.startsWith(LICENSE_PREFIX) ||
                classType.startsWith(LICENSE_V3_PREFIX)) &&
                !classType.endsWith("LicenseActivity;"))

    internal fun strategyFor(classType: String, methodName: String, returnType: String): String? {
        if (!isTargetClass(classType)) return null
        val lower = methodName.lowercase()
        return when {
            returnType == "V" &&
                (lower in NEUTRALIZE_NAMES || lower in RETURN_TYPE_DRIVEN_NAMES) ->
                "neutralize"
            (returnType == "Z" || returnType == "I" || returnType == BOXED_BOOLEAN) &&
                (lower in FORCE_TRUE_NAMES || lower in RETURN_TYPE_DRIVEN_NAMES) ->
                "force_true"
            else -> null
        }
    }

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

                val targetClass = isTargetClass(cls.type)
                if (!targetClass) continue

                val dotted = cls.type.replace('/', '.').removePrefix("L").removeSuffix(";")
                for (method in cls.methods) {
                    if (method.implementation == null) continue
                    val name = method.name
                    val ret = method.returnType.toString()
                    val params = method.parameterTypes.joinToString("") { it.toString() }
                    val signature = "${cls.type}->$name($params)$ret"
                    if (!seen.add(signature)) continue

                    val kind = strategyFor(cls.type, name, ret) ?: continue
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
        val lower = name.lowercase()
        val isInstallerCheck = lower.contains("installer")
        val isSignatureCheck = classType == SIGNATURE_CHECK_CLASS ||
            lower.contains("signature") || lower.contains("integrity")
        val action = if (neutralize) {
            "AUTO-PATCH replaces the body with a single `return-void`, so this PairIP check never runs."
        } else if (returnType == "I") {
            "AUTO-PATCH redirects every int return to 1 (the success value)."
        } else {
            "AUTO-PATCH redirects every boolean return to true (Boolean.TRUE for a boxed boolean)."
        }
        val description = when {
            isInstallerCheck ->
                "PairIP local installer-source check (bundled `com.pairip` wrapper). Forcing it to pass stops the 'Get this app from Play' prompt for a sideloaded build; the app's own checks and the system install record are untouched."
            isSignatureCheck ->
                "PairIP signature/integrity check (bundled `com.pairip` wrapper). Neutralising/forcing it stops the re-signing rejection path."
            else ->
                "PairIP license-check entry point (bundled `com.pairip` wrapper). Neutralising it stops the local license verification and retry path; native VM checks and server-side licensing are not bypassed."
        }
        val steps = listOf(
            "$dotted.$name is a bundled PairIP check under `com.pairip.*` (not your app's own code).",
            action,
            "PairIP's native VM/integrity checks in `libpairipcore.so` run separately. If `lib/*/libpairipcore.so` is present, also select the PairIP Native finding: AUTO-PATCH rewrites inline termination syscalls to getpid, keeps original ZIP CRC fields for modified entries and redirects the manifest application class when the PairIP wrapper extends an app-owned Application.",
            "If you still see `com.pairip.licensecheck.LicenseActivity` or a Play Store error dialog, inspect the remaining `com.pairip.*` methods in jadx and disable the callback/retry path manually."
        )
        return AnalysisResult(
            type = AnalysisResult.Type.PAIRIP_GUARD,
            location = "$dotted.$name($params)",
            method = name,
            confidence = 96,
            description = description,
            patchHint = if (neutralize) {
                "Replace $name with `return-void` so this PairIP check never runs."
            } else {
                "Force $name to return the success value (true / 1)."
            },
            className = dotted,
            classType = classType,
            methodSignature = signature,
            returnType = returnType,
            steps = steps,
            patchable = true,
            evidence = listOf(
                "PairIP wrapper class $dotted",
                "check method $name",
                "scope: bundled guard (not app-owned code)"
            )
        )
    }

    private fun advisory(): AnalysisResult = AnalysisResult(
        type = AnalysisResult.Type.PAIRIP_GUARD,
        location = "com.pairip.* (classes.dex)",
        method = "",
        confidence = 80,
        description = "PairIP classes were found, but no plain-dex license/installer/signature check entry points (`LicenseClient` / `LicenseResponseHelper` / `SignatureCheck` methods) were detected. This PairIP build likely performs its checks natively: select any PAIRIP NATIVE finding to patch `libpairipcore.so` and redirect the manifest application class where possible.",
        patchHint = "Native/VM-only PairIP variant: use the PAIRIP NATIVE finding for best-effort native + manifest patching.",
        className = "com.pairip",
        steps = listOf(
            "Open the APK in jadx and inspect `com.pairip.*` to see which classes exist (LicenseClient, LicenseClientV3, LicenseResponseHelper, SignatureCheck, VMRunner).",
            "If `lib/*/libpairipcore.so` exists, the native scanner emits a PAIRIP NATIVE finding; AUTO-PATCH rewrites inline termination syscalls, preserves original ZIP CRC metadata and redirects a PairIP Application wrapper to its app-owned superclass when available.",
            "Server-side license decisions and native integrity paths without inline syscalls still require manual Ghidra/IDA analysis and cannot be guaranteed locally."
        ),
        patchable = false,
        evidence = listOf("PairIP classes present under com.pairip.*", "no plain-dex license entry point matched")
    )
}

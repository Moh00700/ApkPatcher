package com.apkpatcher.analyzer

import android.util.Log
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
 *    `checkLicense()` / `initializeLicenseCheck()` before `Application.onCreate()`.
 *  - `performLocalInstallerCheck()` checks whether the APK was installed by
 *    the Play Store; on failure it calls `handleError()` and opens
 *    `LicenseActivity` ("Get this app from Play").
 *  - `connectToLicensingService()` / `validateResponse()` / `verifySignature()`
 *    talk to the Play licensing service and validate its response.
 *  - `LicenseClient$1.run()` / `scheduleAppShutdown()` can call `System.exit(0)`.
 *  - `LicenseActivity` displays the paywall/error screen and closes the app.
 *  - `com.pairip.SignatureCheck` verifies the APK signature / integrity.
 *  - Modern builds add `com.pairip.StartupLauncher.launch()` (called from
 *    static initializers before `Application.attachBaseContext`) and a
 *    `com.pairip.InitContextProvider` ContentProvider that runs before the
 *    Application. Both are neutralised here; manifest cleanup removes PairIP
 *    provider/activity/service/receiver declarations and PairIP
 *    `android:appComponentFactory` attributes.
 *
 * This scanner emits patchable findings for those entry methods:
 *
 *  - void check methods -> body becomes `return-void` (NEUTRALIZE)
 *  - boolean / int checks -> body becomes an early `const/4 v0, 1; return v0`
 *  - boxed boolean checks -> body becomes `Boolean.TRUE; return-object`
 *  - `LicenseActivity.onStart()` -> calls `super.onStart()` then `finish()`
 *
 * Early returns replace the whole body, so even checks with side effects
 * (`LicenseContentProvider.onCreate`, installer checks) never run.
 *
 * It does not touch `com.pairip.VMRunner` or lifecycle methods of
 * `com.pairip.application.Application`. Because the plain-dex license flow is
 * neutralised here, builds that bundle `com/pairip/licensecheck` keep their
 * AndroidManifest.xml untouched: the manifest wrapper becomes a harmless
 * pass-through. Native patching is handled separately by [PairIpNativePatcher],
 * which inspects `libpairipcore.so`; the manifest application-class redirect
 * only applies to PairIP builds without the plain-dex license flow. If a build
 * performs its checks purely in server-side or VM code, the advisory finding
 * explains that.
 */
object PairIpDisabler {
    private const val PAIRIP_PREFIX = "Lcom/pairip/"
    private const val LICENSE_PREFIX = "Lcom/pairip/licensecheck/"
    private const val LICENSE_V3_PREFIX = "Lcom/pairip/licensecheck3/"
    private const val SIGNATURE_CHECK_CLASS = "Lcom/pairip/SignatureCheck;"
    private const val STARTUP_LAUNCHER_CLASS = "Lcom/pairip/StartupLauncher;"
    private const val INIT_CONTEXT_PROVIDER_CLASS = "Lcom/pairip/InitContextProvider;"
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
        STARTUP_LAUNCHER_CLASS,
        INIT_CONTEXT_PROVIDER_CLASS,
        SIGNATURE_CHECK_CLASS
    )

    /** Void methods that should become `return-void`. */
    private val NEUTRALIZE_NAMES = setOf(
        "initialize", "connect", "checklicense", "checklicensev2", "checklicensev3",
        "checklicensestate", "requestlicensecheck", "startlicensecheck",
        "verifylicense", "validatelicense", "launch", "start", "retry",
        "startupcheck", "initializelicensecheck", "connecttolicensingservice",
        "bindtolicensingservice", "startpaywallactivity", "starterrordialogactivity",
        "showpaywallandcloseapp", "showerrordialog", "logandshowerrordialog",
        "closeapp", "exitapp", "handleerror", "processresponse",
        "validateresponse", "verifysignature", "verifyintegrity",
        "scheduleappshutdown", "closealltasks", "onserviceconnected",
        "onservicedisconnected", "run"
    )

    /** Boolean / int methods whose success value should be forced. */
    private val FORCE_TRUE_NAMES = setOf(
        "islicensed", "islicensevalid", "isvalid", "haslicense",
        "islicensechecksuccessful", "islicensecheckpassed", "ispaid", "ispremium",
        "performlocalinstallercheck", "verifysignaturematches", "oncreate"
    )

    /**
     * Method names whose return type decides the patch: void -> neutralize,
     * boolean/int/boxed -> force true/1. Covers both old and new PairIP builds.
     */
    private val RETURN_TYPE_DRIVEN_NAMES = setOf(
        "checklicense", "checklicensev2", "checklicensev3",
        "initializelicensecheck", "connecttolicensingservice",
        "bindtolicensingservice", "startpaywallactivity",
        "starterrordialogactivity", "handleerror", "processresponse",
        "validateresponse", "verifysignature", "verifyintegrity",
        "performlocalinstallercheck", "verifysignaturematches"
    )

    private fun isTargetClass(classType: String): Boolean =
        classType in LICENSE_CLASSES ||
            classType.startsWith(LICENSE_PREFIX) ||
            classType.startsWith(LICENSE_V3_PREFIX)

    internal fun strategyFor(classType: String, methodName: String, returnType: String): String? {
        if (!isTargetClass(classType)) return null
        val lower = methodName.lowercase()
        if (classType.endsWith("/LicenseActivity;") && lower == "onstart" && returnType == "V") {
            return "finish_activity"
        }

        // Newer PairIP builds add `SignatureCheck.initAndVerify(Context)` next
        // to the older `verifyIntegrity` / `verifySignatureMatches` pair.
        // Treat every verification entry point in SignatureCheck as a guard.
        if (classType == SIGNATURE_CHECK_CLASS) {
            val signatureCheckName = lower.contains("verify") ||
                lower.contains("integrity") ||
                lower.contains("signature") ||
                lower.contains("initandverify")
            return when {
                returnType == "V" && signatureCheckName -> "neutralize"
                (returnType == "Z" || returnType == "I" || returnType == BOXED_BOOLEAN) &&
                    signatureCheckName -> "force_true"
                else -> null
            }
        }

        val installerName = lower.contains("installer")
        val voidGuard = lower in NEUTRALIZE_NAMES ||
            lower in RETURN_TYPE_DRIVEN_NAMES ||
            lower.startsWith("checklicense") ||
            lower.contains("licensecheck") ||
            installerName ||
            lower.startsWith("initializelicense") ||
            lower.startsWith("connectto") ||
            lower.startsWith("bindto") ||
            lower.contains("retryorthrow") ||
            lower.startsWith("retry") ||
            lower.contains("handleerror") ||
            lower.contains("showerror") ||
            lower.contains("paywall") ||
            lower.contains("starterrordialog") ||
            lower.contains("startpaywall") ||
            lower.contains("scheduleappshutdown") ||
            lower.contains("shutdown") ||
            lower.contains("closealltasks") ||
            lower.contains("closeapp") ||
            lower.contains("exitapp") ||
            lower.contains("validateresponse") ||
            lower.contains("processresponse") ||
            lower.contains("verifysignature") ||
            lower.contains("verifyintegrity") ||
            lower.contains("verifylicense") ||
            lower.contains("validatelicense") ||
            (lower.contains("report") && lower.contains("license")) ||
            lower.contains("onserviceconnected") ||
            lower.contains("onservicedisconnected")
        val positiveInstaller = installerName &&
            (lower.startsWith("is") || lower.startsWith("has") ||
                lower.startsWith("check") || lower.startsWith("perform") ||
                lower.startsWith("verify") || lower.startsWith("can") ||
                lower.contains("valid") || lower.contains("passed"))
        val trueGuard = lower in FORCE_TRUE_NAMES ||
            lower in RETURN_TYPE_DRIVEN_NAMES ||
            positiveInstaller ||
            lower.contains("verifysignaturematches") ||
            lower.contains("verifylicense") ||
            lower.contains("validatelicense") ||
            lower.contains("islicense") ||
            lower.contains("haslicense") ||
            (lower == "oncreate" && classType.contains("LicenseContentProvider")) ||
            (lower.contains("check") &&
                (lower.contains("license") || installerName))
        return when {
            returnType == "V" && voidGuard -> "neutralize"
            (returnType == "Z" || returnType == "I" || returnType == BOXED_BOOLEAN) &&
                trueGuard -> "force_true"
            else -> null
        }
    }

    suspend fun scan(apkFile: File, onResult: (AnalysisResult) -> Unit) = withContext(Dispatchers.IO) {
        val container = try {
            DexFileFactory.loadDexContainer(apkFile, Opcodes.forApi(28))
        } catch (e: Exception) {
            Log.w("PairIpDisabler", "Could not load dex container ${apkFile.name}; scan skipped", e)
            return@withContext
        }

        val entries = try {
            container.dexEntryNames
        } catch (_: Exception) {
            listOf("classes.dex")
        }

        var detected = false
        var keyImportGate = false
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
                if (cls.type.startsWith("Lcom/pairip/vmencryption/")) keyImportGate = true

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
                    emitted.add(result(cls.type, dotted, name, params, ret, signature, kind, apkFile.name))
                }
            }
        }

        // VM-encryption key-import variants need PairIP's startup program and
        // manifest component factory to load the app's AES-GCM-encrypted
        // bytecode. Neutralising StartupLauncher / InitContextProvider or
        // stripping the factory here makes the app fail to launch instead of
        // bypassing the key gate, which is enforced by Play/Keystore.
        val safeEmitted = if (keyImportGate) {
            emitted.filterNot {
                it.classType == STARTUP_LAUNCHER_CLASS ||
                    it.classType == INIT_CONTEXT_PROVIDER_CLASS
            }
        } else {
            emitted
        }

        if (safeEmitted.isNotEmpty()) {
            safeEmitted.forEach(onResult)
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
        kind: String,
        sourceApkName: String? = null
    ): AnalysisResult {
        val neutralize = kind == "neutralize"
        val finishActivity = kind == "finish_activity"
        val lower = name.lowercase()
        val isInstallerCheck = lower.contains("installer")
        val isSignatureCheck = classType == SIGNATURE_CHECK_CLASS ||
            lower.contains("signature") || lower.contains("integrity")
        val isActivity = classType.endsWith("/LicenseActivity;")
        val action = when {
            finishActivity ->
                "AUTO-PATCH replaces `onStart` with `super.onStart(); finish();` so PairIP's paywall/error screen closes immediately."
            neutralize ->
                "AUTO-PATCH replaces the body with a single `return-void`, so this PairIP check never runs."
            returnType == "I" ->
                "AUTO-PATCH replaces the body with `const/4 v0, 1; return v0` (success value) without running any side effects."
            else ->
                "AUTO-PATCH replaces the body with an immediate success return (Boolean.TRUE for a boxed boolean) without running any side effects."
        }
        val description = when {
            finishActivity || isActivity ->
                "PairIP license/paywall screen (bundled `com.pairip` wrapper). Making it finish immediately stops the 'Get this app from Play' dialog and the app-close path it triggers."
            isInstallerCheck ->
                "PairIP local installer-source check (bundled `com.pairip` wrapper). Forcing it to pass stops the 'Get this app from Play' prompt for a sideloaded build; the app's own checks and the system install record are untouched."
            isSignatureCheck ->
                "PairIP signature/integrity check (bundled `com.pairip` wrapper). Neutralising/forcing it stops the re-signing rejection path."
            else ->
                "PairIP license-check entry point (bundled `com.pairip` wrapper). Neutralising it stops the local license verification, provider bootstrap and retry/exit path; native VM checks and server-side licensing are not bypassed."
        }
        val steps = listOf(
            "$dotted.$name is a bundled PairIP check under `com.pairip.*` (not your app's own code).",
            action,
            "PairIP's native VM/integrity checks in `libpairipcore.so` run separately. If `lib/*/libpairipcore.so` is present, also select the PairIP Native finding: AUTO-PATCH rewrites inline termination syscalls to getpid. The manifest application-class redirect only applies to PairIP builds without the plain-dex licensecheck flow; this build's manifest stays untouched.",
            "If a Play Store error dialog still appears, also apply the PairIP findings for `LicenseContentProvider.onCreate`, `InitContextProvider.onCreate`, `StartupLauncher.launch`, `LicenseClient.checkLicense`/`initializeLicenseCheck`, `LicenseClient$1.run` and `LicenseActivity.onStart`."
        )
        return AnalysisResult(
            type = AnalysisResult.Type.PAIRIP_GUARD,
            location = "$dotted.$name($params)",
            method = name,
            confidence = 96,
            description = description,
            patchHint = when {
                finishActivity ->
                    "Call `super.onStart()` then `finish()` in `onStart` so the PairIP paywall closes immediately."
                neutralize ->
                    "Replace $name with `return-void` so this PairIP check never runs."
                else ->
                    "Force $name to return success immediately (true / 1 / Boolean.TRUE) without side effects."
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
            ),
            sourceApkName = sourceApkName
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
            "If `lib/*/libpairipcore.so` exists, the native scanner emits a PAIRIP NATIVE finding; AUTO-PATCH rewrites inline termination syscalls and redirects a PairIP Application wrapper to its app-owned superclass when available.",
            "Server-side license decisions and native integrity paths without inline syscalls still require manual Ghidra/IDA analysis and cannot be guaranteed locally."
        ),
        patchable = false,
        evidence = listOf("PairIP classes present under com.pairip.*", "no plain-dex license entry point matched")
    )
}

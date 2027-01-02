package com.apkpatcher.patcher

import android.content.Context
import com.android.apksig.ApkVerifier
import com.apkpatcher.analyzer.AnalysisResult
import com.apkpatcher.analyzer.ApkAnalyzer
import com.apkpatcher.analyzer.CertificateReader
import com.apkpatcher.analyzer.DotNetAssemblyPatcher
import com.apkpatcher.analyzer.HermesBytecode
import com.apkpatcher.analyzer.JsGatePatcher
import com.apkpatcher.analyzer.LuaGatePatcher
import com.apkpatcher.analyzer.PairIpManifestRedirect
import com.apkpatcher.analyzer.PairIpNativePatcher
import com.apkpatcher.analyzer.TlsBypassScanner
import com.apkpatcher.analyzer.OriginalCertificate
import com.apkpatcher.util.ApkContainer
import android.app.ActivityManager
import com.apkpatcher.util.MemoryWatchdogLogic
import com.apkpatcher.util.ApkMerger
import com.apkpatcher.util.FileUtil
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.jf.dexlib2.DexFileFactory
import org.jf.dexlib2.Opcode
import org.jf.dexlib2.Opcodes
import org.jf.dexlib2.builder.BuilderInstruction
import org.jf.dexlib2.builder.Label
import org.jf.dexlib2.builder.MutableMethodImplementation
import org.jf.dexlib2.builder.instruction.BuilderInstruction10t
import org.jf.dexlib2.builder.instruction.BuilderInstruction10x
import org.jf.dexlib2.builder.instruction.BuilderInstruction11n
import org.jf.dexlib2.builder.instruction.BuilderInstruction11x
import org.jf.dexlib2.builder.instruction.BuilderInstruction12x
import org.jf.dexlib2.builder.instruction.BuilderInstruction32x
import org.jf.dexlib2.builder.instruction.BuilderInstruction20t
import org.jf.dexlib2.builder.instruction.BuilderInstruction21c
import org.jf.dexlib2.builder.instruction.BuilderInstruction21s
import org.jf.dexlib2.builder.instruction.BuilderInstruction21t
import org.jf.dexlib2.builder.instruction.BuilderInstruction22b
import org.jf.dexlib2.builder.instruction.BuilderInstruction22c
import org.jf.dexlib2.builder.instruction.BuilderInstruction22t
import org.jf.dexlib2.builder.instruction.BuilderInstruction23x
import org.jf.dexlib2.builder.instruction.BuilderInstruction30t
import org.jf.dexlib2.builder.instruction.BuilderInstruction31c
import org.jf.dexlib2.builder.instruction.BuilderInstruction35c
import org.jf.dexlib2.builder.instruction.BuilderInstruction51l
import org.jf.dexlib2.dexbacked.DexBackedDexFile
import org.jf.dexlib2.iface.ClassDef
import org.jf.dexlib2.iface.Method
import org.jf.dexlib2.iface.MethodImplementation
import org.jf.dexlib2.iface.instruction.FiveRegisterInstruction
import org.jf.dexlib2.iface.instruction.formats.Instruction10t
import org.jf.dexlib2.iface.instruction.formats.Instruction20t
import org.jf.dexlib2.iface.instruction.formats.Instruction30t
import org.jf.dexlib2.iface.instruction.Instruction
import org.jf.dexlib2.iface.instruction.NarrowLiteralInstruction
import org.jf.dexlib2.iface.instruction.OneRegisterInstruction
import org.jf.dexlib2.iface.instruction.ReferenceInstruction
import org.jf.dexlib2.iface.instruction.RegisterRangeInstruction
import org.jf.dexlib2.iface.instruction.ThreeRegisterInstruction
import org.jf.dexlib2.iface.instruction.TwoRegisterInstruction
import org.jf.dexlib2.iface.instruction.VariableRegisterInstruction
import org.jf.dexlib2.iface.instruction.WideLiteralInstruction
import org.jf.dexlib2.iface.reference.FieldReference
import org.jf.dexlib2.iface.reference.MethodReference
import org.jf.dexlib2.iface.reference.StringReference
import org.jf.dexlib2.immutable.ImmutableClassDef
import org.jf.dexlib2.immutable.ImmutableMethod
import org.jf.dexlib2.immutable.reference.ImmutableFieldReference
import org.jf.dexlib2.immutable.reference.ImmutableMethodReference
import org.jf.dexlib2.immutable.reference.ImmutableStringReference
import org.jf.dexlib2.immutable.reference.ImmutableTypeReference
import org.jf.dexlib2.writer.pool.DexPool
import java.io.ByteArrayInputStream
import java.io.File
import java.io.FileOutputStream
import java.io.InputStream
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.UUID
import java.util.zip.CRC32
import java.util.zip.Deflater
import java.util.zip.DeflaterOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream

/**
 * Surgical APK patcher.
 *
 * Instead of replacing whole method bodies (which drops side effects, caching and
 * initialisation), each finding gets the smallest change that flips the outcome:
 *
 *  - CONST_FLIP      `const/4 vX, 0x0` before `return vX` becomes `0x1`
 *  - RETURN_OVERRIDE every `return vX` is redirected to an appended
 *                    `const/16 vX, 0x1` + `return vX` epilogue
 *  - BOXED_TRUE      every `return-object vX` is redirected to an appended
 *                    `sget-object Boolean.TRUE` + `return-object vX` epilogue
 *  - FIELD_TRUE      `const/4 vX, 0x0` before a premium `iput/sput-boolean`
 *                    becomes `0x1`, so the field starts true
 *
 * Rewriting goes through `MutableMethodImplementation`, which converts branch
 * offsets to labels, so inserted instructions never corrupt control flow.
 * Every rewritten dex is re-parsed and checked before the APK is packed, and the
 * signed output is verified with apksig.
 */
object ApkPatcher {
    private const val BOXED_BOOLEAN = "Ljava/lang/Boolean;"
    private const val INSTALLER_PACKAGE = "com.android.vending"

    /** BillingClient int getters flipped at app-owned call sites. */
    private const val PURCHASE_STATE_SIG =
        "Lcom/android/billingclient/api/Purchase;->getPurchaseState()I"
    private const val RESPONSE_CODE_SIG =
        "Lcom/android/billingclient/api/BillingResult;->getResponseCode()I"

    /**
     * Alignment for STORED native libraries: 16 KB keeps `.so` files
     * loadable (extractNativeLibs=false) on both 4 KB and 16 KB page-size
     * devices. Shared by the repacker and [alignmentCheck] so the writer
     * and the verifier cannot drift apart.
     */
    private const val SO_ALIGNMENT_BYTES = 16384

    /** Far-future ISO date returned by co-patched expiry getters (see inspectDex). */
    private const val SAFE_EXPIRY = "2099-12-31"

    /** Far-future expiry timestamp (2099-12-31T23:59:59Z) for long-returning expiry getters. */
    private const val SAFE_EXPIRY_MILLIS = 4102444799000L

    /** String getter names that expose an expiry/valid-until date on a model class. */
    private val EXPIRY_GETTER_NAME = Regex(
        "(?i)(expir|valid.?until|valid.?to|end.?date)"
    )

    /** Archive-root dex entries Android actually loads: classes.dex, classes2.dex, … */
    private val ROOT_DEX_ENTRY = Regex("classes\\d*\\.dex")

    enum class Strategy {
        CONST_FLIP, RETURN_OVERRIDE, BOXED_TRUE, RETURN_STRING, FIELD_TRUE,
        NEUTRALIZE, EARLY_TRUE, EARLY_BOXED_TRUE, FINISH_ACTIVITY,
        FILTER_PROMOTED_LIST, RETURN_ENUM_VALUE, ENUM_PARAM_PREMIUM,
        SETTER_FORCE_TRUE, PREF_WRITE_TRUE,
        FORCE_FALSE, JSON_DEFAULT_TRUE, FEATURE_FLAG_KEY_TRUE,
        PREF_READ_DEFAULT_TRUE, FORCE_CONTAINS_TRUE, LONG_EXPIRY_FUTURE, REACTIVE_FLIP_TRUE,
        SUSPEND_TRUE, FLOW_TRUE, STATEFLOW_TRUE, LIVEDATA_TRUE, SHARED_FLOW_TRUE, CALLER_SIDE_TRUE,
        CALLER_SIDE_PURCHASED, CALLER_SIDE_RESPONSE_OK, BRANCH_FLIP,
        SSL_PROCEED, TRUST_LIST_RETURN,
        ASSET_REWRITE, DOTNET_TRUE, SKIP
    }

    data class PlannedPatch(
        val signature: String,
        val className: String,
        val methodName: String,
        val returnType: String,
        val strategy: Strategy,
        val applicable: Boolean,
        val detail: String,
        /** Short instruction listing before patching (empty for asset findings). */
        val before: String = "",
        /** Short instruction listing after applying the planned strategy. */
        val after: String = ""
    )

    @kotlinx.serialization.Serializable
    data class PatchReport(
        val applied: List<String>,
        val skipped: List<String>,
        val verification: List<String>,
        val output: String,
        val appLabel: String = "",
        val packageName: String = "",
        val versionName: String = "",
        val engine: String = "",
        val sourceName: String = "",
        val createdAt: Long = System.currentTimeMillis(),
        /** SHA-256 (hex) of the source APK this report was produced from. */
        val sourceSha256: String = "",
        /** SHA-256 (hex) of the final signed output file. */
        val outputSha256: String = "",
        /**
         * SHA-256 (hex) of every entry whose uncompressed content changed
         * between source and output ("<removed>" for dropped entries).
         * Bundle reports prefix keys with the containing APK file name.
         */
        val entryHashes: Map<String, String> = emptyMap()
    ) {
        /** Plain-text report used by copy, file export and the share sheet. */
        fun toText(): String = buildString {
            appendLine("ApkPatcher patch report")
            val stamp = SimpleDateFormat("yyyy-MM-dd HH:mm:ss Z", Locale.US).format(Date(createdAt))
            appendLine("Generated: $stamp")
            if (appLabel.isNotBlank()) appendLine("App: $appLabel")
            if (packageName.isNotBlank()) appendLine("Package: $packageName")
            if (versionName.isNotBlank()) appendLine("Version: $versionName")
            if (engine.isNotBlank()) appendLine("Engine: $engine")
            if (sourceName.isNotBlank()) appendLine("Source: $sourceName")
            appendLine("Output: $output")
            appendLine()
            appendLine("Applied (${applied.size}):")
            if (applied.isEmpty()) appendLine("- none")
            applied.forEach { appendLine("- $it") }
            appendLine()
            appendLine("Skipped (${skipped.size}):")
            if (skipped.isEmpty()) appendLine("- none")
            skipped.forEach { appendLine("- $it") }
            appendLine()
            appendLine("Verification (${verification.size}):")
            if (verification.isEmpty()) appendLine("- none")
            verification.forEach { appendLine("- $it") }
            if (sourceSha256.isNotBlank()) appendLine("Source SHA-256: $sourceSha256")
            if (outputSha256.isNotBlank()) appendLine("Output SHA-256: $outputSha256")
            if (entryHashes.isNotEmpty()) {
                appendLine()
                appendLine("Changed entries (${entryHashes.size}) — SHA-256 of uncompressed content:")
                entryHashes.entries.sortedBy { it.key }
                    .forEach { appendLine("- ${it.key} ${it.value}") }
            }
        }

        /** Machine-readable JSON twin of [toText] (kotlinx.serialization). */
        fun toJson(): String = com.apkpatcher.util.AppJson.encode(this)
    }

    data class BundleReport(
        val apks: List<File>,
        val archive: File,
        val report: PatchReport
    )

    internal data class Target(
        val method: Method,
        val signature: String,
        val strategy: Strategy,
        val detail: String,
        val fieldName: String? = null,
        val stringValue: String? = null,
        val filterField: FieldReference? = null,
        val filterElementClass: String? = null,
        val filterGetterName: String? = null,
        val targetIndex: Int = -1,
        val isPrefsSetter: Boolean = false,
        /** For CALLER_SIDE_TRUE: signature of the gate invoked by [method]. */
        val gateSignature: String? = null,
        /** Sealed-tier RETURN_ENUM_VALUE: subclass declaring the singleton field. */
        val enumDeclaringClass: String? = null,
        /** Sealed-tier RETURN_ENUM_VALUE: singleton field name (e.g. INSTANCE). */
        val enumFieldName: String? = null
    )

    /** Describes what would happen without touching the APK. */
    suspend fun plan(
        context: Context,
        inputApk: File,
        findings: List<AnalysisResult>,
        splits: List<File> = emptyList(),
        installerTarget: String = INSTALLER_PACKAGE
    ): List<PlannedPatch> = withContext(Dispatchers.IO) {
        val wanted = findings.filter { it.patchable }.associateBy { it.methodSignature }
        if (wanted.isEmpty()) return@withContext emptyList()
        val hasNestedAsset = { f: AnalysisResult ->
            !f.assetPath.isNullOrEmpty() || f.patchEngine != null
        }
        val dexWanted = wanted.filterValues { !hasNestedAsset(it) }
        val assetWanted = wanted.values.filter { hasNestedAsset(it) }

        val tempDir = File(context.cacheDir, "plan_${System.currentTimeMillis()}")
        tempDir.mkdirs()
        val originalCert = certificateForSignatureHash(dexWanted, inputApk)
        val out = ArrayList<PlannedPatch>()
        try {
            if (dexWanted.isNotEmpty()) {
                // DEX findings can live in a dynamic-feature split, not just
                // the base, so plan against every APK in the bundle.
                for (planApk in listOf(inputApk) + splits) eachDex(planApk, tempDir, dexWanted.values.mapNotNull { it.dexEntry.takeIf { e -> e.isNotEmpty() } }.toSet()) { dex, _ ->
                    for (t in inspectDex(dex, dexWanted, originalCert, installerTarget)) {
                        val (before, after) = patchPreview(t)
                        out.add(
                            PlannedPatch(
                                signature = t.gateSignature ?: t.signature,
                                className = t.signature.substringBefore("->")
                                    .removePrefix("L").removeSuffix(";").replace('/', '.'),
                                methodName = t.method.name,
                                returnType = t.method.returnType,
                                strategy = t.strategy,
                                applicable = t.strategy != Strategy.SKIP,
                                detail = t.detail,
                                before = before,
                                after = after
                            )
                        )
                    }
                }
            }
            if (assetWanted.isNotEmpty()) {
                out.addAll(planAssets(inputApk, listOf(inputApk) + splits, assetWanted))
            }
        } finally {
            tempDir.deleteRecursively()
        }
        out
    }

    /** Outcome of a dry run: what would be applied/skipped, plus verifier lines. */
    data class DryRunResult(
        val applied: List<String>,
        val skipped: List<String>,
        val verification: List<String>
    ) {
        val failures: List<String> get() = verification.filter { it.contains("FAILED") }
        val success: Boolean get() = failures.isEmpty()
    }

    /**
     * "Test Patch (Dry Run)": runs the full patch pipeline (strategy
     * selection, dex rewrite, dex verifier, asset rewrites, manifest
     * rewrite, signature-spoof rewrite) entirely in a temp directory and
     * reports what would happen — without writing, signing, or touching
     * the output folder. The temp directory is always deleted afterwards.
     */
    suspend fun dryRunPatch(
        context: Context,
        baseApk: File,
        splits: List<File>,
        findings: List<AnalysisResult>,
        renameTo: String? = null,
        newPackage: String? = null,
        installerTarget: String = INSTALLER_PACKAGE,
        spoofSignature: Boolean = false,
        debuggableBackup: Boolean = false,
        securityHardening: Boolean = false,
        onProgress: (String) -> Unit
    ): DryRunResult = withContext(Dispatchers.IO) {
        val applied = ArrayList<String>()
        val skipped = ArrayList<String>()
        val verification = ArrayList<String>()
        val tempDir = File(
            context.cacheDir,
            "dryrun_${System.currentTimeMillis()}_${UUID.randomUUID().toString().take(8)}"
        ).apply { mkdirs() }
        try {
            val wanted = findings.filter { it.patchable }.associateBy { it.methodSignature }
            val hasNestedAsset = { f: AnalysisResult ->
                !f.assetPath.isNullOrEmpty() || f.patchEngine != null
            }
            val dexWantedAll = wanted.values.filter { !hasNestedAsset(it) }
            val assetWanted = wanted.values.filter { hasNestedAsset(it) }
            val inputs = listOf(baseApk) + splits
            val originalCert = certificateForSignatureHash(wanted, baseApk)
            val found = HashSet<String>()
            val newLabel = renameTo?.trim()?.takeIf { it.isNotEmpty() }
            val pkg = newPackage?.trim()?.takeIf { it.isNotEmpty() }

            // Captured for the preview repack+sign parity pass below.
            var basePatchedDex: Map<String, File> = emptyMap()
            var basePatchedAssets: Map<String, ByteArray> = emptyMap()
            var baseManifestBytes: ByteArray? = null

            for (apk in inputs) {
                val isBase = apk == baseApk
                val apkDexWanted = dexWantedAll
                    .filter { (it.sourceApkName ?: baseApk.name) == apk.name }
                    .associateBy { it.methodSignature }
                val patchedDex = HashMap<String, File>()

                if (apkDexWanted.isNotEmpty()) {
                    onProgress("Dry run: rewriting dex in ${apk.name}…")
                    eachDex(apk, tempDir, apkDexWanted.values.mapNotNull { it.dexEntry.takeIf { e -> e.isNotEmpty() } }.toSet()) { dex, entryName ->
                        val targets = inspectDex(
                            dex, apkDexWanted, originalCert, installerTarget, found
                        )
                        for (t in targets) {
                            if (t.strategy == Strategy.SKIP) {
                                skipped.add("${t.signature} — ${t.detail}")
                            }
                        }
                        val applicable = targets.filter { it.strategy != Strategy.SKIP }
                        if (applicable.isEmpty()) return@eachDex
                        val patchedTargets = ArrayList<Target>()
                        val bytes = patchDex(
                            dex, applicable, applied, skipped, patchedTargets
                        )
                        if (bytes == null) {
                            verification.add(
                                "$entryName FAILED: dex rewrite produced no output for ${apk.name}"
                            )
                        } else {
                            patchedDex[entryName] = spoolPatchedDex(tempDir, entryName, bytes)
                            verification.addAll(
                                verifyDex(entryName, bytes, patchedTargets, tempDir)
                            )
                        }
                    }
                }

                if (spoofSignature) {
                    onProgress("Dry run: checking signature spoof in ${apk.name}…")
                    dryRunSignatureSpoof(
                        apk, tempDir, pkg, patchedDex, applied, skipped, verification
                    )
                }

                if (isBase) {
                    basePatchedDex = HashMap(patchedDex)
                }

                if (isBase && (newLabel != null || pkg != null || debuggableBackup)) {
                    onProgress("Dry run: rewriting manifest…")
                    try {
                        val manifest = rewriteManifest(apk, newLabel, pkg, null, stripPairIp = false)
                        var bytes = manifest.bytes
                        if (debuggableBackup) {
                            bytes = ManifestRenamer.setApplicationBooleanFlags(
                                bytes, debuggable = true, allowBackup = true
                            )
                            applied.add("Debuggable + allowBackup would be enabled (AndroidManifest.xml)")
                        }
                        if (newLabel != null) {
                            applied.add("App name would change to \"$newLabel\" (AndroidManifest.xml)")
                        }
                        if (pkg != null) {
                            applied.add("Package ID would change to $pkg (AndroidManifest.xml)")
                        }
                        baseManifestBytes = bytes
                        val identity = try {
                            ManifestRenamer.manifestIdentity(bytes)
                        } catch (_: Throwable) {
                            null
                        }
                        verification.add(
                            if (identity != null) {
                                "AndroidManifest.xml ok: rewritten manifest parses " +
                                    "(package=${identity.packageName})"
                            } else {
                                "AndroidManifest.xml FAILED: rewritten manifest does not parse"
                            }
                        )
                    } catch (t: Throwable) {
                        verification.add(
                            "AndroidManifest.xml FAILED: manifest rewrite threw ${t.message}"
                        )
                    }
                }
            }

            for (f in dexWantedAll) {
                if (f.methodSignature !in found) {
                    skipped.add("${f.methodSignature} — not found in any dex file")
                }
            }

            if (assetWanted.isNotEmpty()) {
                onProgress("Dry run: rewriting assets…")
                val assetApplied = ArrayList<String>()
                val assetSkipped = ArrayList<String>()
                val assetVerification = ArrayList<String>()
                for (apk in inputs) {
                    val here = assetWanted.filter { apkHasEntry(apk, it.assetPath.orEmpty()) }
                    if (here.isNotEmpty()) {
                        val rewritten = patchAssets(apk, here, assetApplied, assetSkipped, assetVerification)
                        if (apk == baseApk) basePatchedAssets = rewritten
                    }
                }
                for (f in assetWanted) {
                    if (inputs.none { apkHasEntry(it, f.assetPath.orEmpty()) }) {
                        assetSkipped.add(
                            "${f.methodSignature} — asset ${f.assetPath} not found in APK bundle"
                        )
                    }
                }
                applied.addAll(assetApplied)
                skipped.addAll(assetSkipped)
                verification.addAll(assetVerification)
            }

            // PairIP manifest parity: resolve what the real patch would do
            // (redirect + component strip) against the base manifest.
            val pairIpTarget = pairIpRedirectTarget(baseApk)
            if (pairIpTarget != null) {
                verification.add(
                    "PairIP redirect preview ok: application would redirect to $pairIpTarget"
                )
            }
            pairIpStripPreview(baseApk)?.let { removed ->
                verification.add("PairIP strip preview: would remove $removed")
            }

            // Full-pipeline parity: the old dry run never repacked or signed,
            // so a green preview could still fail in the real pipeline.
            // Repack the base APK with the captured outputs, sign the temp
            // result, and run the same signature/alignment verification —
            // the output is discarded with tempDir.
            if (basePatchedDex.isNotEmpty() || basePatchedAssets.isNotEmpty() ||
                baseManifestBytes != null
            ) {
                try {
                    val previewAssets = HashMap(basePatchedAssets)
                    baseManifestBytes?.let { previewAssets["AndroidManifest.xml"] = it }
                    val unsigned = File(tempDir, "preview-unsigned.apk")
                    val signed = File(tempDir, "preview-signed.apk")
                    repack(baseApk, unsigned, basePatchedDex, previewAssets, tempDir)
                    signApk(unsigned, signed)
                    verifyApk(signed, verification)
                    verification.add(
                        "preview repack+sign ok: full pipeline (repack, sign, verify) succeeds"
                    )
                } catch (t: Throwable) {
                    if (t is kotlinx.coroutines.CancellationException) throw t
                    verification.add("preview repack/sign FAILED: ${t.message}")
                }
            }

            DryRunResult(applied, skipped, verification)
        } finally {
            tempDir.deleteRecursively()
        }
    }

    /**
     * Dry-run variant of the signature-spoof block: same rewrite + counting,
     * but failures become FAILED verification lines instead of throwing.
     * [patchedDex] carries this APK's already-rewritten dex bytes in/out.
     */
    private fun dryRunSignatureSpoof(
        apk: File,
        tempDir: File,
        pkg: String?,
        patchedDex: MutableMap<String, File>,
        applied: MutableList<String>,
        skipped: MutableList<String>,
        verification: MutableList<String>
    ) {
        val cert = try {
            CertificateReader.read(apk)
        } catch (_: Throwable) {
            null
        }
        val targetPkg = pkg ?: try {
            ManifestRenamer.manifestIdentity(readManifestBytes(apk))?.packageName
        } catch (_: Throwable) {
            null
        }
        if (cert == null || cert.derBase64.isBlank() || targetPkg.isNullOrBlank()) {
            skipped.add(
                "signature spoof (${apk.name}) — could not read the original certificate or package name; toggle skipped"
            )
            return
        }
        var helperInjected = false
        var totalSites = 0
        ZipFile(apk).use { zip ->
            val entries = zip.entries().asSequence()
                .filter {
                    !it.isDirectory &&
                        (isRootDexEntry(it.name) || patchedDex.containsKey(it.name))
                }.toList()
            for (entry in entries) {
                val sourceBytes = patchedDex[entry.name]?.readBytes()
                    ?: zip.getInputStream(entry).use { it.readBytes() }
                val tmp = File(
                    tempDir,
                    "dry_spoof_${entry.name.replace('/', '_').replace('\\', '_')}"
                )
                tmp.writeBytes(sourceBytes)
                try {
                    val head = sourceBytes.copyOfRange(0, minOf(8, sourceBytes.size))
                    val dex = DexFileFactory.loadDexFile(tmp, dexOpcodes(head))
                    val result = SignatureSpoofing.rewriteDex(
                        dex, targetPkg, cert.derBase64, injectHelper = !helperInjected
                    )
                    if (result != null) {
                        patchedDex[entry.name] = spoolPatchedDex(tempDir, entry.name, result.bytes)
                        totalSites += result.sites
                        if (result.helperInjected) helperInjected = true
                        verification.add(
                            "${entry.name} ok: signature spoof would rewrite ${result.sites} " +
                                "PackageManager call site(s)" +
                                if (result.helperInjected) " (+ SignatureSpoofer helper class)" else ""
                        )
                        if (result.remainingSites > 0) {
                            verification.add(
                                "${entry.name} FAILED: ${result.remainingSites} PackageManager " +
                                    "signature call site(s) left unrewritten"
                            )
                        }
                    }
                } catch (t: Throwable) {
                    if (t is kotlinx.coroutines.CancellationException) throw t
                    verification.add(
                        "${entry.name} FAILED: signature spoof dry run threw ${t.message}"
                    )
                } finally {
                    tmp.delete()
                }
            }
        }
        if (totalSites > 0) {
            applied.add(
                "Signature spoof (dry run): would rewrite $totalSites PackageManager " +
                    "signature call site(s) in ${apk.name} for $targetPkg"
            )
        } else {
            skipped.add(
                "signature spoof (${apk.name}) — no PackageManager call sites found"
            )
        }
    }

    suspend fun patch(
        context: Context,
        inputApk: File,
        outputApk: File,
        findings: List<AnalysisResult>,
        renameTo: String? = null,
        newPackage: String? = null,
        installerTarget: String = INSTALLER_PACKAGE,
        spoofSignature: Boolean = false,
        debuggableBackup: Boolean = false,
        securityHardening: Boolean = false,
        onProgress: (String) -> Unit
    ): PatchReport {
        zip64LimitWarning(inputApk)?.let { throw IllegalStateException(it) }
        requireFreeSpaceForPatch(context, outputApk, inputApk.length())
        val wanted = findings.filter { it.patchable }.associateBy { it.methodSignature }
        val newLabel = renameTo?.trim()?.takeIf { it.isNotEmpty() }
        val pkg = newPackage?.trim()?.takeIf { it.isNotEmpty() }
        pkg?.let { ManifestRenamer.packageNameError(it)?.let { error -> throw IllegalStateException(error) } }
        if (wanted.isEmpty() && newLabel == null && pkg == null && !spoofSignature && !debuggableBackup && !securityHardening) {
            throw IllegalStateException("Select a patchable finding, enter a new app name or change the package ID.")
        }
        return patchSingle(
            context, inputApk, outputApk, wanted, newLabel, pkg, onProgress,
            installerTarget = installerTarget, spoofSignature = spoofSignature,
            debuggableBackup = debuggableBackup, securityHardening = securityHardening
        )
    }

    /**
     * Patches the base APK, re-signs every split with the same key, and writes a
     * patched .apks archive plus the individual signed APKs for PackageInstaller.
     */
    suspend fun patchBundle(
        context: Context,
        baseApk: File,
        splits: List<File>,
        outputDir: File,
        findings: List<AnalysisResult>,
        renameTo: String? = null,
        newPackage: String? = null,
        installerTarget: String = INSTALLER_PACKAGE,
        spoofSignature: Boolean = false,
        debuggableBackup: Boolean = false,
        securityHardening: Boolean = false,
        outputStem: String? = null,
        onProgress: (String) -> Unit
    ): BundleReport = withContext(Dispatchers.IO) {
        for (candidate in listOf(baseApk) + splits) {
            zip64LimitWarning(candidate)?.let { throw IllegalStateException(it) }
        }
        requireFreeSpaceForPatch(context, outputDir, baseApk.length() + splits.sumOf { it.length() })
        val wanted = findings.filter { it.patchable }.associateBy { it.methodSignature }
        val newLabel = renameTo?.trim()?.takeIf { it.isNotEmpty() }
        val pkg = newPackage?.trim()?.takeIf { it.isNotEmpty() }
        pkg?.let { ManifestRenamer.packageNameError(it)?.let { error -> throw IllegalStateException(error) } }
        if (wanted.isEmpty() && newLabel == null && pkg == null && !spoofSignature && !debuggableBackup && !securityHardening) {
            throw IllegalStateException("Select a patchable finding, enter a new app name or change the package ID.")
        }

        outputDir.mkdirs()
        val stamp = System.currentTimeMillis()
        val apks = ArrayList<File>()
        val created = ArrayList<File>()
        val anyPairIp = wanted.values.any { isPairIpFinding(it) }

        // Put each finding in the APK that actually owns it. ABI splits
        // commonly carry libpairipcore.so while the PairIP dex classes and
        // manifest live in the base APK, and dynamic-feature splits can carry
        // whole DEX gates of their own — those must be patched in the split
        // that contains their class, not silently skipped against the base.
        val allBundleApks = listOf(baseApk) + splits
        val dexFindings = wanted.values.filter {
            it.assetPath.isNullOrEmpty() && it.patchEngine == null
        }
        fun hasUnambiguousOwner(f: AnalysisResult): Boolean {
            val named = f.sourceApkName ?: return false
            return allBundleApks.count { it.name == named } == 1
        }
        // Class-presence fallback is only needed for owner-less findings
        // (saved histories from before the owner stamp existed); scanning
        // every dex in the bundle for a stamp that is already present would
        // be wasted work on large bundles.
        val classTypesByApk: Map<File, Set<String>> =
            if (splits.isEmpty() ||
                (dexFindings.all { hasUnambiguousOwner(it) } &&
                    dexFindings.none { it.callerPatchable })
            ) {
                emptyMap()
            } else {
                val routeTempDir = File(context.cacheDir, "route_$stamp")
                try {
                    routeTempDir.mkdirs()
                    allBundleApks.associateWith { apk ->
                        val types = HashSet<String>()
                        runCatching {
                            eachDex(apk, routeTempDir, dexFindings.mapNotNull { it.dexEntry.takeIf { e -> e.isNotEmpty() } }.toSet()) { dex, _ ->
                                dex.classes.forEach { types.add(it.type) }
                            }
                        }
                        types
                    }
                } finally {
                    routeTempDir.deleteRecursively()
                }
            }
        val baseWanted = LinkedHashMap<String, AnalysisResult>()
        val splitWanted = HashMap<File, LinkedHashMap<String, AnalysisResult>>()
        for ((sig, f) in wanted) {
            val assetPath = f.assetPath
            if (f.callerPatchable && assetPath.isNullOrEmpty() && f.patchEngine == null) {
                // The gate may live in another APK; the patch lands in the
                // APK that defines the app-owned caller class.
                val callerClass = f.callerSignatures.firstOrNull()?.substringBefore("->")
                val owner = callerClass?.let { cc ->
                    allBundleApks.firstOrNull { apk ->
                        classTypesByApk[apk]?.contains(cc) == true
                    }
                } ?: bundleDexOwner(f, baseApk, splits, classTypesByApk)
                if (owner == baseApk) {
                    baseWanted[sig] = f
                } else {
                    splitWanted.getOrPut(owner) { LinkedHashMap() }[sig] = f
                }
            } else if (assetPath.isNullOrEmpty() && f.patchEngine == null) {
                val owner = bundleDexOwner(f, baseApk, splits, classTypesByApk)
                if (owner == baseApk) {
                    baseWanted[sig] = f
                } else {
                    splitWanted.getOrPut(owner) { LinkedHashMap() }[sig] = f
                }
            } else if (!assetPath.isNullOrEmpty() && apkHasEntry(baseApk, assetPath)) {
                baseWanted[sig] = f
            } else {
                val owner = splits.firstOrNull {
                    !assetPath.isNullOrEmpty() && apkHasEntry(it, assetPath)
                }
                if (owner != null) {
                    splitWanted.getOrPut(owner) { LinkedHashMap() }[sig] = f
                } else {
                    // Keep missing entries on the base so the report records the skip.
                    baseWanted[sig] = f
                }
            }
        }

        val applied = ArrayList<String>()
        val skipped = ArrayList<String>()
        val verification = ArrayList<String>()
        val bundleEntryHashes = LinkedHashMap<String, String>()

        try {
            val baseHasPairIpManifest = anyPairIp && pairIpManifestNeedsPatch(baseApk)
            val patchBase = baseWanted.isNotEmpty() || newLabel != null || pkg != null ||
                baseHasPairIpManifest || spoofSignature || debuggableBackup || securityHardening
            val baseOut = File(outputDir, "base-$stamp.apk")
            val report: PatchReport
            if (patchBase) {
                onProgress("Patching base APK…")
                report = patchSingle(
                    context,
                    baseApk,
                    baseOut,
                    baseWanted,
                    newLabel,
                    pkg,
                    onProgress,
                    installerTarget = installerTarget,
                    pairIpRequested = anyPairIp,
                    spoofSignature = spoofSignature,
                    debuggableBackup = debuggableBackup, securityHardening = securityHardening
                )
                applied.addAll(report.applied)
                skipped.addAll(report.skipped)
                verification.addAll(report.verification)
                report.entryHashes.forEach { (name, hash) ->
                    bundleEntryHashes["${baseOut.name}/$name"] = hash
                }
            } else {
                onProgress("Re-signing base APK…")
                resign(context, baseApk, baseOut, null)
                val check = ArrayList<String>()
                verifyApk(baseOut, check)
                verifyManifestParses(context, baseOut, check)
                verification.addAll(check)
                changedEntryHashes(baseApk, baseOut).forEach { (name, hash) ->
                    bundleEntryHashes["${baseOut.name}/$name"] = hash
                }
                report = PatchReport(emptyList(), emptyList(), check, baseOut.absolutePath)
            }
            apks.add(baseOut)
            created.add(baseOut)

            splits.forEachIndexed { index, split ->
                val out = File(outputDir, "split-${index + 1}-$stamp.apk")
                val splitFindings = splitWanted[split]
                val needsSplitPatch = spoofSignature || debuggableBackup || securityHardening || (!splitFindings.isNullOrEmpty() &&
                    splitFindings.values.any { f ->
                        f.patchEngine != PairIpNativePatcher.PATCH_ENGINE ||
                            nativeAssetRequiresLocalPatch(split, f.assetPath.orEmpty())
                    })
                if (!needsSplitPatch) {
                    onProgress("Re-signing split ${index + 1}/${splits.size}…")
                    resign(context, split, out, pkg)
                    val check = ArrayList<String>()
                    verifyApk(out, check)
                    verifyManifestParses(context, out, check)
                    changedEntryHashes(split, out).forEach { (name, hash) ->
                        bundleEntryHashes["${out.name}/$name"] = hash
                    }
                    verification.addAll(check.map { "split ${split.name}: $it" })
                    if (!splitFindings.isNullOrEmpty()) {
                        for (f in splitFindings.values) {
                            skipped.add(
                                "split ${split.name}: ${f.methodSignature} — native bytes unchanged " +
                                    "(no inline syscall rewrite matched); PairIP manifest redirect is handled " +
                                    "in the base APK"
                            )
                        }
                    }
                } else {
                    onProgress("Patching split ${index + 1}/${splits.size}…")
                    val splitReport = patchSingle(
                        context,
                        split,
                        out,
                        splitFindings ?: emptyMap(),
                        null,
                        pkg,
                        onProgress,
                        installerTarget = installerTarget,
                        pairIpRequested = anyPairIp,
                        spoofSignature = spoofSignature,
                        debuggableBackup = debuggableBackup, securityHardening = securityHardening
                    )
                    val tag = "split ${split.name}"
                    applied.addAll(splitReport.applied.map { "$tag: $it" })
                    skipped.addAll(splitReport.skipped.map { "$tag: $it" })
                    verification.addAll(splitReport.verification.map { "$tag: $it" })
                    splitReport.entryHashes.forEach { (name, hash) ->
                        bundleEntryHashes["${out.name}/$name"] = hash
                    }
                }
                apks.add(out)
                created.add(out)
            }

            onProgress("Packaging patched .apks archive…")
            val archive = File(outputDir, patchedOutputName(outputStem, stamp, "apks"))
            created.add(archive)
            writeApksArchive(
                archive,
                apks,
                listOf("base.apk") + splits.map { it.name }
            )

            val merged = report.copy(
                applied = applied,
                skipped = skipped,
                verification = verification,
                output = archive.absolutePath,
                sourceSha256 = sha256HexOfFile(baseApk),
                outputSha256 = sha256HexOfFile(archive),
                entryHashes = bundleEntryHashes
            )
            BundleReport(apks, archive, merged)
        } catch (t: Throwable) {
            created.forEach { runCatching { it.delete() } }
            throw t
        }
    }

    /**
     * Parses the .NET method token encoded at the end of a per-method
     * finding signature (`...#0x06000012`). Returns null for legacy
     * whole-assembly findings, which patch every candidate.
     */
    internal fun dotNetTokenOf(signature: String): Int? =
        signature.substringAfter('#', "").removePrefix("0x").toIntOrNull(16)

    private fun isPairIpFinding(f: AnalysisResult): Boolean =
        f.type == AnalysisResult.Type.PAIRIP_GUARD || f.type == AnalysisResult.Type.PAIRIP_NATIVE

    /**
     * Which APK in a bundle owns a DEX finding. The scanner stamps each
     * finding with the file it was found in ([AnalysisResult.sourceApkName]),
     * which is authoritative when it matches exactly one bundle entry.
     * Findings saved by older builds have no owner stamp; for those, fall back
     * to locating the finding's class type across the bundle. Anything still
     * unresolved stays with the base APK, whose patch report records the skip.
     */
    internal fun bundleDexOwner(
        finding: AnalysisResult,
        baseApk: File,
        splits: List<File>,
        classTypesByApk: Map<File, Set<String>> = emptyMap()
    ): File {
        val allApks = listOf(baseApk) + splits
        val named = finding.sourceApkName
        if (!named.isNullOrBlank()) {
            val byName = allApks.filter { it.name == named }
            if (byName.size == 1) return byName[0]
        }
        val classType = finding.classType
        if (!classType.isNullOrBlank()) {
            if (classTypesByApk[baseApk]?.contains(classType) == true) return baseApk
            val inSplit = splits.firstOrNull { classTypesByApk[it]?.contains(classType) == true }
            if (inSplit != null) return inSplit
        }
        return baseApk
    }

    private fun apkHasEntry(apk: File, path: String): Boolean = try {
        ZipFile(apk).use { it.getEntry(path) != null }
    } catch (_: Throwable) {
        false
    }

    /**
     * True when a PairIP native ELF finding actually needs its bytes rewritten
     * in this APK. A redirect-only finding (`libpairipcore.so` without an inline
     * syscall match) is already handled by redirecting the base manifest.
     * Missing/unreadable entries return true so patchSingle records the skip.
     */
    private fun nativeAssetRequiresLocalPatch(apk: File, path: String): Boolean = try {
        ZipFile(apk).use { zip ->
            val entry = zip.getEntry(path) ?: return true
            val bytes = zip.getInputStream(entry).use { it.readBytes() }
            PairIpNativePatcher.inspect(bytes).patchable
        }
    } catch (_: Throwable) {
        true
    }

    /**
     * Merges a split bundle (base + splits from a .apks/.xapk) into a single
     * standalone signed APK using [ApkMerger]'s plan: base entries win,
     * split dexes are renumbered, split libs/assets/resources are copied,
     * split manifests/resource tables are skipped. Best effort for
     * split-only resources (they cannot resolve without an aapt2 relink).
     */
    suspend fun mergeBundle(
        context: Context,
        baseApk: File,
        splits: List<File>,
        outputApk: File,
        onProgress: (String) -> Unit
    ): PatchReport = withContext(Dispatchers.IO) {
        val inputs = listOf(baseApk) + splits
        for (candidate in inputs) {
            zip64LimitWarning(candidate)?.let { throw IllegalStateException(it) }
        }
        val totalBytes = inputs.sumOf { it.length() }
        // No size gate needed: the repacker is Zip64-capable (writeZip).
        requireFreeSpaceForPatch(context, outputApk, totalBytes)
        val plan = ApkMerger.plan(baseApk, splits)

        val tempDir: File = File(
            context.cacheDir,
            "merge_${System.currentTimeMillis()}_${UUID.randomUUID().toString().take(8)}"
        ).apply { mkdirs() }
        try {
            onProgress("Merging ${splits.size} split(s) into ${baseApk.name}…")
            val unsigned = File(tempDir, "merged-unsigned.apk")
            val zips = inputs.map { ZipFile(it) }
            try {
                val outEntries = ArrayList<OutEntry>()
                var counter = 0
                for (planned in plan.entries) {
                    val zip = zips[planned.sourceIndex]
                    val entry = zip.getEntry(planned.sourceEntry) ?: continue
                    val name = planned.outputName
                    val forceStored = entry.method == ZipEntry.STORED ||
                        name == "resources.arsc" || name.endsWith(".so")
                    if (forceStored) {
                        val alignment = if (name.endsWith(".so")) SO_ALIGNMENT_BYTES else 4
                        val (storedTime, storedDate) = dosTimeDateFromMillis(entry.time)
                        outEntries.add(
                            OutEntry(
                                name, ZipEntry.STORED, alignment,
                                entry.crc, entry.size, entry.size,
                                dosTime = storedTime, dosDate = storedDate
                            ) { zip.getInputStream(entry) }
                        )
                    } else {
                        val tmp: File = File(tempDir, "compressed_${counter++}")
                        val crc = CRC32()
                        var size = 0L
                        FileOutputStream(tmp).use { fos ->
                            val deflater = Deflater(Deflater.DEFAULT_COMPRESSION, true)
                            try {
                                val dos = DeflaterOutputStream(fos, deflater, 64 * 1024)
                                zip.getInputStream(entry).use { input ->
                                    val buf = ByteArray(64 * 1024)
                                    while (true) {
                                        val n = input.read(buf)
                                        if (n < 0) break
                                        crc.update(buf, 0, n)
                                        size += n
                                        dos.write(buf, 0, n)
                                    }
                                }
                                dos.finish()
                                dos.flush()
                            } finally {
                                deflater.end()
                            }
                        }
                        val (deflatedTime, deflatedDate) = dosTimeDateFromMillis(entry.time)
                        outEntries.add(
                            OutEntry(
                                name, ZipEntry.DEFLATED, 0, crc.value, tmp.length(), size,
                                dosTime = deflatedTime, dosDate = deflatedDate
                            ) { tmp.inputStream() }
                        )
                    }
                }
                writeZip(unsigned, outEntries)
            } finally {
                zips.forEach { runCatching { it.close() } }
            }

            onProgress("Signing merged APK…")
            outputApk.parentFile?.mkdirs()
            signApk(unsigned, outputApk)

            val verification = ArrayList<String>()
            verifyApk(outputApk, verification)
            verifyManifestParses(context, outputApk, verification)

            val identity = try {
                ManifestRenamer.manifestIdentity(readManifestBytes(baseApk))
            } catch (_: Throwable) {
                null
            }
            val applied = ArrayList<String>()
            applied.add(
                "Merged ${baseApk.name} + ${splits.size} split(s) into ${outputApk.name} " +
                    "(${plan.entries.size} entries)"
            )
            applied.add(
                "Dex files: ${plan.dexCount} total, ${plan.splitDexCount} merged from splits (renumbered)"
            )
            if (plan.skippedConflicts.isNotEmpty()) {
                applied.add(
                    "${plan.skippedConflicts.size} conflicting entr(ies) kept from base: " +
                        plan.skippedConflicts.take(6).joinToString(", ")
                )
            }
            val skipped = ArrayList<String>()
            skipped.add(
                "Split manifests/resources.arsc left out (${plan.skippedSplitInternals} entries): " +
                    "split-only resources may not resolve in the merged APK (best-effort merge; " +
                    "aapt2 relink would be needed for full fidelity)"
            )
            PatchReport(
                applied = applied,
                skipped = skipped,
                verification = verification,
                output = outputApk.absolutePath,
                packageName = identity?.packageName ?: "",
                sourceSha256 = sha256HexOfFile(baseApk),
                outputSha256 = sha256HexOfFile(outputApk),
                entryHashes = changedEntryHashes(baseApk, outputApk)
            )
        } finally {
            tempDir.deleteRecursively()
        }
    }

    private suspend fun patchSingle(
        context: Context,
        inputApk: File,
        outputApk: File,
        wanted: Map<String, AnalysisResult>,
        newLabel: String?,
        newPackage: String?,
        onProgress: (String) -> Unit,
        pairIpRequested: Boolean = wanted.values.any { isPairIpFinding(it) },
        installerTarget: String = INSTALLER_PACKAGE,
        spoofSignature: Boolean = false,
        debuggableBackup: Boolean = false,
        securityHardening: Boolean = false
    ): PatchReport = withContext(Dispatchers.IO) {
        val tempDir = File(
            context.cacheDir,
            "patch_${System.currentTimeMillis()}_${UUID.randomUUID().toString().take(8)}"
        )
        tempDir.mkdirs()
        val unsigned = File(tempDir, "unsigned.apk")

        val applied = ArrayList<String>()
        val skipped = ArrayList<String>()
        val verification = ArrayList<String>()
        val patchedDex = HashMap<String, File>()
        val patchedAssets = HashMap<String, ByteArray>()
        val found = HashSet<String>()
        val appliedCallerGates = HashSet<String>()
        val hasNestedAsset = { f: AnalysisResult ->
            !f.assetPath.isNullOrEmpty() || f.patchEngine != null
        }
        val dexWanted = wanted.filterValues { !hasNestedAsset(it) }
        val assetWanted = wanted.values.filter { hasNestedAsset(it) }

        val originalCert = certificateForSignatureHash(dexWanted, inputApk)

        try {
            onProgress("Planning surgical patches…")

            if (dexWanted.isNotEmpty()) {
                eachDex(inputApk, tempDir, dexWanted.values.mapNotNull { it.dexEntry.takeIf { e -> e.isNotEmpty() } }.toSet()) { dex, entryName ->
                    if (memoryPressureStop(context)) {
                        throw IllegalStateException(
                            "Memory is nearly full while rewriting dex; close other apps and retry."
                        )
                    }
                    val targets = inspectDex(
                        dex, dexWanted, originalCert, installerTarget, found
                    )
                    if (targets.isEmpty()) return@eachDex

                    for (t in targets) {
                        found.add(t.signature)
                        t.gateSignature?.let { found.add(it) }
                        if (t.strategy == Strategy.SKIP) {
                            skipped.add("${t.signature} — ${t.detail}")
                        }
                    }

                    val applicable = targets.filter { it.strategy != Strategy.SKIP }
                    if (applicable.isEmpty()) return@eachDex

                    onProgress("Rewriting $entryName (${applicable.size} method(s))…")
                    val patchedTargets = ArrayList<Target>()
                    val bytes = patchDex(dex, applicable, applied, skipped, patchedTargets)
                        ?: return@eachDex
                    patchedDex[entryName] = spoolPatchedDex(tempDir, entryName, bytes)
                    for (t in patchedTargets) {
                        t.gateSignature?.let { appliedCallerGates.add(it) }
                    }

                    val check = verifyDex(entryName, bytes, patchedTargets, tempDir)
                    verification.addAll(check)
                    val failures = check.filter { it.contains("FAILED") }
                    if (failures.isNotEmpty()) {
                        throw IllegalStateException(
                            "Patched dex failed verification: $entryName\n" +
                                failures.take(6).joinToString("\n")
                        )
                    }
                }

                for ((sig, f) in dexWanted) {
                    if (sig !in found) {
                        skipped.add("$sig — not found in any dex file")
                    } else if (f.callerPatchable && f.thirdParty &&
                        sig !in appliedCallerGates
                    ) {
                        skipped.add(
                            "$sig — no app-owned call site with a captured boolean result in this APK"
                        )
                    }
                }
            }

            if (spoofSignature) {
                // Route PackageManager signature checks through the injected
                // SignatureSpoofer helper so self-certificate checks still
                // pass after re-signing. Operates on top of any dex patch
                // already produced above (patchedDex wins over the original).
                onProgress("Injecting signature spoof…")
                val cert = try {
                    CertificateReader.read(inputApk)
                } catch (_: Throwable) {
                    null
                }
                val targetPkg = newPackage ?: try {
                    ManifestRenamer.manifestIdentity(readManifestBytes(inputApk))?.packageName
                } catch (_: Throwable) {
                    null
                }
                if (cert == null || cert.derBase64.isBlank() || targetPkg.isNullOrBlank()) {
                    skipped.add(
                        "signature spoof — could not read the original certificate or package name; toggle skipped"
                    )
                } else {
                    var helperInjected = false
                    var totalSites = 0
                    val spoofFailures = ArrayList<String>()
                    ZipFile(inputApk).use { zip ->
                        val entries = zip.entries().asSequence()
                            .filter {
                                !it.isDirectory &&
                                    (isRootDexEntry(it.name) || patchedDex.containsKey(it.name))
                            }.toList()
                        for (entry in entries) {
                            val sourceBytes = patchedDex[entry.name]?.readBytes()
                                ?: zip.getInputStream(entry).use { it.readBytes() }
                            val tmp = File(
                                tempDir,
                                "spoof_${entry.name.replace('/', '_').replace('\\', '_')}"
                            )
                            tmp.writeBytes(sourceBytes)
                            try {
                                val head = sourceBytes.copyOfRange(0, minOf(8, sourceBytes.size))
                                val dex = DexFileFactory.loadDexFile(tmp, dexOpcodes(head))
                                val result = SignatureSpoofing.rewriteDex(
                                    dex, targetPkg, cert.derBase64,
                                    injectHelper = !helperInjected
                                )
                                if (result != null) {
                                    patchedDex[entry.name] = spoolPatchedDex(tempDir, entry.name, result.bytes)
                                    totalSites += result.sites
                                    if (result.helperInjected) helperInjected = true
                                    verification.add(
                                        "${entry.name} ok: signature spoof rewrote ${result.sites} " +
                                            "PackageManager call site(s)" +
                                            if (result.helperInjected) " (+ SignatureSpoofer helper class)" else ""
                                    )
                                    if (result.remainingSites > 0) {
                                        spoofFailures.add(
                                            "${entry.name}: ${result.remainingSites} PackageManager " +
                                                "signature call site(s) left unrewritten"
                                        )
                                    }
                                }
                            } catch (t: Throwable) {
                                if (t is kotlinx.coroutines.CancellationException) throw t
                                spoofFailures.add("${entry.name}: ${t.message ?: t.toString()}")
                            } finally {
                                tmp.delete()
                            }
                        }
                    }
                    if (spoofFailures.isNotEmpty()) {
                        throw IllegalStateException(
                            "Signature spoof failed verification: " +
                                spoofFailures.take(6).joinToString("\n")
                        )
                    }
                    if (totalSites > 0) {
                        applied.add(
                            "Signature spoof: rewrote $totalSites PackageManager signature call " +
                                "site(s) through SignatureSpoofer for $targetPkg " +
                                "(original cert ${cert.sha256.take(16)}…)"
                        )
                    } else {
                        skipped.add(
                            "signature spoof — no PackageManager.getPackageInfo/getPackageArchiveInfo/checkSignatures call sites found"
                        )
                    }
                }
            }

            if (assetWanted.isNotEmpty()) {
                onProgress("Rewriting embedded assets (${assetWanted.size} finding(s))…")
                patchedAssets.putAll(patchAssets(inputApk, assetWanted, applied, skipped, verification))
            }

            // Legacy PairIP builds (plain-dex com/pairip/licensecheck flow)
            // are fully neutralised by the DEX patch: the manifest wrapper
            // becomes a harmless pass-through, so the binary manifest is left
            // untouched to avoid launch-breaking manifest rewrites.
            val legacyPairIpDex = pairIpRequested &&
                PairIpManifestRedirect.hasLegacyLicenseDex(inputApk)
            val redirectTarget = if (pairIpRequested && !legacyPairIpDex) {
                pairIpRedirectTarget(inputApk)
            } else {
                null
            }
            if (newLabel != null || newPackage != null || redirectTarget != null || pairIpRequested || debuggableBackup || securityHardening) {
                if (newLabel != null) onProgress("Renaming app to \"$newLabel\"…")
                if (newPackage != null) onProgress("Changing package ID to $newPackage…")
                if (redirectTarget != null) onProgress("Redirecting PairIP startup to $redirectTarget…")
                if (debuggableBackup) onProgress("Enabling debuggable + allowBackup…")
                if (securityHardening) onProgress("Applying selected manifest security hardening…")
                val manifest = rewriteManifest(
                    inputApk,
                    newLabel,
                    newPackage,
                    redirectTarget,
                    stripPairIp = pairIpRequested && !legacyPairIpDex
                )
                val manifestChanged = newLabel != null || newPackage != null ||
                    manifest.redirectedTo != null ||
                    manifest.removedComponents.isNotEmpty() ||
                    manifest.removedAppComponentFactory != null
                if (manifestChanged) {
                    patchedAssets["AndroidManifest.xml"] = manifest.bytes
                }
                if (newPackage != null) {
                    // Clone side-by-side: FileProvider path files that spell
                    // out the old package (plaintext XML only; compiled
                    // binary resources reference the authority fixed in the
                    // manifest above) follow the package rename.
                    val oldPackage = try {
                        ManifestRenamer.manifestIdentity(readManifestBytes(inputApk))?.packageName
                    } catch (_: Throwable) {
                        null
                    }
                    if (!oldPackage.isNullOrBlank()) {
                        patchedAssets.putAll(
                            patchedFilePathsXml(inputApk, oldPackage, newPackage, applied)
                        )
                    }
                }
                if (newLabel != null) applied.add("App name → \"$newLabel\" (AndroidManifest.xml)")
                if (newPackage != null) applied.add("Package ID → $newPackage (AndroidManifest.xml)")
                if (manifest.redirectedTo != null) {
                    applied.add(
                        "PairIP startup wrapper ${manifest.redirectedFrom} → " +
                            "${manifest.redirectedTo} (AndroidManifest.xml)"
                    )
                }
                if (manifest.removedAppComponentFactory != null) {
                    applied.add(
                        "PairIP component factory ${manifest.removedAppComponentFactory} removed " +
                            "(AndroidManifest.xml)"
                    )
                }
                if (manifest.removedComponents.isNotEmpty()) {
                    applied.add(
                        "PairIP manifest component(s) removed: " +
                            manifest.removedComponents.joinToString(", ") +
                            " (AndroidManifest.xml)"
                    )
                }
                if (securityHardening) {
                    val hardened = ManifestRenamer.setApplicationBooleanFlags(
                        manifest.bytes, debuggable = false, allowBackup = false,
                        usesCleartextTraffic = false
                    )
                    if (!hardened.contentEquals(manifest.bytes)) {
                        patchedAssets["AndroidManifest.xml"] = hardened
                        applied.add("Security hardening: debuggable=false, allowBackup=false, usesCleartextTraffic=false")
                    } else {
                        patchedAssets["AndroidManifest.xml"] = manifest.bytes
                        applied.add("Security hardening flags already set or manifest unchanged")
                    }
                }
                if (debuggableBackup) {
                    val flagBase = if (securityHardening) {
                        ManifestRenamer.setApplicationBooleanFlags(
                            manifest.bytes, debuggable = false, allowBackup = false,
                            usesCleartextTraffic = false
                        )
                    } else manifest.bytes
                    val flagged = ManifestRenamer.setApplicationBooleanFlags(
                        flagBase, debuggable = true, allowBackup = true
                    )
                    if (!flagged.contentEquals(manifest.bytes)) {
                        patchedAssets["AndroidManifest.xml"] = flagged
                        applied.add("Debuggable + allowBackup enabled (AndroidManifest.xml)")
                    } else {
                        if (!manifestChanged) {
                            // Force a repack so a debuggable-only patch still
                            // re-signs instead of failing "nothing patched".
                            patchedAssets["AndroidManifest.xml"] = manifest.bytes
                        }
                        applied.add("Debuggable + allowBackup already enabled (AndroidManifest.xml)")
                    }
                }
            }

            if (patchedDex.isEmpty() && patchedAssets.isEmpty()) {
                throw IllegalStateException("Nothing could be patched:\n" + skipped.take(8).joinToString("\n"))
            }

            onProgress("Repacking APK…")
            repack(inputApk, unsigned, patchedDex, patchedAssets, tempDir)

            onProgress("Signing APK…")
            outputApk.parentFile?.mkdirs()
            signApk(unsigned, outputApk)

            onProgress("Verifying signature…")
            verifyApk(outputApk, verification)
            verifyManifestParses(context, outputApk, verification)
            if (!newPackage.isNullOrBlank()) {
                val oldPkg = try {
                    ManifestRenamer.manifestIdentity(readManifestBytes(inputApk))?.packageName
                } catch (_: Throwable) {
                    null
                }
                if (!oldPkg.isNullOrBlank() && oldPkg != newPackage) {
                    val refs = binaryXmlPackageRefs(inputApk, oldPkg)
                    if (refs.isNotEmpty()) {
                        verification.add(
                            "WARNING: binary XML still references the old package in " +
                                refs.joinToString(", ") +
                                " — FileProvider/backup rules may break after the rename " +
                                "(plaintext XML was rewritten, compiled AXML was not)."
                        )
                    }
                }
            }
            if (patchedAssets.isNotEmpty()) {
                verifyAssets(outputApk, patchedAssets, verification)
            }

            onProgress("Hashing changed entries…")
            val changedHashes = changedEntryHashes(inputApk, outputApk)

            onProgress("Patched, verified and signed")
            PatchReport(
                applied, skipped, verification, outputApk.absolutePath,
                sourceSha256 = sha256HexOfFile(inputApk),
                outputSha256 = sha256HexOfFile(outputApk),
                entryHashes = changedHashes
            )
        } catch (t: Throwable) {
            outputApk.delete()
            throw t
        } finally {
            tempDir.deleteRecursively()
        }
    }

    private data class ManifestOutcome(
        val bytes: ByteArray,
        val redirectedFrom: String? = null,
        val redirectedTo: String? = null,
        val removedComponents: List<String> = emptyList(),
        val removedAppComponentFactory: String? = null
    )

    private fun rewriteManifest(
        inputApk: File,
        newLabel: String?,
        newPackage: String?,
        redirectPairIpTo: String? = null,
        stripPairIp: Boolean = false
    ): ManifestOutcome {
        val raw = readManifestBytes(inputApk)
        return try {
            var out = raw
            if (newLabel != null) out = ManifestRenamer.rename(out, newLabel)
            if (newPackage != null) out = ManifestRenamer.renamePackage(out, newPackage)
            var from: String? = null
            var to: String? = null
            if (redirectPairIpTo != null && !hasPairIpVmEncryptionGate(out)) {
                val redirected = ManifestRenamer.redirectPairIpApplication(out, redirectPairIpTo)
                if (redirected != null) {
                    out = redirected.bytes
                    from = redirected.from
                    to = redirected.to
                }
            }
            var removedComponents: List<String> = emptyList()
            var removedFactory: String? = null
            if (stripPairIp && !hasPairIpVmEncryptionGate(out)) {
                val cleanup = try {
                    ManifestRenamer.stripPairIpComponents(out)
                } catch (_: Throwable) {
                    null
                }
                if (cleanup != null) {
                    out = cleanup.bytes
                    removedComponents = cleanup.removedComponents
                    removedFactory = cleanup.removedAppComponentFactory
                }
            }
            ManifestOutcome(out, from, to, removedComponents, removedFactory)
        } catch (t: Throwable) {
            throw IllegalStateException("Could not rewrite app manifest: ${t.message}")
        }
    }

    /**
     * Rewrites old-package occurrences in plaintext `file_paths.xml`
     * entries (FileProvider path configs shipped as text XML) for cloned
     * packages. Compiled binary resources are skipped: they carry no
     * package literals (the authority collision is fixed in the manifest
     * by [ManifestRenamer.renamePackage]).
     */
    private fun patchedFilePathsXml(
        inputApk: File,
        oldPackage: String,
        newPackage: String,
        applied: MutableList<String>
    ): Map<String, ByteArray> {
        if (oldPackage.isBlank() || oldPackage == newPackage) return emptyMap()
        val out = LinkedHashMap<String, ByteArray>()
        try {
            ZipFile(inputApk).use { zip ->
                val entries = zip.entries()
                while (entries.hasMoreElements()) {
                    val entry = entries.nextElement()
                    if (entry.isDirectory) continue
                    if (!entry.name.substringAfterLast('/').equals("file_paths.xml", ignoreCase = true)) {
                        continue
                    }
                    if (entry.size <= 0L || entry.size > 1024L * 1024L) continue
                    val bytes = try {
                        zip.getInputStream(entry).use { it.readBytes() }
                    } catch (_: Throwable) {
                        continue
                    }
                    val text = String(bytes, Charsets.UTF_8)
                    // Plaintext XML only (compiled resources are binary AXML).
                    if (!text.trimStart().startsWith("<")) continue
                    if (!text.contains(oldPackage)) continue
                    out[entry.name] = text.replace(oldPackage, newPackage)
                        .toByteArray(Charsets.UTF_8)
                    applied.add(
                        "FileProvider paths ${entry.name}: $oldPackage → $newPackage"
                    )
                }
            }
        } catch (_: Throwable) {
            // Advisory rewrite: failures here must not fail the patch.
            return emptyMap()
        }
        return out
    }

    private fun readManifestBytes(apk: File): ByteArray = try {
        ZipFile(apk).use { zip ->
            val entry = zip.getEntry("AndroidManifest.xml")
                ?: throw IllegalStateException("APK has no AndroidManifest.xml")
            zip.getInputStream(entry).use { it.readBytes() }
        }
    } catch (t: Throwable) {
        throw IllegalStateException("Could not read AndroidManifest.xml: ${t.message}")
    }

    private fun pairIpRedirectTarget(apk: File): String? = try {
        PairIpManifestRedirect.redirectTarget(apk)
    } catch (_: Throwable) {
        null
    }

    /**
     * Dry-run of PairIP manifest stripping for the confirmation gate:
     * returns a human-readable list of what stripping WOULD remove from
     * [apk]'s manifest, or null when stripping would remove nothing (or
     * must not run: legacy license-dex builds, VM-encryption builds).
     * Mirrors the guards in rewriteManifest.
     */
    fun pairIpStripPreview(apk: File): String? = try {
        if (PairIpManifestRedirect.hasLegacyLicenseDex(apk)) {
            null
        } else {
            val manifest = readManifestBytes(apk)
            if (hasPairIpVmEncryptionGate(manifest)) {
                null
            } else {
                val cleanup = ManifestRenamer.stripPairIpComponents(manifest)
                val parts = ArrayList<String>()
                cleanup?.removedComponents?.let { parts.addAll(it) }
                cleanup?.removedAppComponentFactory?.let { parts.add("appComponentFactory $it") }
                parts.takeIf { it.isNotEmpty() }?.joinToString(", ")
            }
        }
    } catch (_: Throwable) {
        null
    }

    /**
     * True when the PairIP manifest edits (wrapper redirect and PairIP
     * component cleanup) should apply to this APK. Legacy builds with the
     * plain-dex `com/pairip/licensecheck` flow and VM-encryption key-import
     * builds must keep their manifest untouched: the former is neutralised in
     * the DEX and the latter needs its PairIP startup components to load.
     */
    private fun pairIpManifestNeedsPatch(apk: File): Boolean {
        if (PairIpManifestRedirect.hasLegacyLicenseDex(apk)) return false
        return try {
            val manifest = readManifestBytes(apk)
            !hasPairIpVmEncryptionGate(manifest) &&
                (pairIpRedirectTarget(apk) != null ||
                    ManifestRenamer.stripPairIpComponents(manifest) != null)
        } catch (_: Throwable) {
            false
        }
    }

    /**
     * Modern PairIP VM-encryption builds install
     * `com.pairip.vmencryption.KeyImportAppComponentFactory` and keep the real
     * app bytecode AES-GCM-encrypted behind a Play/Keystore key-import gate.
     * Removing that factory or the startup components does not bypass the key
     * gate; it prevents the real components from loading at all. Keep those
     * declarations intact for such builds.
     */
    internal fun hasPairIpVmEncryptionGate(manifest: ByteArray): Boolean {
        val marker = "com.pairip.vmencryption."
        // String pools use either UTF-8 (ASCII bytes here) or UTF-16LE
        // (older aapt), so scan for both encodings of the class prefix.
        return containsBytes(manifest, marker.toByteArray(Charsets.US_ASCII)) ||
            containsBytes(manifest, marker.toByteArray(Charsets.UTF_16LE))
    }

    private fun containsBytes(haystack: ByteArray, needle: ByteArray): Boolean {
        if (needle.isEmpty()) return true
        if (haystack.size < needle.size) return false
        outer@ for (i in 0..haystack.size - needle.size) {
            for (j in needle.indices) {
                if (haystack[i + j] != needle[j]) continue@outer
            }
            return true
        }
        return false
    }

    // ---------------------------------------------------------------------
    /**
     * Embedded binary / script rewrites:
     *  - PairIP native ELF (`lib/<abi>/libpairipcore*.so`)
     *  - managed .NET assemblies (IL)
     *  - plain JavaScript bundles
     */
    // ---------------------------------------------------------------------

    private fun planAssets(
        baseApk: File,
        apks: List<File>,
        targets: List<AnalysisResult>
    ): List<PlannedPatch> {
        val out = ArrayList<PlannedPatch>()
        for ((path, findings) in targets.groupBy { it.assetPath.orEmpty() }) {
            var bytes: ByteArray? = null
            var readError: String? = null
            for (apk in apks) {
                try {
                    ZipFile(apk).use { zip ->
                        val entry = zip.getEntry(path)
                        if (entry != null) {
                            bytes = zip.getInputStream(entry).use { it.readBytes() }
                        }
                    }
                } catch (t: Throwable) {
                    if (readError == null) readError = t.message
                }
                if (bytes != null) break
            }
            val data = bytes
            if (data == null) {
                val reason = if (readError != null) {
                    "could not read asset $path: $readError"
                } else {
                    "asset $path not found in APK bundle"
                }
                for (f in findings) out.add(assetPlan(f, Strategy.SKIP, reason))
                continue
            }

            if (findings.firstOrNull()?.patchEngine == PairIpNativePatcher.PATCH_ENGINE) {
                val inspection = PairIpNativePatcher.inspect(data)
                val redirectTarget = if (inspection.patchable) {
                    null
                } else {
                    try {
                        pairIpRedirectTarget(baseApk)
                    } catch (_: Throwable) {
                        null
                    }
                }
                for (f in findings) {
                    if (inspection.patchable) {
                        val details = inspection.patches.take(4)
                            .joinToString("; ") { it.description }
                        out.add(
                            assetPlan(
                                f,
                                Strategy.NEUTRALIZE,
                                "rewrite ${inspection.patches.size} termination syscall(s) to getpid: $details"
                            )
                        )
                    } else if (redirectTarget != null) {
                        out.add(
                            assetPlan(
                                f,
                                Strategy.NEUTRALIZE,
                                "redirect PairIP manifest wrapper → $redirectTarget " +
                                    "(no inline syscall rewrite matched)"
                            )
                        )
                    } else {
                        out.add(
                            assetPlan(
                                f,
                                Strategy.SKIP,
                                inspection.detail.ifBlank { "no native syscall rewrite matched" }
                            )
                        )
                    }
                }
                continue
            }

            if (findings.firstOrNull()?.patchEngine == DotNetAssemblyPatcher.PATCH_ENGINE) {
                val inspection = DotNetAssemblyPatcher.inspect(data)
                for (f in findings) {
                    val token = dotNetTokenOf(f.methodSignature)
                    val selected = if (token == null) {
                        inspection.candidates
                    } else {
                        inspection.candidates.filter { it.token == token }
                    }
                    if (inspection.valid && selected.isNotEmpty()) {
                        val names = selected.take(4)
                            .joinToString(", ") { "${it.label}()" }
                        val more = if (selected.size > 4) {
                            " (+${selected.size - 4} more)"
                        } else {
                            ""
                        }
                        val scopeNote = if (token == null) "" else " (only this method)"
                        out.add(
                            assetPlan(
                                f,
                                Strategy.DOTNET_TRUE,
                                "force $names$more to return true (ldc.i4.1; ret)$scopeNote"
                            )
                        )
                    } else {
                        val detail = if (token != null && inspection.valid) {
                            "selected method token 0x${token.toString(16)} not found in assembly — rescan the APK"
                        } else {
                            inspection.detail.ifBlank { "no IL boolean gate candidate" }
                        }
                        out.add(assetPlan(f, Strategy.SKIP, detail))
                    }
                }
                continue
            }

            if (findings.firstOrNull()?.patchEngine == HermesBytecode.PATCH_ENGINE) {
                var working: ByteArray = data
                val plannedFunctions = HashSet<Int>()
                for (f in findings) {
                    val fnIndex = f.assetToken.orEmpty().substringBefore(":").toIntOrNull()
                    val bundle = HermesBytecode.parse(working)
                    if (bundle == null || fnIndex == null) {
                        out.add(
                            assetPlan(
                                f,
                                Strategy.SKIP,
                                "invalid Hermes patch token or unparseable bundle"
                            )
                        )
                        continue
                    }
                    if (fnIndex in plannedFunctions) {
                        out.add(
                            assetPlan(
                                f,
                                Strategy.ASSET_REWRITE,
                                "shares Hermes gate function #$fnIndex already planned above"
                            )
                        )
                        continue
                    }
                    val outcome = HermesBytecode.patchHermesGateFunction(working, bundle, fnIndex)
                    val patched = outcome.bytes
                    if (patched == null) {
                        out.add(assetPlan(f, Strategy.SKIP, outcome.detail))
                    } else {
                        working = patched
                        plannedFunctions.add(fnIndex)
                        out.add(assetPlan(f, Strategy.ASSET_REWRITE, outcome.detail))
                    }
                }
                continue
            }

            if (findings.firstOrNull()?.patchEngine == NetworkSecurityConfig.PATCH_ENGINE) {
                val inspection = NetworkSecurityConfig.inspect(data)
                for (f in findings) {
                    out.add(
                        assetPlan(
                            f,
                            if (inspection.needsBypass) Strategy.ASSET_REWRITE else Strategy.SKIP,
                            inspection.detail
                        )
                    )
                }
                continue
            }

            val text = decodeJsAsset(data)
            if (text == null) {
                for (f in findings) {
                    out.add(
                        assetPlan(
                            f,
                            Strategy.SKIP,
                            jsAssetSkipReason(data)
                        )
                    )
                }
                continue
            }
            val tokens = findings.map { it.assetToken.orEmpty() }
            val lua = path.lowercase(Locale.US).endsWith(".lua") ||
                findings.any { it.patchEngine == LuaGatePatcher.PATCH_ENGINE }
            val appliedMap: Map<String, List<String>> = if (lua) {
                LuaGatePatcher.rewrite(text, tokens).applied
            } else {
                JsGatePatcher.rewrite(text, tokens).applied
            }
            for (f in findings) {
                val token = f.assetToken.orEmpty()
                val details = appliedMap[token.lowercase(Locale.US)]
                if (details == null) {
                    out.add(
                        assetPlan(
                            f,
                            Strategy.SKIP,
                            "no safe boolean rewrite found for \"$token\" — manual edit needed"
                        )
                    )
                } else {
                    out.add(
                        assetPlan(f, Strategy.ASSET_REWRITE, details.joinToString("; "))
                    )
                }
            }
        }
        return out
    }

    private fun assetPlan(f: AnalysisResult, strategy: Strategy, detail: String): PlannedPatch {
        val dotnet = f.patchEngine == DotNetAssemblyPatcher.PATCH_ENGINE
        val pairIpElf = f.patchEngine == PairIpNativePatcher.PATCH_ENGINE
        val hermes = f.patchEngine == HermesBytecode.PATCH_ENGINE
        val nsc = f.patchEngine == NetworkSecurityConfig.PATCH_ENGINE
        val lua = !dotnet && !pairIpElf && !hermes && !nsc &&
            (f.patchEngine == LuaGatePatcher.PATCH_ENGINE ||
                f.assetPath.orEmpty().lowercase(Locale.US).endsWith(".lua"))
        return PlannedPatch(
            signature = f.methodSignature,
            className = when {
                dotnet -> ".NET IL"
                pairIpElf -> "Native ELF"
                hermes -> "Hermes Bytecode"
                nsc -> "Network Security"
                lua -> "Lua"
                else -> "JavaScript"
            },
            methodName = if (pairIpElf) {
                f.assetPath.orEmpty().substringAfterLast('/')
            } else if (hermes) {
                "#${f.assetToken.orEmpty()}"
            } else {
                f.assetToken.orEmpty()
            },
            returnType = when {
                pairIpElf -> "ELF"
                dotnet -> "bool"
                hermes -> "HBC"
                lua -> "LUA"
                else -> "JS"
            },
            strategy = strategy,
            applicable = strategy != Strategy.SKIP,
            detail = detail
        )
    }

    private fun patchAssets(
        inputApk: File,
        targets: List<AnalysisResult>,
        applied: MutableList<String>,
        skipped: MutableList<String>,
        verification: MutableList<String>
    ): Map<String, ByteArray> {
        val out = HashMap<String, ByteArray>()
        ZipFile(inputApk).use { zip ->
            for ((path, findings) in targets.groupBy { it.assetPath.orEmpty() }) {
                val entry = zip.getEntry(path)
                if (entry == null) {
                    for (f in findings) {
                        skipped.add("${f.methodSignature} — asset $path not found in APK")
                    }
                    continue
                }
                val bytes = try {
                    zip.getInputStream(entry).use { it.readBytes() }
                } catch (t: Throwable) {
                    for (f in findings) {
                        skipped.add("${f.methodSignature} — could not read asset: ${t.message}")
                    }
                    continue
                }

                if (findings.firstOrNull()?.patchEngine == PairIpNativePatcher.PATCH_ENGINE_RVA) {
                    val spec = findings.first().assetToken.orEmpty()
                    val parts = spec.split(":", limit = 2)
                    val rva = parts.getOrNull(0)?.removePrefix("0x")?.toLongOrNull(16)
                    val patchBytes = parts.getOrNull(1)?.let { PairIpNativePatcher.parseHexBytes(it) }
                    if (rva == null || patchBytes == null) {
                        for (f in findings) {
                            skipped.add("${f.methodSignature} — invalid custom RVA patch (enter hex RVA and hex bytes)")
                        }
                    } else {
                        val outcome = PairIpNativePatcher.patchAtRva(bytes, rva, patchBytes)
                        val patched = outcome.bytes
                        if (patched == null) {
                            for (f in findings) {
                                skipped.add("${f.methodSignature} — ${outcome.detail}")
                            }
                        } else {
                            out[path] = patched
                            applied.add("$path — ${outcome.detail}")
                            verification.add("$path ok: custom RVA patch applied ($path)")
                        }
                    }
                    continue
                }

                if (findings.firstOrNull()?.patchEngine == PairIpNativePatcher.PATCH_ENGINE) {
                    val result = PairIpNativePatcher.patch(path, bytes)
                    for (c in result.applied) applied.add("$path — $c")
                    for (failure in result.failed) skipped.add("$path — $failure")
                    val patched = result.bytes
                    if (patched == null) {
                        val reason = result.failed.joinToString("; ")
                            .ifBlank { result.detail.ifBlank { "native rewrite did not apply" } }
                        for (f in findings) {
                            skipped.add("${f.methodSignature} — $reason")
                        }
                    } else {
                        out[path] = patched
                        verification.addAll(result.verification)
                    }
                    continue
                }

                if (findings.firstOrNull()?.patchEngine == DotNetAssemblyPatcher.PATCH_ENGINE) {
                    val selectedTokens = findings.mapNotNull { dotNetTokenOf(it.methodSignature) }.toSet()
                    val result = if (selectedTokens.isEmpty()) {
                        DotNetAssemblyPatcher.patch(bytes)
                    } else {
                        DotNetAssemblyPatcher.patch(bytes, selectedTokens)
                    }
                    for (c in result.patched) {
                        applied.add(
                            "$path — ${c.label}(): IL forced to return true (ldc.i4.1; ret)"
                        )
                    }
                    for (failure in result.failed) {
                        skipped.add("$path — $failure")
                    }
                    if (result.patched.isEmpty()) {
                        val reason = result.failed.joinToString("; ")
                            .ifBlank {
                                if (selectedTokens.isEmpty()) {
                                    "no boolean gate candidate found"
                                } else {
                                    "selected method token(s) not found in assembly (stale scan — rescan)"
                                }
                            }
                        for (f in findings) {
                            skipped.add("${f.methodSignature} — $reason")
                        }
                    } else {
                        out[path] = result.bytes
                        verification.add(
                            "$path ok: ${result.patched.size} managed method(s) rewritten to return true"
                        )
                    }
                    continue
                }

                if (findings.firstOrNull()?.patchEngine == HermesBytecode.PATCH_ENGINE) {
                    var working = bytes
                    var anyPatched = false
                    val patchedFunctions = HashSet<Int>()
                    for (f in findings) {
                        val fnIndex = f.assetToken.orEmpty().substringBefore(":").toIntOrNull()
                        val bundle = HermesBytecode.parse(working)
                        if (bundle == null || fnIndex == null) {
                            skipped.add("${f.methodSignature} — invalid Hermes patch token or unparseable bundle")
                            continue
                        }
                        if (fnIndex in patchedFunctions) {
                            applied.add(
                                "$path — ${f.method} shares Hermes gate function #$fnIndex already patched above"
                            )
                            continue
                        }
                        val outcome = HermesBytecode.patchHermesGateFunction(working, bundle, fnIndex)
                        val patched = outcome.bytes
                        if (patched == null) {
                            skipped.add("${f.methodSignature} — ${outcome.detail}")
                        } else {
                            working = patched
                            anyPatched = true
                            patchedFunctions.add(fnIndex)
                            applied.add("$path — ${outcome.detail}")
                        }
                    }
                    if (anyPatched) {
                        out[path] = working
                        verification.add("$path ok: Hermes gate function patched and re-verified")
                    }
                    continue
                }

                if (findings.firstOrNull()?.patchEngine == NetworkSecurityConfig.PATCH_ENGINE) {
                    val rewritten = NetworkSecurityConfig.rewrite(bytes)
                    if (rewritten == null) {
                        for (f in findings) {
                            skipped.add(
                                "${f.methodSignature} — network security config needs no change " +
                                    "or could not be parsed safely"
                            )
                        }
                    } else {
                        out[path] = rewritten
                        applied.add(
                            "$path — removed certificate pinning and enabled user CA trust " +
                                "(network_security_config.xml rewritten)"
                        )
                        verification.add("$path ok: network security config rewritten")
                    }
                    continue
                }

                val text = decodeJsAsset(bytes)
                if (text == null) {
                    val reason = jsAssetSkipReason(bytes)
                    for (f in findings) {
                        skipped.add("${f.methodSignature} — $reason")
                    }
                    continue
                }
                val lua = path.lowercase(Locale.US).endsWith(".lua") ||
                    findings.any { it.patchEngine == LuaGatePatcher.PATCH_ENGINE }
                val tokens = findings.map { it.assetToken.orEmpty() }
                val rewrittenText: String
                val rewrittenApplied: Map<String, List<String>>
                val rewrittenEdits: Int
                if (lua) {
                    val result = LuaGatePatcher.rewrite(text, tokens)
                    rewrittenText = result.text
                    rewrittenApplied = result.applied
                    rewrittenEdits = result.edits
                } else {
                    val result = JsGatePatcher.rewrite(text, tokens)
                    rewrittenText = result.text
                    rewrittenApplied = result.applied
                    rewrittenEdits = result.edits
                }
                var changed = false
                for (f in findings) {
                    val token = f.assetToken.orEmpty()
                    val details = rewrittenApplied[token.lowercase(Locale.US)]
                    if (details == null) {
                        skipped.add(
                            "${f.methodSignature} — no safe boolean rewrite for \"$token\" (manual edit needed)"
                        )
                    } else {
                        changed = true
                        applied.add("$path — $token: ${details.joinToString("; ")}")
                    }
                }
                if (changed) {
                    out[path] = rewrittenText.toByteArray(Charsets.UTF_8)
                    verification.add(
                        "$path ok: $rewrittenEdits ${if (lua) "Lua" else "JavaScript"} gate rewrite(s) applied"
                    )
                }
            }
        }
        return out
    }

    private const val MAX_JS_ASSET_BYTES = 8 * 1024 * 1024

    /**
     * Plain JS assets must be round-trippable UTF-8 text with no NUL/binary
     * controls, and must stay below a bounded size so parsing stays responsive.
     * Decoding invalid bytes with replacement characters would alter the whole
     * asset on re-encode, so reject those assets for manual editing.
     */
    private fun decodeJsAsset(bytes: ByteArray): String? {
        if (bytes.isEmpty() || bytes.size > MAX_JS_ASSET_BYTES) return null
        for (b in bytes) {
            val v = b.toInt() and 0xFF
            if (v == 0 || v < 0x09 || v in 0x0E..0x1F) return null
        }
        return try {
            val decoder = Charsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
            decoder.decode(ByteBuffer.wrap(bytes)).toString()
        } catch (_: CharacterCodingException) {
            null
        }
    }

    private fun jsAssetSkipReason(bytes: ByteArray): String = when {
        bytes.size > MAX_JS_ASSET_BYTES ->
            "asset is larger than ${MAX_JS_ASSET_BYTES / (1024 * 1024)} MB and cannot be auto-rewritten safely"
        else -> "asset is not valid UTF-8 plain JavaScript text"
    }

    private fun verifyAssets(
        apk: File,
        patched: Map<String, ByteArray>,
        verification: MutableList<String>
    ) {
        ZipFile(apk).use { zip ->
            for ((path, expected) in patched) {
                val entry = zip.getEntry(path)
                    ?: throw IllegalStateException("Patched asset missing after signing: $path")
                val actual = zip.getInputStream(entry).use { it.readBytes() }
                if (!actual.contentEquals(expected)) {
                    throw IllegalStateException("Patched asset did not persist after signing: $path")
                }
                verification.add("$path ok: patched entry persisted (${actual.size} bytes)")
            }
        }
    }

    // ---------------------------------------------------------------------
    // Dex scanning + surgical rewriting
    // ---------------------------------------------------------------------

    /**
     * True only for archive-root `classes*.dex` entries. A `.dex` under a
     * subdirectory (for example `assets/payload.dex` or an embedded plugin dex)
     * is data for the app to load itself, not code the class loader runs at
     * this level, so it must never be rewritten as a top-level dex here.
     * Findings stamped with that exact entry name ([AnalysisResult.dexEntry])
     * are the one exception: [eachDex] then rewrites that entry in place,
     * which is exactly the bytes the app loads at runtime.
     */
    internal fun isRootDexEntry(name: String): Boolean = ROOT_DEX_ENTRY.matches(name)

    private inline fun eachDex(
        apk: File,
        tempDir: File,
        extraEntries: Set<String> = emptySet(),
        block: (DexBackedDexFile, String) -> Unit
    ) {
        ZipFile(apk).use { zip ->
            val entries = zip.entries().asSequence()
                .filter { isRootDexEntry(it.name) || it.name in extraEntries }
                .toList()
            for (entry in entries) {
                val tmp = File(
                    tempDir,
                    "src_${entry.name.replace('/', '_').replace('\\', '_')}"
                )
                zip.getInputStream(entry).use { input ->
                    FileOutputStream(tmp).use { output -> input.copyTo(output) }
                }
                try {
                    val head = ByteArray(8)
                    java.io.FileInputStream(tmp).use { it.read(head) }
                    val dex = DexFileFactory.loadDexFile(tmp, dexOpcodes(head))
                    block(dex, entry.name)
                } finally {
                    tmp.delete()
                }
            }
        }
    }

    /**
     * Picks dexlib2 opcodes that match the input dex magic (`dex\n038\0`,
     * `dex\n039\0`, ...) so parsing accepts every opcode in the file and
     * writing keeps the same dex version instead of downgrading to dex 035.
     */
    private fun dexOpcodes(header: ByteArray): Opcodes {
        if (header.size >= 8 &&
            header[0].toInt() == 'd'.code &&
            header[1].toInt() == 'e'.code &&
            header[2].toInt() == 'x'.code &&
            header[3].toInt() == '\n'.code &&
            header[7].toInt() == 0
        ) {
            val d0 = header[4].toInt() - '0'.code
            val d1 = header[5].toInt() - '0'.code
            val d2 = header[6].toInt() - '0'.code
            if (d0 in 0..9 && d1 in 0..9 && d2 in 0..9) {
                val version = d0 * 100 + d1 * 10 + d2
                try {
                    return Opcodes.forDexVersion(version)
                } catch (_: Throwable) {
                    // fall through to the newest supported opcode set
                }
            }
        }
        return Opcodes.forApi(28)
    }

    /**
     * Reads the input APK's signing certificate when a selected finding is a
     * String-returning tamper/signature-hash check. The original digest is used
     * to restore the value the app sends before it is re-signed.
     */
    private fun certificateForSignatureHash(
        wanted: Map<String, AnalysisResult>,
        apk: File
    ): OriginalCertificate? = try {
        if (wanted.values.any {
                it.type == AnalysisResult.Type.TAMPER_CHECK &&
                    it.returnType == "Ljava/lang/String;"
            }
        ) {
            CertificateReader.read(apk)
        } else {
            null
        }
    } catch (_: Throwable) {
        null
    }

    private fun inspectDex(
        dex: DexBackedDexFile,
        wanted: Map<String, AnalysisResult>,
        originalCert: OriginalCertificate? = null,
        installerTarget: String = INSTALLER_PACKAGE,
        found: MutableSet<String>? = null
    ): List<Target> {
        val out = ArrayList<Target>()
        val seen = HashSet<String>()
        val wantedClasses = HashSet<String>(wanted.size)
        for (sig in wanted.keys) wantedClasses.add(sig.substringBefore("->"))
        for (cls in dex.classes) {
            if (cls.type !in wantedClasses) continue
            for (method in cls.methods) {
                val sig = signatureOf(cls.type, method)
                if (sig !in wanted) continue
                found?.add(sig)
                if (!seen.add(sig)) continue
                val finding = wanted[sig]
                // Caller-side findings are patched at app-owned call sites,
                // never inside the SDK/third-party gate body itself.
                if (finding?.callerPatchable == true && finding.thirdParty) continue
                val hashValue = when {
                    finding?.type == AnalysisResult.Type.TAMPER_CHECK &&
                        method.returnType == "Ljava/lang/String;" &&
                        originalCert != null ->
                        signatureHashReplacement(method, originalCert)
                    finding?.type == AnalysisResult.Type.PROMOTED_CONTENT &&
                        method.returnType == "Ljava/lang/String;" -> "0"
                    finding?.type == AnalysisResult.Type.INSTALL_SOURCE &&
                        method.returnType == "Ljava/lang/String;" -> installerTarget
                    else -> null
                }
                val (strategy, detail) = chooseStrategy(
                    method, finding?.type, hashValue, finding?.enumConstant,
                    setterForce = finding?.setterForce == true,
                    prefWrite = finding?.prefWrite == true,
                    expiryGate = finding?.expiryGate == true,
                    adShowGate = finding?.adShowGate == true,
                    jsonDefaultFlip = finding?.jsonDefaultFlip == true,
                    prefReadDefaultFlip = finding?.prefReadDefaultFlip == true,
                    purchaseMapGate = finding?.purchaseMapGate == true,
                    longExpiryGate = finding?.longExpiryGate == true,
                    reactiveFlip = finding?.reactiveFlip == true,
                    featureFlagKey = if (finding?.featureFlagSdk == true) finding.setterFieldName else null,
                    branchFlip = finding?.branchFlip == true,
                    branchIndex = finding?.branchIndex ?: -1,
                    branchTakeTarget = finding?.branchTakeTarget == true,
                    enumDeclaringClass = finding?.enumDeclaringClass,
                    enumFieldName = finding?.enumFieldName,
                    buildConfigField = if (finding?.buildConfigGate == true) {
                        finding.setterFieldName
                    } else {
                        null
                    },
                    purchaseStateGate = finding?.purchaseStateGate == true,
                    responseCodeGate = finding?.responseCodeGate == true,
                    entitlementGate = finding?.entitlementGate == true,
                    rootCheck = finding?.rootCheck == true
                )
                val fieldName = when (strategy) {
                    Strategy.FIELD_TRUE -> {
                        if (finding?.buildConfigGate == true &&
                            !finding.setterFieldName.isNullOrBlank()
                        ) {
                            finding.setterFieldName
                        } else {
                            val impl = method.implementation
                            if (impl == null) null else try {
                                findFieldConst(impl.instructions.toList(), 0)?.fieldName
                            } catch (_: Throwable) {
                                null
                            }
                        }
                    }
                    Strategy.RETURN_ENUM_VALUE -> finding?.enumConstant
                    Strategy.ENUM_PARAM_PREMIUM ->
                        finding?.enumFieldName ?: finding?.enumConstant
                    Strategy.SETTER_FORCE_TRUE, Strategy.PREF_WRITE_TRUE,
                    Strategy.JSON_DEFAULT_TRUE, Strategy.FEATURE_FLAG_KEY_TRUE,
                    Strategy.PREF_READ_DEFAULT_TRUE -> finding?.setterFieldName
                    else -> null
                }
                out.add(
                    Target(
                        method, sig, strategy, detail, fieldName,
                        stringValue = when (strategy) {
                            Strategy.BRANCH_FLIP ->
                                if (finding?.branchTakeTarget == true) "TAKE" else "SKIP"
                            else -> hashValue
                        },
                        targetIndex = if (strategy == Strategy.BRANCH_FLIP) {
                            finding?.branchIndex ?: -1
                        } else {
                            finding?.setterIndex ?: -1
                        },
                        isPrefsSetter = finding?.setterIsPrefs == true,
                        enumDeclaringClass = finding?.enumDeclaringClass,
                        enumFieldName = finding?.enumFieldName,
                        gateSignature = finding?.callerGateSignature
                    )
                )
            }
        }

        // Co-patch companion expiry getters for manually enabled risky model
        // getters. Forcing a boolean such as isSubscribed() true makes the
        // app's own expiry checks read the expiry field, which is null on a
        // never-purchased subscription object; parsing that null crashes.
        // Returning a far-future ISO date from the same class's expiry getter
        // keeps those checks on the valid side. This only runs when the user
        // explicitly enables a risky getter, and the plan/report lists the
        // extra rewrite.
        val riskyTargets = out.filter {
            val f = wanted[it.signature]
            f != null && f.risky && it.method.returnType == "Z" &&
                it.strategy != Strategy.SKIP
        }
        for (rt in riskyTargets) {
            val cls = dex.classes.firstOrNull { it.type == rt.method.definingClass }
                ?: continue
            for (method in cls.methods) {
                val sig = signatureOf(cls.type, method)
                if (!seen.add(sig)) continue
                if (method.returnType != "Ljava/lang/String;" ||
                    method.parameterTypes.isNotEmpty() ||
                    !EXPIRY_GETTER_NAME.containsMatchIn(method.name)
                ) {
                    continue
                }
                val implementation = method.implementation ?: continue
                val returns = try {
                    implementation.instructions.count {
                        it.opcode == Opcode.RETURN_OBJECT && it is OneRegisterInstruction
                    }
                } catch (_: Throwable) {
                    0
                }
                if (returns == 0) continue
                out.add(
                    Target(
                        method,
                        sig,
                        Strategy.RETURN_STRING,
                        "co-patch for risky getter ${rt.method.name}: return " +
                            "\"$SAFE_EXPIRY\" so expiry checks generated by the " +
                            "forced subscription do not dereference a null expiry",
                        null,
                        SAFE_EXPIRY
                    )
                )
            }
        }

        // Caller-side targets: for SDK/third-party gates that cannot be
        // patched in place, force the captured result to true at the
        // app-owned call sites recorded by the analyzer. Only those caller
        // methods are considered, so library/SDK internal call sites are
        // never rewritten, and a finding is not misreported as skipped on
        // every other dex that merely defines the gate.
        val callerFindings = wanted.values.filter { it.callerPatchable && it.thirdParty }
        if (callerFindings.isNotEmpty()) {
            val gatesByCaller = LinkedHashMap<String, MutableList<String>>()
            for (finding in callerFindings) {
                val gateSig = finding.methodSignature
                for (callerSig in finding.callerSignatures) {
                    val gates = gatesByCaller.getOrPut(callerSig) { ArrayList() }
                    if (gateSig !in gates) gates.add(gateSig)
                }
            }
            val callerSigsByClass = HashMap<String, MutableList<String>>()
            for (callerSig in gatesByCaller.keys) {
                callerSigsByClass.getOrPut(callerSig.substringBefore("->")) { ArrayList() }
                    .add(callerSig)
            }
            val callerSeen = HashSet<String>()
            for (cls in dex.classes) {
                val callerSigs = callerSigsByClass[cls.type] ?: continue
                for (method in cls.methods) {
                    val impl = method.implementation ?: continue
                    val callerSig = signatureOf(cls.type, method)
                    if (callerSig !in callerSigs) continue
                    val gates = gatesByCaller[callerSig] ?: continue
                    for (gateSig in gates) {
                        if (!callerSeen.add(callerSig + "|" + gateSig)) continue
                        val sites = try {
                            callerSideSites(impl, gateSig)
                        } catch (_: Throwable) {
                            0
                        }
                        if (sites == 0) continue
                        out.add(
                            Target(
                                method, callerSig, Strategy.CALLER_SIDE_TRUE,
                                "force the result of $gateSig to true at this call site " +
                                    "($sites invoke(s) with captured result)",
                                gateSignature = gateSig
                            )
                        )
                    }
                }
            }
        }

        // Co-patch adapter list holders for promotable model getters: when a
        // promoted-content getter is patched to "0", promoted items would
        // still render as ordinary rows. Removing them from lists stored by
        // constructors/setters of classes that consume this model type hides
        // the promo card entirely. Only classes that actually call the
        // promoted getter and store an ArrayList field are touched.
        val promoTargets = out.filter {
            wanted[it.signature]?.type == AnalysisResult.Type.PROMOTED_CONTENT &&
                it.strategy == Strategy.RETURN_STRING
        }
        for (pt in promoTargets) {
            val elementClass = pt.method.definingClass
            val getterName = pt.method.name
            for (cls in dex.classes) {
                if (cls.fields.none { it.type == "Ljava/util/ArrayList;" }) continue
                if (!classReferencesGetter(cls, elementClass, getterName)) continue
                for (method in cls.methods) {
                    val sig = signatureOf(cls.type, method)
                    if (!seen.add(sig)) continue
                    val impl = method.implementation ?: continue
                    val isListSetter = method.returnType == "V" &&
                        method.parameterTypes.size == 1 &&
                        method.parameterTypes[0].toString() == "Ljava/util/ArrayList;" &&
                        (method.accessFlags and 0x8) == 0
                    val isConstructor = method.name == "<init>"
                    if (!isListSetter && !isConstructor) continue
                    val field = findStoredListField(method) ?: continue
                    if (isListSetter) {
                        val count = try {
                            impl.instructions.count()
                        } catch (_: Throwable) {
                            0
                        }
                        if (count > 6) continue
                    }
                    out.add(
                        Target(
                            method,
                            sig,
                            Strategy.FILTER_PROMOTED_LIST,
                            "co-patch: remove promoted items (${getterName} == \"1\") " +
                                "from the stored list",
                            null,
                            null,
                            field,
                            elementClass,
                            getterName
                        )
                    )
                }
            }
        }
        return out
    }

    /** True when any method of [cls] calls [getterName] on [elementClass]. */
    private fun classReferencesGetter(
        cls: ClassDef,
        elementClass: String,
        getterName: String
    ): Boolean {
        for (m in cls.methods) {
            val impl = m.implementation ?: continue
            val instructions = try {
                impl.instructions.toList()
            } catch (_: Throwable) {
                continue
            }
            for (instr in instructions) {
                if (instr !is ReferenceInstruction) continue
                val ref = instr.reference as? MethodReference ?: continue
                if (ref.definingClass == elementClass && ref.name == getterName) {
                    return true
                }
            }
        }
        return false
    }

    /** First ArrayList-typed field stored by an iput-object in [method], if any. */
    private fun findStoredListField(method: Method): FieldReference? {
        val impl = method.implementation ?: return null
        val instructions = try {
            impl.instructions.toList()
        } catch (_: Throwable) {
            return null
        }
        for (instr in instructions) {
            if (instr.opcode != Opcode.IPUT_OBJECT) continue
            if (instr !is ReferenceInstruction) continue
            val ref = instr.reference as? FieldReference ?: continue
            if (ref.type == "Ljava/util/ArrayList;") return ref
        }
        return null
    }

    /** Register width of `this` plus parameters (wide types count twice). */
    private fun parameterWidth(method: Method): Int {
        var width = if ((method.accessFlags and 0x8) != 0) 0 else 1
        for (p in method.parameters) {
            width += if (p.type == "J" || p.type == "D") 2 else 1
        }
        return width
    }

    /**
     * Instructions removing every element whose promoted getter equals "1"
     * from the list in [listReg]. Layout (23 instructions):
     * optional iget + null guard, loop head at offset 2 (setter) or 3
     * (constructor), next at 19/20, end at 21/22. Callers pad with NOPs,
     * create labels at those offsets, then replaceInstruction each slot.
     *
     * Elements are guarded with `instance-of` + skip instead of a bare
     * `check-cast`: a list typed as the element class can still carry other
     * runtime types (from JSON deserialisation or raw Android bundles), and
     * casting those would crash the patched app with a ClassCastException
     * before the getter ever runs. Non-matching elements are simply kept.
     */
    private fun promotedFilterInstructions(
        target: Target,
        loopLabel: Label,
        nextLabel: Label,
        endLabel: Label,
        thisReg: Int,
        listReg: Int,
        iReg: Int,
        sizeReg: Int,
        objReg: Int,
        strReg: Int,
        oneReg: Int,
        includeLoad: Boolean
    ): List<BuilderInstruction> {
        val field = target.filterField ?: return emptyList()
        val elementClass = target.filterElementClass ?: return emptyList()
        val getterName = target.filterGetterName ?: return emptyList()
        val listRef = ImmutableMethodReference(
            "Ljava/util/ArrayList;", "size", emptyList(), "I"
        )
        val getRef = ImmutableMethodReference(
            "Ljava/util/ArrayList;", "get", listOf("I"), "Ljava/lang/Object;"
        )
        val removeRef = ImmutableMethodReference(
            "Ljava/util/ArrayList;", "remove", listOf("I"), "Ljava/lang/Object;"
        )
        val promotedRef = ImmutableMethodReference(
            elementClass, getterName, emptyList(), "Ljava/lang/String;"
        )
        val equalsRef = ImmutableMethodReference(
            "Ljava/lang/String;", "equals", listOf("Ljava/lang/Object;"), "Z"
        )
        val out = ArrayList<BuilderInstruction>()
        if (includeLoad) {
            out.add(BuilderInstruction22c(Opcode.IGET_OBJECT, listReg, thisReg, field))
            out.add(BuilderInstruction21t(Opcode.IF_EQZ, listReg, endLabel))
        } else {
            out.add(BuilderInstruction21t(Opcode.IF_EQZ, listReg, endLabel))
        }
        out.add(BuilderInstruction11n(Opcode.CONST_4, iReg, 0))
        out.add(BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 1, listReg, 0, 0, 0, 0, listRef))
        out.add(BuilderInstruction11x(Opcode.MOVE_RESULT, sizeReg))
        out.add(BuilderInstruction22t(Opcode.IF_GE, iReg, sizeReg, endLabel))
        out.add(BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 2, listReg, iReg, 0, 0, 0, getRef))
        out.add(BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, objReg))
        out.add(BuilderInstruction21t(Opcode.IF_EQZ, objReg, nextLabel))
        // instance-of into the (still dead) strReg scratch, then skip this
        // element unless it really is an elementClass instance. strReg is
        // overwritten by the getter result below, so no extra register or
        // cast is needed.
        out.add(
            BuilderInstruction22c(
                Opcode.INSTANCE_OF, strReg, objReg, ImmutableTypeReference(elementClass)
            )
        )
        out.add(BuilderInstruction21t(Opcode.IF_EQZ, strReg, nextLabel))
        out.add(BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 1, objReg, 0, 0, 0, 0, promotedRef))
        out.add(BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, strReg))
        out.add(
            BuilderInstruction21c(
                Opcode.CONST_STRING, oneReg, ImmutableStringReference("1")
            )
        )
        out.add(BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 2, oneReg, strReg, 0, 0, 0, equalsRef))
        out.add(BuilderInstruction11x(Opcode.MOVE_RESULT, objReg))
        out.add(BuilderInstruction21t(Opcode.IF_EQZ, objReg, nextLabel))
        out.add(BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 2, listReg, iReg, 0, 0, 0, removeRef))
        out.add(BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, objReg))
        out.add(BuilderInstruction10t(Opcode.GOTO, loopLabel))
        out.add(BuilderInstruction22b(Opcode.ADD_INT_LIT8, iReg, iReg, 1))
        out.add(BuilderInstruction10t(Opcode.GOTO, loopLabel))
        if (includeLoad) {
            out.add(BuilderInstruction10x(Opcode.NOP))
        } else {
            out.add(BuilderInstruction22c(Opcode.IPUT_OBJECT, listReg, thisReg, field))
            out.add(BuilderInstruction10x(Opcode.RETURN_VOID))
        }
        return out
    }

    /**
     * Fresh setter body: filter the incoming list, store it, return. Only
     * used for one-ArrayList-parameter void setters whose original body is a
     * plain field store, so nothing else is lost.
     */
    internal fun buildFilteredListSetter(
        method: Method,
        target: Target
    ): MethodImplementation? {
        if (target.filterField == null || target.filterElementClass == null ||
            target.filterGetterName == null
        ) {
            return null
        }
        val impl = MutableMethodImplementation(8)
        repeat(23) { impl.addInstruction(BuilderInstruction10x(Opcode.NOP)) }
        val loopLabel = impl.newLabelForIndex(2)
        val nextLabel = impl.newLabelForIndex(19)
        val endLabel = impl.newLabelForIndex(21)
        // this = v6, list param = v7, scratch v0..v4 (objReg reused for results)
        val instructions = promotedFilterInstructions(
            target, loopLabel, nextLabel, endLabel,
            thisReg = 6, listReg = 7, iReg = 0, sizeReg = 1, objReg = 2,
            strReg = 3, oneReg = 4, includeLoad = false
        )
        if (instructions.size != 23) return null
        instructions.forEachIndexed { index, instruction ->
            impl.replaceInstruction(index, instruction)
        }
        return impl
    }

    /**
     * Inserts the removal loop just before a constructor's final return-void,
     * reusing the (dead by then) parameter registers as scratch. Requires at
     * least six parameter registers so every scratch register stays nibble
     * addressable; otherwise the filter is skipped for this constructor.
     */
    private fun insertPromotedFilterIntoConstructor(
        method: Method,
        target: Target
    ): MethodImplementation? {
        if (target.filterField == null || target.filterElementClass == null ||
            target.filterGetterName == null
        ) {
            return null
        }
        val impl = method.implementation ?: return null
        val original = try {
            impl.instructions.toList()
        } catch (_: Throwable) {
            return null
        }
        if (original.isEmpty() || original.last().opcode != Opcode.RETURN_VOID) return null
        val width = parameterWidth(method)
        val thisReg = impl.registerCount - width
        if (width < 6 || thisReg < 0 || thisReg + 5 > 15) return null

        val mutable = MutableMethodImplementation(impl)
        val insertIndex = mutable.instructions.size - 1
        if (insertIndex < 0) return null
        repeat(23) {
            mutable.addInstruction(insertIndex, BuilderInstruction10x(Opcode.NOP))
        }
        val loopLabel = mutable.newLabelForIndex(insertIndex + 3)
        val nextLabel = mutable.newLabelForIndex(insertIndex + 20)
        val endLabel = mutable.newLabelForIndex(insertIndex + 22)
        val instructions = promotedFilterInstructions(
            target, loopLabel, nextLabel, endLabel,
            thisReg = thisReg, listReg = thisReg + 1, iReg = thisReg + 2,
            sizeReg = thisReg + 3, objReg = thisReg + 4, strReg = thisReg + 5,
            oneReg = thisReg, includeLoad = true
        )
        if (instructions.size != 23) return null
        instructions.forEachIndexed { offset, instruction ->
            mutable.replaceInstruction(insertIndex + offset, instruction)
        }
        return mutable
    }

    /** True when the body calls ArrayList.remove, i.e. the filter loop landed. */
    private fun containsPromotedFilter(impl: MethodImplementation): Boolean {
        val instructions = try {
            impl.instructions.toList()
        } catch (_: Throwable) {
            return false
        }
        return instructions.any { instr ->
            instr is ReferenceInstruction &&
                (instr.reference as? MethodReference)?.let { ref ->
                    ref.definingClass == "Ljava/util/ArrayList;" && ref.name == "remove"
                } == true
        }
    }

    private data class FieldConst(
        val index: Int,
        val register: Int,
        val opcode: Opcode,
        val fieldName: String
    )

    internal fun chooseStrategy(
        method: Method,
        type: AnalysisResult.Type? = null,
        signatureHash: String? = null,
        enumConstant: String? = null,
        setterForce: Boolean = false,
        prefWrite: Boolean = false,
        expiryGate: Boolean = false,
        adShowGate: Boolean = false,
        jsonDefaultFlip: Boolean = false,
        prefReadDefaultFlip: Boolean = false,
        purchaseMapGate: Boolean = false,
        longExpiryGate: Boolean = false,
        reactiveFlip: Boolean = false,
        featureFlagKey: String? = null
    ,
        branchFlip: Boolean = false,
        branchIndex: Int = -1,
        branchTakeTarget: Boolean = false,
        enumDeclaringClass: String? = null,
        enumFieldName: String? = null,
        buildConfigField: String? = null,
        purchaseStateGate: Boolean = false,
        responseCodeGate: Boolean = false,
        entitlementGate: Boolean = false,
        rootCheck: Boolean = false
    ): Pair<Strategy, String> {
        val impl = method.implementation
            ?: return Strategy.SKIP to "no implementation (abstract or native)"
        val installerSpoof = method.returnType == "Ljava/lang/String;" &&
            type == AnalysisResult.Type.INSTALL_SOURCE
        val signatureHashSpoof = signatureHash != null &&
            method.returnType == "Ljava/lang/String;" &&
            (type == AnalysisResult.Type.TAMPER_CHECK ||
                type == AnalysisResult.Type.PROMOTED_CONTENT)
        // Never enum-spoof erased-Object getters (DI factories, generic
        // providers): returning a tier singleton breaks caller casts.
        val enumSpoof = enumConstant != null &&
            method.returnType.startsWith("L") &&
            method.returnType.toString() != "Ljava/lang/Object;"
        val suspendBool = method.returnType == "Ljava/lang/Object;" &&
            method.parameterTypes.lastOrNull()?.toString() == "Lkotlin/coroutines/Continuation;"
        val flowKind = when (method.returnType) {
            "Lkotlinx/coroutines/flow/Flow;" -> "flow"
            "Lkotlinx/coroutines/flow/StateFlow;",
            "Lkotlinx/coroutines/flow/MutableStateFlow;" -> "stateflow"
            "Landroidx/lifecycle/LiveData;",
            "Landroidx/lifecycle/MutableLiveData;" -> "livedata"
            "Lkotlinx/coroutines/flow/SharedFlow;",
            "Lkotlinx/coroutines/flow/MutableSharedFlow;" -> "sharedflow"
            else -> null
        }
        val trustListTls = type == AnalysisResult.Type.TLS_PINNING &&
            method.returnType == "Ljava/util/List;"
        if (method.returnType != "Z" && method.returnType != "I" &&
            method.returnType != BOXED_BOOLEAN && method.returnType != "V" &&
            method.returnType != "J" &&
            !installerSpoof && !signatureHashSpoof && !enumSpoof &&
            !suspendBool && !trustListTls && flowKind == null
        ) {
            return Strategy.SKIP to "return type ${method.returnType} is not auto-patchable"
        }

        val instructions = try {
            impl.instructions.toList()
        } catch (_: Throwable) {
            return Strategy.SKIP to "unreadable instruction stream"
        }
        if (instructions.isEmpty()) return Strategy.SKIP to "empty body"

        // Object-level billing flips at app-owned call sites: the caller
        // method itself stays intact; only the captured SDK result changes.
        if (purchaseStateGate) {
            return Strategy.CALLER_SIDE_PURCHASED to
                "force Purchase.getPurchaseState() to PURCHASED (1) at this call site"
        }
        if (responseCodeGate) {
            return Strategy.CALLER_SIDE_RESPONSE_OK to
                "force BillingResult.getResponseCode() to OK (0) at this call site"
        }
        if (entitlementGate) {
            return Strategy.CALLER_SIDE_TRUE to
                "force entitlement isActive() to true at this call site"
        }
        if (rootCheck && method.returnType == "Z") {
            return Strategy.FORCE_FALSE to
                "force this root/emulator check to return false (not rooted / not an emulator)"
        }

        if (type == AnalysisResult.Type.TLS_PINNING) {
            return when {
                method.name == "onReceivedSslError" && method.returnType == "V" ->
                    Strategy.SSL_PROCEED to
                        "replace body with SslErrorHandler.proceed() so WebView SSL errors are ignored"
                method.returnType == "V" ->
                    Strategy.NEUTRALIZE to
                        "replace body with return-void so the TLS check always passes"
                method.returnType == "Ljava/util/List;" ->
                    Strategy.TRUST_LIST_RETURN to
                        "replace body with Arrays.asList(chain) so the trust manager returns the peer chain unconditionally"
                else -> Strategy.SKIP to "unsupported TLS check signature"
            }
        }

        if (installerSpoof) {
            val returns = instructions.count {
                it.opcode == Opcode.RETURN_OBJECT && it is OneRegisterInstruction
            }
            if (returns == 0) return Strategy.SKIP to "no return-object instruction to redirect"
            return Strategy.RETURN_STRING to
                "redirect $returns return-object site(s) to \"${signatureHash ?: INSTALLER_PACKAGE}\""
        }

        if (signatureHashSpoof) {
            val hash = signatureHash
                ?: return Strategy.SKIP to "original certificate digest unavailable"
            val returns = instructions.count {
                it.opcode == Opcode.RETURN_OBJECT && it is OneRegisterInstruction
            }
            if (returns == 0) return Strategy.SKIP to "no return-object instruction to redirect"
            return Strategy.RETURN_STRING to
                if (type == AnalysisResult.Type.PROMOTED_CONTENT) {
                    "redirect $returns return-object site(s) to \"0\" (not promoted)"
                } else {
                    "redirect $returns return-object site(s) to the original APK signature hash"
                }
        }

        // Tier-switch limits factory: overwrite the enum parameter with the
        // premium constant up front so the ordinal switch takes the premium
        // branch (returning the constant itself would break caller casts).
        if (enumConstant != null && enumDeclaringClass != null && enumFieldName != null &&
            method.parameterTypes.count { it.toString() == enumDeclaringClass } == 1 &&
            method.returnType.toString() != enumDeclaringClass
        ) {
            return Strategy.ENUM_PARAM_PREMIUM to
                "force the $enumDeclaringClass parameter to premium tier " +
                    "$enumDeclaringClass.$enumFieldName before the ordinal switch"
        }

        if (enumSpoof) {
            val constant = enumConstant
                ?: return Strategy.SKIP to "premium enum constant unavailable"
            val returns = instructions.count {
                it.opcode == Opcode.RETURN_OBJECT && it is OneRegisterInstruction
            }
            if (returns == 0) return Strategy.SKIP to "no return-object instruction to redirect"
            return Strategy.RETURN_ENUM_VALUE to
                "redirect $returns return-object site(s) to ${method.returnType}.$constant"
        }

        if (method.returnType == "V" && type == AnalysisResult.Type.TRACKER_CALL) {
            return Strategy.NEUTRALIZE to
                "replace body with return-void so the tracker/ad call is skipped"
        }
        if (type == AnalysisResult.Type.PAIRIP_GUARD) {
            val cls = method.definingClass
            val lowerName = method.name.lowercase(Locale.US)
            if (cls.endsWith("/LicenseActivity;") && lowerName == "onstart" &&
                method.returnType == "V"
            ) {
                if (impl.registerCount < 1) {
                    return Strategy.SKIP to "onStart has no register for `this`"
                }
                return Strategy.FINISH_ACTIVITY to
                    "call super.onStart() then finish() so the PairIP paywall closes immediately"
            }
            when (method.returnType) {
                "V" -> return Strategy.NEUTRALIZE to
                    "replace body with return-void so this PairIP check never runs"
                "Z", "I" -> {
                    if (impl.registerCount < 1) {
                        return Strategy.SKIP to "PairIP check has no register for the success value"
                    }
                    return Strategy.EARLY_TRUE to
                        "replace body with const/4 v0, 1; return v0 so this PairIP check passes immediately"
                }
                BOXED_BOOLEAN -> {
                    if (impl.registerCount < 1) {
                        return Strategy.SKIP to "PairIP check has no register for Boolean.TRUE"
                    }
                    return Strategy.EARLY_BOXED_TRUE to
                        "replace body with Boolean.TRUE; return-object v0 so this PairIP check passes immediately"
                }
            }
        }

        if (setterForce &&
            (method.returnType == "V" || method.returnType == method.definingClass)
        ) {
            return Strategy.SETTER_FORCE_TRUE to
                "insert const/4 vX, 0x1 before the boolean store so the passed " +
                    "value is always stored as true"
        }

        if (prefWrite && !suspendBool && flowKind == null) {
            val hasPut = instructions.any { ins ->
                ins is ReferenceInstruction &&
                    (ins.reference as? MethodReference)?.let { ref ->
                        StorageStrategies.storageWriteLayout(ref) != null
                    } == true
            }
            if (!hasPut) {
                return Strategy.SKIP to "no storage write call to flip"
            }
            return Strategy.PREF_WRITE_TRUE to
                "flip the literal false storage write to true"
        }

        if (purchaseMapGate) {
            val hasContains = instructions.any { ins ->
                ins is ReferenceInstruction &&
                    (ins.reference as? MethodReference)?.let { ref ->
                        (ref.definingClass == "Ljava/util/Map;" ||
                            ref.definingClass == "Ljava/util/HashMap;") &&
                            ref.name == "containsKey"
                    } == true
            }
            if (!hasContains) {
                return Strategy.SKIP to "no Map.containsKey lookup to force"
            }
            return Strategy.FORCE_CONTAINS_TRUE to
                "force Map.containsKey(productId) purchase lookups to true (owned state)"
        }

        if (prefReadDefaultFlip && !suspendBool && flowKind == null) {
            val hasGet = instructions.any { ins ->
                ins is ReferenceInstruction &&
                    (ins.reference as? MethodReference)?.let { ref ->
                        StorageStrategies.storageReadLayout(ref) != null
                    } == true
            }
            if (!hasGet) {
                return Strategy.SKIP to "no storage read call to flip"
            }
            return Strategy.PREF_READ_DEFAULT_TRUE to
                "flip the literal false storage-read default to true"
        }

        if (expiryGate || adShowGate) {
            if (method.returnType != "Z" && method.returnType != BOXED_BOOLEAN) {
                return Strategy.SKIP to
                    "gate must return boolean (Z) or boxed boolean"
            }
            val returns = instructions.count {
                it.opcode == Opcode.RETURN ||
                    it.opcode == Opcode.RETURN_OBJECT
            }
            if (returns == 0) return Strategy.SKIP to "no return instruction to redirect"
            return Strategy.FORCE_FALSE to
                if (adShowGate) {
                    "force ad-visibility gate to false (hide ads)"
                } else {
                    "force expiry gate to the NOT-expired side (false)"
                }
        }

        if (longExpiryGate) {
            if (method.returnType != "J") {
                return Strategy.SKIP to
                    "long expiry gate must return long (J)"
            }
            val returns = instructions.count {
                it.opcode == Opcode.RETURN_WIDE && it is OneRegisterInstruction
            }
            if (returns == 0) return Strategy.SKIP to "no return-wide instruction to redirect"
            return Strategy.LONG_EXPIRY_FUTURE to
                "force $returns return-wide site(s) to the far-future expiry timestamp ($SAFE_EXPIRY)"
        }

        if (reactiveFlip) {
            if (ReactiveStrategies.reactiveFlipSites(instructions, flipped = false).isEmpty()) {
                return Strategy.SKIP to "no reactive premium holder false literal to flip"
            }
            return Strategy.REACTIVE_FLIP_TRUE to
                "flip the false given to the reactive premium holder to true at the call site"
        }

        if (jsonDefaultFlip && !suspendBool && flowKind == null) {
            val hasOpt = instructions.any { ins ->
                ins is ReferenceInstruction &&
                    (ins.reference as? MethodReference)?.let { ref ->
                        ref.definingClass == "Lorg/json/JSONObject;" &&
                            (ref.name == "optBoolean" || ref.name == "optInt")
                    } == true
            }
            if (!hasOpt) {
                return Strategy.SKIP to "no JSONObject.optBoolean/optInt call to flip"
            }
            return Strategy.JSON_DEFAULT_TRUE to
                "flip the literal false/0 JSON default to true/1"
        }

        if (featureFlagKey != null) {
            if (method.returnType != "Z" && method.returnType != BOXED_BOOLEAN) {
                return Strategy.SKIP to
                    "feature-flag gate must return boolean (Z) or boxed boolean"
            }
            val sites = featureFlagSdkSites(instructions, featureFlagKey)
            if (sites.isEmpty()) {
                return Strategy.SKIP to
                    "no feature-flag SDK invoke with premium key \"$featureFlagKey\" to gate"
            }
            return Strategy.FEATURE_FLAG_KEY_TRUE to
                "force the SDK result to true only at the \"$featureFlagKey\" lookup " +
                    "(${sites.size} site(s)); every other key keeps its server value"
        }

        if (suspendBool) {
            return Strategy.SUSPEND_TRUE to
                "resume the continuation with Result.success(true) and return COROUTINE_SUSPENDED"
        }
        when (flowKind) {
            "flow" -> return Strategy.FLOW_TRUE to
                "return flowOf(true) instead of the original flow"
            "stateflow" -> return Strategy.STATEFLOW_TRUE to
                "return a new MutableStateFlow(true) instead of the original flow"
            "livedata" -> return Strategy.LIVEDATA_TRUE to
                "return a new MutableLiveData(true) instead of the original LiveData"
            "sharedflow" -> return Strategy.SHARED_FLOW_TRUE to
                "return a new MutableSharedFlow(true) instead of the original flow"
        }

        if (branchFlip && method.returnType == "V" && branchIndex >= 0) {
            val branchIns = instructions.getOrNull(branchIndex)
            if (branchIns != null &&
                (branchIns.opcode == Opcode.IF_EQZ || branchIns.opcode == Opcode.IF_NEZ)
            ) {
                val mode = if (branchTakeTarget) "always taken (goto premium path)" else "never taken (paywall path skipped)"
                return Strategy.BRANCH_FLIP to
                    "rewrite the boolean branch at instruction $branchIndex so it is $mode"
            }
            return Strategy.SKIP to "branch-flip site no longer matches the expected branch"
        }

        if (method.returnType == "V") {
            val field = findFieldConst(instructions, 0, buildConfigField)
                ?: return Strategy.SKIP to
                    "void method has no unique `const 0x0` before a boolean field write"
            val op = if (field.opcode == Opcode.CONST_4) "const/4" else "const/16"
            return Strategy.FIELD_TRUE to
                "$op v${field.register}, 0x0 → 0x1 before ${field.fieldName} = false"
        }

        if (method.returnType == BOXED_BOOLEAN) {
            val returns = instructions.count {
                it.opcode == Opcode.RETURN_OBJECT && it is OneRegisterInstruction
            }
            if (returns == 0) return Strategy.SKIP to "no return-object instruction to redirect"
            return Strategy.BOXED_TRUE to "redirect $returns return-object site(s) to Boolean.TRUE"
        }

        val returnSites = instructions.withIndex()
            .filter { it.value.opcode == Opcode.RETURN }
        if (returnSites.isEmpty()) return Strategy.SKIP to "no return instruction to redirect"

        // CONST_FLIP only flips direct `const 0; return vX` pairs. Only use it
        // when every return is such a pair and there are no branches that could
        // jump straight to a return and bypass the flipped constant.
        val literals = returnSites.map { directReturnLiteral(instructions, it.index) }
        val allDirectConst = literals.all { it != null }
        val hasBranch = instructions.any { isBranch(opcode = it.opcode) }
        if (allDirectConst && !hasBranch) {
            val zeros = literals.count { it == 0 }
            val ones = literals.count { it == 1 }
            if (zeros == 0) return Strategy.SKIP to "all direct boolean returns are already 0x1"
            val detail = if (ones == 0) {
                "flip $zeros direct const-0 return(s) to 0x1"
            } else {
                "flip $zeros direct const-0 return(s) to 0x1 (keeping $ones const-1 return(s))"
            }
            return Strategy.CONST_FLIP to detail
        }

        return Strategy.RETURN_OVERRIDE to
            "redirect ${returnSites.size} return site(s) to 0x1"
    }

    /**
     * Returns the literal loaded by the instruction immediately before a
     * `return vX`, when that instruction is `const/4` or `const/16` writing the
     * same register. Returns null for any other return shape.
     */
    private fun directReturnLiteral(instructions: List<Instruction>, returnIndex: Int): Int? {
        if (returnIndex <= 0 || returnIndex >= instructions.size) return null
        val ret = instructions[returnIndex]
        if (ret.opcode != Opcode.RETURN) return null
        val retOne = ret as? OneRegisterInstruction ?: return null
        val prev = instructions[returnIndex - 1]
        val prevOp = prev.opcode
        if (prevOp != Opcode.CONST_4 && prevOp != Opcode.CONST_16) return null
        val prevOne = prev as? OneRegisterInstruction ?: return null
        val prevNarrow = prev as? NarrowLiteralInstruction ?: return null
        if (prevOne.registerA != retOne.registerA) return null
        return prevNarrow.narrowLiteral
    }

    private fun isBranch(opcode: Opcode): Boolean {
        // Opcode.name is the smali name (for example "if-eqz" or "goto/16"),
        // not the enum constant name, so compare case-insensitively against
        // both spellings. Missing a branch here makes CONST_FLIP rewrite a
        // branched method where a branch can jump straight to `return vX`
        // and bypass the flipped constant.
        val name = opcode.name.lowercase(Locale.US)
        return name.startsWith("if-") || name.startsWith("if_") ||
            name.startsWith("goto") ||
            opcode == Opcode.PACKED_SWITCH || opcode == Opcode.SPARSE_SWITCH
    }

    /**
     * Computes the exact string a signature-hash helper should return after the
     * APK is re-signed: the original certificate digest, encoded the same way the
     * method encoded it (Android `Base64.DEFAULT` adds a trailing newline, while
     * `NO_WRAP` does not; a final `trim()` also removes it).
     */
    internal fun signatureHashReplacement(
        method: Method,
        cert: OriginalCertificate
    ): String? {
        val impl = method.implementation ?: return null
        val instructions = try {
            impl.instructions.toList()
        } catch (_: Throwable) {
            return null
        }

        var digestCall = false
        var base64Call = false
        var signatureRead = false
        var trimCall = false
        var sha1Literal = false
        var sha256Literal = false
        var otherDigestLiteral = false

        for (instr in instructions) {
            if (instr is ReferenceInstruction) {
                when (val ref = instr.reference) {
                    is MethodReference -> {
                        if (ref.definingClass == "Ljava/security/MessageDigest;" &&
                            ref.name == "getInstance"
                        ) {
                            digestCall = true
                        }
                        if (ref.definingClass == "Landroid/util/Base64;" &&
                            ref.name == "encodeToString"
                        ) {
                            base64Call = true
                        }
                        if ((ref.definingClass == "Ljava/lang/String;" ||
                                ref.definingClass == "Lkotlin/text/StringsKt;") &&
                            ref.name == "trim"
                        ) {
                            trimCall = true
                        }
                        if (ref.definingClass == "Landroid/content/pm/Signature;" &&
                            ref.name == "toByteArray"
                        ) {
                            signatureRead = true
                        }
                    }
                    is FieldReference -> {
                        if (ref.definingClass == "Landroid/content/pm/PackageInfo;" &&
                            (ref.name == "signatures" || ref.name == "signingInfo")
                        ) {
                            signatureRead = true
                        }
                    }
                    is StringReference -> {
                        when (ref.string.uppercase()) {
                            "SHA", "SHA-1", "SHA1" -> sha1Literal = true
                            "SHA-256", "SHA256" -> sha256Literal = true
                            "MD5", "MD2", "MD5-OPENSSL" -> otherDigestLiteral = true
                        }
                    }
                    else -> {}
                }
            }
        }

        if (!digestCall || !base64Call || !signatureRead) return null
        if (otherDigestLiteral) return null
        if (sha1Literal && sha256Literal) return null

        val base = if (sha256Literal) cert.sha256Base64 else cert.sha1Base64
        val noWrap = base64NoWrap(instructions) == true || trimCall
        return if (noWrap) base else base + "\n"
    }

    /** True when a `Base64.encodeToString` call passes NO_WRAP (or URL_SAFE|NO_WRAP). */
    private fun base64NoWrap(instructions: List<Instruction>): Boolean? {
        for (i in instructions.indices) {
            val ins = instructions[i]
            if (ins !is ReferenceInstruction) continue
            val ref = ins.reference as? MethodReference ?: continue
            if (ref.definingClass != "Landroid/util/Base64;" || ref.name != "encodeToString") continue
            val flagsReg = lastArgumentRegister(ins) ?: return null
            for (j in (i - 1) downTo maxOf(0, i - 16)) {
                val prev = instructions[j]
                if (prev !is OneRegisterInstruction || prev !is NarrowLiteralInstruction) continue
                if (prev.registerA != flagsReg) continue
                if (prev.opcode != Opcode.CONST_4 && prev.opcode != Opcode.CONST_16) continue
                val flags = prev.narrowLiteral
                return when {
                    (flags and 2) != 0 -> true   // NO_WRAP
                    (flags and 4) != 0 -> false  // CRLF
                    flags == 0 -> false          // DEFAULT
                    else -> null
                }
            }
            return null
        }
        return null
    }

    /** Last register used as an invoke argument (the flags int of encodeToString). */
    private fun lastArgumentRegister(ins: Instruction): Int? {
        val count = (ins as? VariableRegisterInstruction)?.registerCount ?: return null
        if (count <= 0) return null
        if (ins is RegisterRangeInstruction) {
            return ins.startRegister + count - 1
        }
        if (ins is FiveRegisterInstruction) {
            return when (count) {
                1 -> ins.registerC
                2 -> ins.registerD
                3 -> ins.registerE
                4 -> ins.registerF
                5 -> ins.registerG
                else -> null
            }
        }
        return null
    }

    private fun findFieldConst(
        instructions: List<Instruction>,
        literal: Int,
        onlyFieldName: String? = null
    ): FieldConst? {
        for (i in 1 until instructions.size) {
            val put = instructions[i]
            // Boolean fields (true) and int entitlement-state fields (1) share
            // the same const-0 -> const-1 flip.
            val isFieldPut = put.opcode == Opcode.IPUT_BOOLEAN ||
                put.opcode == Opcode.SPUT_BOOLEAN ||
                put.opcode == Opcode.IPUT || put.opcode == Opcode.SPUT
            if (!isFieldPut) continue
            val prev = instructions[i - 1]
            val prevOpcode = prev.opcode
            val prevNarrow = prev as? NarrowLiteralInstruction ?: continue
            val prevOne = prev as? OneRegisterInstruction ?: continue
            if (prevNarrow.narrowLiteral != literal) continue
            if (prevOpcode != Opcode.CONST_4 && prevOpcode != Opcode.CONST_16) continue

            val valueRegister = (put as? OneRegisterInstruction)?.registerA ?: continue
            if (valueRegister != prevOne.registerA) continue

            if (onlyFieldName == null) {
                val uses = instructions.count {
                    (it.opcode == Opcode.IPUT_BOOLEAN || it.opcode == Opcode.SPUT_BOOLEAN ||
                        it.opcode == Opcode.IPUT || it.opcode == Opcode.SPUT) &&
                        it is OneRegisterInstruction && it.registerA == prevOne.registerA
                }
                if (uses != 1) continue
            }

            val ref = (put as? ReferenceInstruction)?.reference as? FieldReference ?: continue
            if (onlyFieldName != null && ref.name != onlyFieldName) continue
            return FieldConst(i - 1, prevOne.registerA, prevOpcode, ref.name)
        }
        return null
    }

    private fun patchDex(
        dex: DexBackedDexFile,
        targets: List<Target>,
        applied: MutableList<String>,
        skipped: MutableList<String>,
        patchedTargets: MutableList<Target>
    ): ByteArray? {
        val byClass = HashMap<String, MutableList<Target>>()
        for (t in targets) {
            byClass.getOrPut(t.method.definingClass) { ArrayList() }.add(t)
        }

        val pool = DexPool(dex.opcodes)
        var changed = false
        for (cls in dex.classes) {
            val list = byClass[cls.type]
            if (list == null) {
                pool.internClass(cls)
                continue
            }
            val rebuilt = rebuildClass(cls, list, applied, skipped, patchedTargets)
            if (rebuilt != null) changed = true
            pool.internClass(rebuilt ?: cls)
        }
        if (!changed) return null

        val temp = File.createTempFile("patched", ".dex")
        try {
            val store = org.jf.dexlib2.writer.io.FileDataStore(temp)
            try {
                pool.writeTo(store)
            } catch (t: Throwable) {
                val msg = t.message ?: ""
                if (msg.contains("overflow", ignoreCase = true)) {
                    throw IllegalStateException(
                        "Patched dex exceeds the 65536-entry reference limit of a single " +
                            "dex file (string/type/proto/field/method table): $msg. " +
                            "This APK's dex is already at the limit and cannot absorb " +
                            "the references this patch introduces."
                    )
                }
                throw t
            } finally {
                store.close()
            }
            return temp.readBytes()
        } finally {
            temp.delete()
        }
    }

    /**
     * Strategies to try, in order, when the primary rewrite cannot be
     * constructed for a method. Every fallback still forces the entitled
     * outcome; chains are return-type aware so a fallback never produces
     * a value the caller cannot accept.
     */
    internal fun fallbackChain(strategy: Strategy, returnType: String): List<Strategy> {
        val byReturn = when (returnType) {
            "Z" -> listOf(Strategy.RETURN_OVERRIDE, Strategy.CONST_FLIP)
            BOXED_BOOLEAN -> listOf(Strategy.BOXED_TRUE, Strategy.RETURN_OVERRIDE)
            "V" -> listOf(Strategy.FIELD_TRUE)
            else -> emptyList()
        }
        val chain = when (strategy) {
            Strategy.CONST_FLIP -> listOf(Strategy.RETURN_OVERRIDE)
            Strategy.RETURN_OVERRIDE -> listOf(Strategy.CONST_FLIP)
            Strategy.EARLY_TRUE -> listOf(Strategy.RETURN_OVERRIDE, Strategy.CONST_FLIP)
            Strategy.EARLY_BOXED_TRUE -> listOf(Strategy.BOXED_TRUE, Strategy.RETURN_OVERRIDE)
            Strategy.BOXED_TRUE -> listOf(Strategy.RETURN_OVERRIDE)
            Strategy.FIELD_TRUE -> byReturn
            Strategy.SETTER_FORCE_TRUE -> byReturn
            Strategy.PREF_WRITE_TRUE -> byReturn
            Strategy.JSON_DEFAULT_TRUE -> byReturn
            Strategy.FEATURE_FLAG_KEY_TRUE -> byReturn
            Strategy.BRANCH_FLIP -> byReturn
            Strategy.REACTIVE_FLIP_TRUE -> when (returnType) {
                "Lkotlinx/coroutines/flow/StateFlow;",
                "Lkotlinx/coroutines/flow/MutableStateFlow;" -> listOf(Strategy.STATEFLOW_TRUE)
                "Lkotlinx/coroutines/flow/SharedFlow;",
                "Lkotlinx/coroutines/flow/MutableSharedFlow;" -> listOf(Strategy.SHARED_FLOW_TRUE)
                "Lkotlinx/coroutines/flow/Flow;" -> listOf(Strategy.FLOW_TRUE)
                "Landroidx/lifecycle/LiveData;",
                "Landroidx/lifecycle/MutableLiveData;" -> listOf(Strategy.LIVEDATA_TRUE)
                else -> emptyList()
            }
            Strategy.SUSPEND_TRUE -> listOf(Strategy.EARLY_BOXED_TRUE)
            Strategy.FLOW_TRUE -> listOf(Strategy.STATEFLOW_TRUE)
            else -> emptyList()
        }
        return chain.filter { it != strategy }
    }

    private fun rebuildClass(
        cls: ClassDef,
        targets: List<Target>,
        applied: MutableList<String>,
        skipped: MutableList<String>,
        patchedTargets: MutableList<Target>
    ): ClassDef? {
        // Grouped (not associated): one caller method can carry several
        // caller-side targets (one per SDK gate it invokes).
        val bySig = targets.groupBy { it.signature }
        val newMethods = ArrayList<Method>()
        var changed = false

        for (method in cls.methods) {
            val methodTargets = bySig[signatureOf(cls.type, method)]
            if (methodTargets.isNullOrEmpty()) {
                newMethods.add(method)
                continue
            }

            var impl = method.implementation
            var methodChanged = false
            for (target in methodTargets) {
                val current = impl ?: break
                var usedTarget: Target? = null
                var next: MethodImplementation? = null
                for (candidateStrategy in listOf(target.strategy) +
                    fallbackChain(target.strategy, method.returnType)
                ) {
                    val staged = ImmutableMethod(
                        method.definingClass,
                        method.name,
                        method.parameters,
                        method.returnType,
                        method.accessFlags,
                        method.annotations,
                        method.hiddenApiRestrictions,
                        current
                    )
                    val attempt = if (candidateStrategy == target.strategy) {
                        target
                    } else {
                        target.copy(
                            strategy = candidateStrategy,
                            // FIELD_TRUE applied as a fallback is not tied to
                            // the original target's field/key name; verify the
                            // flipped const-0 store generically.
                            fieldName = if (candidateStrategy == Strategy.FIELD_TRUE) {
                                null
                            } else {
                                target.fieldName
                            }
                        )
                    }
                    next = try {
                        applyStrategy(staged, attempt)
                    } catch (t: Throwable) {
                        null
                    }
                    if (next != null) {
                        usedTarget = attempt
                        break
                    }
                }
                val appliedTarget = usedTarget
                if (next == null || appliedTarget == null) {
                    skipped.add("${target.signature} — rewrite failed (${target.strategy})")
                    continue
                }
                impl = next
                methodChanged = true
                patchedTargets.add(appliedTarget)
                val fallbackNote = if (appliedTarget.strategy != target.strategy) {
                    " (fallback from ${target.strategy})"
                } else {
                    ""
                }
                applied.add("${target.signature} — ${appliedTarget.strategy} · ${target.detail}$fallbackNote")
            }

            if (!methodChanged || impl == null) {
                newMethods.add(method)
                continue
            }

            changed = true
            newMethods.add(
                ImmutableMethod(
                    method.definingClass,
                    method.name,
                    method.parameters,
                    method.returnType,
                    method.accessFlags,
                    method.annotations,
                    method.hiddenApiRestrictions,
                    impl
                )
            )
        }

        if (!changed) return null

        return ImmutableClassDef(
            cls.type,
            cls.accessFlags,
            cls.superclass,
            cls.interfaces.toList(),
            cls.sourceFile,
            cls.annotations,
            cls.fields,
            newMethods
        )
    }

    /**
     * Before/after instruction listing for the plan preview: renders the
     * original body and the body produced by [applyStrategy] (first lines
     * only) so the user can see exactly what the rewrite will do.
     */
    private fun patchPreview(target: Target): Pair<String, String> {
        if (target.strategy == Strategy.SKIP) return "" to ""
        val impl = target.method.implementation ?: return "" to ""
        val header = previewHeader(target.method, impl)
        val before = header + "\n" + instructionPreview(impl)
        val patched = try {
            applyStrategy(target.method, target)
        } catch (_: Throwable) {
            null
        } ?: return before to ""
        return before to (previewHeader(target.method, patched) + "\n" + instructionPreview(patched))
    }

    /** One-line method context shown above the instruction listing. */
    private fun previewHeader(method: Method, impl: MethodImplementation): String {
        val params = method.parameterTypes.joinToString(",")
        val count = try {
            impl.instructions.count()
        } catch (_: Throwable) {
            -1
        }
        return "${method.definingClass}->${method.name}($params)${method.returnType} " +
            "[regs=${impl.registerCount}, insns=$count]"
    }

    private fun instructionPreview(impl: MethodImplementation?, maxLines: Int = 40): String {
        if (impl == null) return ""
        val instructions = try {
            impl.instructions.toList()
        } catch (_: Throwable) {
            return ""
        }
        if (instructions.isEmpty()) return ""
        val shown = instructions.take(maxLines)
        val text = shown.joinToString("\n") { describeInstruction(it) }
        return if (instructions.size > maxLines) {
            text + "\n… (+${instructions.size - maxLines} more)"
        } else {
            text
        }
    }

    private fun describeInstruction(ins: Instruction): String {
        val sb = StringBuilder(ins.opcode.name)
        when (ins) {
            is FiveRegisterInstruction -> sb.append(" {")
                .append(
                    listOf(ins.registerC, ins.registerD, ins.registerE, ins.registerF, ins.registerG)
                        .take(ins.registerCount)
                        .joinToString(",") { "v$it" }
                )
                .append("}")
            is OneRegisterInstruction -> sb.append(" v").append(ins.registerA)
        }
        if (ins is ReferenceInstruction) {
            sb.append(" ").append(ins.reference.toString())
        }
        if (ins is NarrowLiteralInstruction) {
            sb.append(", #").append(ins.narrowLiteral)
        }
        if (ins is WideLiteralInstruction) {
            sb.append(", #").append(ins.wideLiteral)
        }
        // Goto formats carry only a code offset (no literal interface).
        when (ins) {
            is Instruction10t -> sb.append(", goto ").append(ins.codeOffset)
            is Instruction20t -> sb.append(", goto ").append(ins.codeOffset)
            is Instruction30t -> sb.append(", goto ").append(ins.codeOffset)
            else -> Unit
        }
        return sb.toString()
    }


    /**
     * Suspend boolean getter construction: load Boolean.TRUE, resume the
     * continuation (last parameter) with it — the erased representation of
     * Result.success(true) — then return COROUTINE_SUSPENDED, exactly the
     * shape kotlinc emits for a resumed suspend call.
     */
    internal fun buildSuspendTrue(method: Method): MethodImplementation? {
        val impl = method.implementation ?: return null
        val regCount = maxOf(impl.registerCount, parameterWidth(method) + 1, 2)
        // The continuation is the last parameter, i.e. register regCount-1,
        // which exceeds format 35c's v0-v15 range on real state machines.
        // Copy it into v1 first (when it isn't already there).
        val contReg = regCount - 1
        val boolReg = 0
        val contCopyReg = 1
        val mutable = MutableMethodImplementation(regCount)
        mutable.addInstruction(
            BuilderInstruction21c(
                Opcode.SGET_OBJECT,
                boolReg,
                ImmutableFieldReference(BOXED_BOOLEAN, "TRUE", BOXED_BOOLEAN)
            )
        )
        if (contReg != contCopyReg) {
            // 12x move-object only encodes v0-v15; /16 (32x) is the wide form.
            if (contReg > 15) {
                mutable.addInstruction(
                    BuilderInstruction32x(Opcode.MOVE_OBJECT_16, contCopyReg, contReg)
                )
            } else {
                mutable.addInstruction(
                    BuilderInstruction12x(Opcode.MOVE_OBJECT, contCopyReg, contReg)
                )
            }
        }
        mutable.addInstruction(
            BuilderInstruction35c(
                Opcode.INVOKE_INTERFACE,
                2,
                contCopyReg, boolReg, 0, 0, 0,
                ImmutableMethodReference(
                    "Lkotlin/coroutines/Continuation;",
                    "resumeWith",
                    listOf("Ljava/lang/Object;"),
                    "V"
                )
            )
        )
        mutable.addInstruction(
            BuilderInstruction35c(
                Opcode.INVOKE_STATIC,
                0,
                0, 0, 0, 0, 0,
                ImmutableMethodReference(
                    "Lkotlin/coroutines/intrinsics/IntrinsicsKt;",
                    "getCOROUTINE_SUSPENDED",
                    emptyList(),
                    "Ljava/lang/Object;"
                )
            )
        )
        mutable.addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, boolReg))
        mutable.addInstruction(BuilderInstruction11x(Opcode.RETURN_OBJECT, boolReg))
        return mutable
    }

    /** Counts invokes of [gateSig] whose result is captured by the next move-result. */
    internal fun callerSideSites(impl: MethodImplementation, gateSig: String): Int {
        val instructions = impl.instructions.toList()
        var sites = 0
        for (i in instructions.indices) {
            val ins = instructions[i]
            if (ins !is ReferenceInstruction) continue
            val ref = ins.reference as? MethodReference ?: continue
            if (signatureOfRef(ref) != gateSig) continue
            val next = instructions.getOrNull(i + 1) ?: continue
            if (next.opcode == Opcode.MOVE_RESULT || next.opcode == Opcode.MOVE_RESULT_OBJECT) {
                sites++
            }
        }
        return sites
    }

    /**
     * Branch-flip construction: at the recorded branch instruction, either
     * nop it (never taken: paywall path was the branch target) or replace
     * it with an unconditional goto to the same target (always taken:
     * paywall was the fallthrough). Direction was decided by the analyzer
     * from which side referenced paywall/subscription/upgrade code.
     */
    internal fun buildBranchFlip(method: Method, target: Target): MethodImplementation? {
        val impl = method.implementation ?: return null
        val index = target.targetIndex
        if (index < 0) return null
        val mutable = MutableMethodImplementation(impl)
        val instructions = mutable.instructions.toList()
        val branch = instructions.getOrNull(index) as? BuilderInstruction21t ?: return null
        if (branch.opcode != Opcode.IF_EQZ && branch.opcode != Opcode.IF_NEZ) return null
        if (target.stringValue == "TAKE") {
            // goto/16 carries a signed 16-bit code-unit offset (max 32767).
            // Large methods can exceed that even though the branch itself is
            // legal, so switch to goto/32 (same target label, full 32-bit
            // offset) once the body is big enough to risk overflow.
            val replacement = if (instructions.size > 6000) {
                BuilderInstruction30t(Opcode.GOTO_32, branch.target)
            } else {
                BuilderInstruction20t(Opcode.GOTO_16, branch.target)
            }
            mutable.replaceInstruction(index, replacement)
        } else {
            mutable.replaceInstruction(index, BuilderInstruction10x(Opcode.NOP))
        }
        return mutable
    }

    internal fun verifiedBranchFlip(impl: MethodImplementation, target: Target): Boolean {
        val instructions = impl.instructions.toList()
        val ins = instructions.getOrNull(target.targetIndex) ?: return false
        return if (target.stringValue == "TAKE") {
            ins.opcode == Opcode.GOTO_16 || ins.opcode == Opcode.GOTO_32
        } else {
            ins.opcode == Opcode.NOP
        }
    }

    /**
     * Caller-side construction: at every invoke of the gate method inside
     * this (app-owned) caller, replace the following move-result with
     * const/4 1 (Z) or sget Boolean.TRUE (boxed), so the caller observes
     * "entitled" without touching the SDK/library gate body.
     */
    internal fun buildCallerSideTrue(method: Method, target: Target): MethodImplementation? {
        val impl = method.implementation ?: return null
        val gateSig = target.gateSignature ?: target.signature
        val mutable = MutableMethodImplementation(impl)
        val instructions = mutable.instructions.toList()
        var changed = false
        for (i in instructions.indices) {
            val ins = instructions[i]
            if (ins !is ReferenceInstruction) continue
            val ref = ins.reference as? MethodReference ?: continue
            if (signatureOfRef(ref) != gateSig) continue
            val next = instructions.getOrNull(i + 1) ?: continue
            val dest = (next as? OneRegisterInstruction)?.registerA ?: continue
            when (next.opcode) {
                Opcode.MOVE_RESULT -> {
                    // move-result destinations go up to v255, beyond const/4's
                    // v0-v15 nibble range; const/16 covers the wide registers.
                    val forced = if (dest in 0..15) {
                        BuilderInstruction11n(Opcode.CONST_4, dest, 1)
                    } else {
                        BuilderInstruction21s(Opcode.CONST_16, dest, 1)
                    }
                    mutable.replaceInstruction(i + 1, forced)
                    changed = true
                }
                Opcode.MOVE_RESULT_OBJECT -> {
                    mutable.replaceInstruction(
                        i + 1,
                        BuilderInstruction21c(
                            Opcode.SGET_OBJECT, dest,
                            ImmutableFieldReference(BOXED_BOOLEAN, "TRUE", BOXED_BOOLEAN)
                        )
                    )
                    changed = true
                }
                else -> Unit
            }
        }
        return if (changed) mutable else null
    }

    /**
     * Int caller-side flip: at every invoke of the billing getter inside
     * this (app-owned) caller, replace the following move-result with
     * const [value] (1 = PURCHASED for getPurchaseState, 0 = OK for
     * getResponseCode), leaving the rest of the caller untouched.
     */
    internal fun buildCallerSideConst(
        method: Method,
        target: Target,
        value: Int
    ): MethodImplementation? {
        val impl = method.implementation ?: return null
        val gateSig = target.gateSignature
            ?: if (value == 1) PURCHASE_STATE_SIG else RESPONSE_CODE_SIG
        val mutable = MutableMethodImplementation(impl)
        val instructions = mutable.instructions.toList()
        var changed = false
        for (i in instructions.indices) {
            val ins = instructions[i]
            if (ins !is ReferenceInstruction) continue
            val ref = ins.reference as? MethodReference ?: continue
            if (signatureOfRef(ref) != gateSig) continue
            val next = instructions.getOrNull(i + 1) ?: continue
            if (next.opcode != Opcode.MOVE_RESULT) continue
            val dest = (next as? OneRegisterInstruction)?.registerA ?: continue
            val forced = if (dest in 0..15) {
                BuilderInstruction11n(Opcode.CONST_4, dest, value)
            } else {
                BuilderInstruction21s(Opcode.CONST_16, dest, value)
            }
            mutable.replaceInstruction(i + 1, forced)
            changed = true
        }
        return if (changed) mutable else null
    }

    private fun isForcedConstLoad(ins: Instruction?, value: Int): Boolean =
        (ins?.opcode == Opcode.CONST_4 || ins?.opcode == Opcode.CONST_16) &&
            (ins as? NarrowLiteralInstruction)?.narrowLiteral == value

    /**
     * Verification against the unpatched body: only the result-capturing
     * invoke sites recorded before patching are checked for the forced const.
     */
    internal fun verifiedCallerSideConst(
        impl: MethodImplementation,
        gateSig: String,
        original: MethodImplementation?,
        value: Int
    ): Boolean {
        if (original == null) return false
        val sites = try {
            callerResultSiteIndices(original.instructions.toList(), gateSig)
        } catch (_: Throwable) {
            return false
        }
        if (sites.isEmpty()) return false
        val patched = impl.instructions.toList()
        return sites.all { index -> isForcedConstLoad(patched.getOrNull(index), value) }
    }

    private fun callerResultSiteIndices(
        instructions: List<Instruction>,
        gateSig: String
    ): List<Int> {
        val sites = ArrayList<Int>()
        for (i in instructions.indices) {
            val ref = (instructions[i] as? ReferenceInstruction)?.reference as? MethodReference
                ?: continue
            if (signatureOfRef(ref) != gateSig) continue
            val next = instructions.getOrNull(i + 1)?.opcode
            if (next == Opcode.MOVE_RESULT || next == Opcode.MOVE_RESULT_OBJECT) {
                sites.add(i + 1)
            }
        }
        return sites
    }

    private fun isForcedTrueLoad(ins: Instruction?): Boolean = when (ins?.opcode) {
        Opcode.CONST_4, Opcode.CONST_16 ->
            (ins as? NarrowLiteralInstruction)?.narrowLiteral == 1
        Opcode.SGET_OBJECT ->
            (ins as? ReferenceInstruction)?.let { instr ->
                (instr.reference as? FieldReference)?.let { f ->
                    f.definingClass == BOXED_BOOLEAN && f.name == "TRUE"
                } == true
            } == true
        else -> false
    }

    /**
     * Every result-capturing invoke of the gate in this body is followed by a
     * forced-true load instead of a move-result. Invokes whose result is
     * ignored are left untouched by [buildCallerSideTrue] and are not failures.
     */
    internal fun verifiedCallerSideTrue(impl: MethodImplementation, gateSig: String): Boolean {
        val instructions = impl.instructions.toList()
        var invites = 0
        for (i in instructions.indices) {
            val ref = (instructions[i] as? ReferenceInstruction)?.reference as? MethodReference
                ?: continue
            if (signatureOfRef(ref) != gateSig) continue
            val next = instructions.getOrNull(i + 1) ?: continue
            val captured = when (next.opcode) {
                Opcode.MOVE_RESULT, Opcode.MOVE_RESULT_OBJECT,
                Opcode.CONST_4, Opcode.CONST_16, Opcode.SGET_OBJECT -> true
                else -> false
            }
            if (!captured) continue
            invites++
            if (!isForcedTrueLoad(next)) return false
        }
        return invites > 0
    }

    /**
     * Verification against the unpatched body: only the result-capturing
     * invoke sites recorded before patching are checked, so an unrelated
     * `const/4` after an ignored invoke cannot be mistaken for a patch site.
     */
    internal fun verifiedCallerSideTrue(
        impl: MethodImplementation,
        gateSig: String,
        original: MethodImplementation?
    ): Boolean {
        if (original == null) return verifiedCallerSideTrue(impl, gateSig)
        val sites = try {
            callerResultSiteIndices(original.instructions.toList(), gateSig)
        } catch (_: Throwable) {
            return false
        }
        if (sites.isEmpty()) return false
        val patched = impl.instructions.toList()
        return sites.all { index -> isForcedTrueLoad(patched.getOrNull(index)) }
    }

    private fun signatureOfRef(ref: MethodReference): String {
        val params = ref.parameterTypes.joinToString("") { it.toString() }
        return "${ref.definingClass}->${ref.name}($params)${ref.returnType}"
    }

    /** Flow<Boolean> getter construction: return `flowOf(true)` via a one-element Boolean array. */
    internal fun buildFlowTrue(method: Method): MethodImplementation? {
        val impl = method.implementation ?: return null
        val regCount = maxOf(impl.registerCount, parameterWidth(method) + 3, 3)
        val arrayReg = 0
        val indexReg = 1
        val valueReg = 2
        val mutable = MutableMethodImplementation(regCount)
        mutable.addInstruction(BuilderInstruction11n(Opcode.CONST_4, indexReg, 1))
        mutable.addInstruction(
            BuilderInstruction22c(
                Opcode.NEW_ARRAY,
                arrayReg,
                indexReg,
                ImmutableTypeReference("[Ljava/lang/Boolean;")
            )
        )
        mutable.addInstruction(
            BuilderInstruction21c(
                Opcode.SGET_OBJECT,
                valueReg,
                ImmutableFieldReference(BOXED_BOOLEAN, "TRUE", BOXED_BOOLEAN)
            )
        )
        // The array length above used const 1 in indexReg; the element
        // index must be 0. (Previously the same register value 1 was
        // used as the APUT index into the length-1 array, which throws
        // ArrayIndexOutOfBoundsException at runtime.)
        mutable.addInstruction(BuilderInstruction11n(Opcode.CONST_4, indexReg, 0))
        // 23x operand order for aput-object is (value, array, index).
        mutable.addInstruction(BuilderInstruction23x(Opcode.APUT_OBJECT, valueReg, arrayReg, indexReg))
        mutable.addInstruction(
            BuilderInstruction35c(
                Opcode.INVOKE_STATIC,
                1,
                arrayReg, 0, 0, 0, 0,
                ImmutableMethodReference(
                    "Lkotlinx/coroutines/flow/FlowKt;",
                    "flowOf",
                    listOf("[Ljava/lang/Object;"),
                    "Lkotlinx/coroutines/flow/Flow;"
                )
            )
        )
        mutable.addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, arrayReg))
        mutable.addInstruction(BuilderInstruction11x(Opcode.RETURN_OBJECT, arrayReg))
        return mutable
    }

    /** Holder construction shared by StateFlow/LiveData getters: new holder(true), returned directly. */
    private fun buildHolderTrue(method: Method, holderClass: String): MethodImplementation? {
        val impl = method.implementation ?: return null
        val regCount = maxOf(impl.registerCount, parameterWidth(method) + 2, 2)
        val mutable = MutableMethodImplementation(regCount)
        mutable.addInstruction(
            BuilderInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference(holderClass))
        )
        mutable.addInstruction(
            BuilderInstruction21c(
                Opcode.SGET_OBJECT,
                1,
                ImmutableFieldReference(BOXED_BOOLEAN, "TRUE", BOXED_BOOLEAN)
            )
        )
        mutable.addInstruction(
            BuilderInstruction35c(
                Opcode.INVOKE_DIRECT,
                2,
                0, 1, 0, 0, 0,
                ImmutableMethodReference(
                    holderClass,
                    "<init>",
                    listOf("Ljava/lang/Object;"),
                    "V"
                )
            )
        )
        mutable.addInstruction(BuilderInstruction11x(Opcode.RETURN_OBJECT, 0))
        return mutable
    }

    internal fun buildStateFlowTrue(method: Method): MethodImplementation? =
        buildHolderTrue(method, "Lkotlinx/coroutines/flow/StateFlowImpl;")

    internal fun buildLiveDataTrue(method: Method): MethodImplementation? =
        buildHolderTrue(method, "Landroidx/lifecycle/MutableLiveData;")

    /**
     * SharedFlow<Boolean> getter construction: new MutableSharedFlow(1, 0,
     * DROP_OLDEST) with true pre-emitted, returned directly. tryEmit on a
     * replay=1 flow with no collectors buffers the value for subscribers.
     */
    internal fun buildSharedFlowTrue(method: Method): MethodImplementation? {
        val impl = method.implementation ?: return null
        val regCount = maxOf(impl.registerCount, parameterWidth(method) + 4, 4)
        val mutable = MutableMethodImplementation(regCount)
        mutable.addInstruction(
            BuilderInstruction21c(
                Opcode.NEW_INSTANCE, 0,
                ImmutableTypeReference("Lkotlinx/coroutines/flow/MutableSharedFlowImpl;")
            )
        )
        mutable.addInstruction(BuilderInstruction11n(Opcode.CONST_4, 1, 1))
        mutable.addInstruction(BuilderInstruction11n(Opcode.CONST_4, 2, 0))
        mutable.addInstruction(
            BuilderInstruction21c(
                Opcode.SGET_OBJECT, 3,
                ImmutableFieldReference(
                    "Lkotlinx/coroutines/flow/BufferOverflow;",
                    "DROP_OLDEST",
                    "Lkotlinx/coroutines/flow/BufferOverflow;"
                )
            )
        )
        mutable.addInstruction(
            BuilderInstruction35c(
                Opcode.INVOKE_DIRECT,
                4,
                0, 1, 2, 3, 0,
                ImmutableMethodReference(
                    "Lkotlinx/coroutines/flow/MutableSharedFlowImpl;",
                    "<init>",
                    listOf("I", "I", "Lkotlinx/coroutines/flow/BufferOverflow;"),
                    "V"
                )
            )
        )
        mutable.addInstruction(
            BuilderInstruction21c(
                Opcode.SGET_OBJECT, 1,
                ImmutableFieldReference(BOXED_BOOLEAN, "TRUE", BOXED_BOOLEAN)
            )
        )
        mutable.addInstruction(
            BuilderInstruction35c(
                Opcode.INVOKE_VIRTUAL,
                2,
                0, 1, 0, 0, 0,
                ImmutableMethodReference(
                    "Lkotlinx/coroutines/flow/MutableSharedFlowImpl;",
                    "tryEmit",
                    listOf("Ljava/lang/Object;"),
                    "Z"
                )
            )
        )
        mutable.addInstruction(BuilderInstruction11x(Opcode.RETURN_OBJECT, 0))
        return mutable
    }

    private fun hasMethodInvoke(impl: MethodImplementation, definingClass: String, name: String): Boolean =
        try {
            impl.instructions.any { ins ->
                ins is ReferenceInstruction &&
                    (ins.reference as? MethodReference)?.let { ref ->
                        ref.definingClass == definingClass && ref.name == name
                    } == true
            }
        } catch (_: Throwable) {
            false
        }

    internal fun verifiedSuspendTrue(impl: MethodImplementation): Boolean {
        val instructions = try {
            impl.instructions.toList()
        } catch (_: Throwable) {
            return false
        }
        val resumeIndex = instructions.indexOfFirst { ins ->
            ins is ReferenceInstruction &&
                (ins.reference as? MethodReference)?.let { ref ->
                    ref.definingClass == "Lkotlin/coroutines/Continuation;" && ref.name == "resumeWith"
                } == true
        }
        if (resumeIndex < 0) return false
        // The resumeWith argument (registerD) must be the register loaded
        // with Boolean.TRUE. registerC is the Continuation receiver, not the
        // boolean argument: checking C rejected every valid wide-register
        // state machine (where the continuation is copied into v1).
        val trueReg = instructions.take(resumeIndex).lastOrNull { ins ->
            ins.opcode == Opcode.SGET_OBJECT &&
                (ins as? ReferenceInstruction)?.let { instr ->
                    (instr.reference as? FieldReference)?.let { ref ->
                        ref.definingClass == BOXED_BOOLEAN && ref.name == "TRUE"
                    } == true
                } == true
        }?.let { (it as? OneRegisterInstruction)?.registerA }
        if (trueReg == null) return false
        val invoke = instructions[resumeIndex] as? FiveRegisterInstruction ?: return false
        return invoke.registerCount >= 2 && invoke.registerD == trueReg
    }

    /** Register holding the [declaring]-typed parameter (setter-math walk). */
    private fun enumParamRegister(method: Method, declaring: String): Int? {
        val impl = method.implementation ?: return null
        val targetIndex = method.parameterTypes.indexOfFirst { it.toString() == declaring }
        if (targetIndex < 0) return null
        val isStatic = (method.accessFlags and 0x8) != 0
        var totalWidth = if (isStatic) 0 else 1
        for (p in method.parameterTypes) {
            val t = p.toString()
            totalWidth += if (t == "J" || t == "D") 2 else 1
        }
        var reg = impl.registerCount - totalWidth
        if (reg < 0) return null
        if (!isStatic) reg++
        for (i in 0 until targetIndex) {
            val t = method.parameterTypes[i].toString()
            reg += if (t == "J" || t == "D") 2 else 1
        }
        return reg
    }

    /**
     * Tier-switch limits factory: overwrite the enum parameter with the
     * premium constant at entry so the ordinal switch takes the premium branch.
     */
    internal fun buildEnumParamPremium(
        method: Method,
        target: Target
    ): MethodImplementation? {
        val declaring = target.enumDeclaringClass ?: return null
        val field = target.enumFieldName ?: target.fieldName ?: return null
        if (method.parameterTypes.count { it.toString() == declaring } != 1) return null
        val reg = enumParamRegister(method, declaring) ?: return null
        val mutable = MutableMethodImplementation(method.implementation ?: return null)
        mutable.addInstruction(
            0,
            BuilderInstruction21c(
                Opcode.SGET_OBJECT,
                reg,
                ImmutableFieldReference(declaring, field, declaring)
            )
        )
        return mutable
    }

    private fun verifiedEnumParamPremium(method: Method, target: Target): Boolean {
        val impl = method.implementation ?: return false
        val first = try {
            impl.instructions.firstOrNull()
        } catch (_: Throwable) {
            null
        } ?: return false
        if (first.opcode != Opcode.SGET_OBJECT) return false
        val one = first as? OneRegisterInstruction ?: return false
        val declaring = target.enumDeclaringClass ?: return false
        if (one.registerA != (enumParamRegister(method, declaring) ?: return false)) return false
        val ref = (first as? ReferenceInstruction)?.reference as? FieldReference ?: return false
        return ref.definingClass == target.enumDeclaringClass &&
            ref.name == (target.enumFieldName ?: target.fieldName) &&
            ref.type == target.enumDeclaringClass
    }

    private fun applyStrategy(
        method: Method,
        target: Target
    ): MethodImplementation? {
        val impl = method.implementation ?: return null
        return when (target.strategy) {
            Strategy.CONST_FLIP -> flipConst(impl)
            Strategy.RETURN_OVERRIDE -> overrideReturns(impl)
            Strategy.BOXED_TRUE -> overrideBoxedTrue(impl)
            Strategy.RETURN_STRING -> overrideReturnsString(impl, target.stringValue ?: INSTALLER_PACKAGE)
            Strategy.NEUTRALIZE -> neutralize(impl)
            Strategy.EARLY_TRUE -> earlyReturnTrue(impl)
            Strategy.EARLY_BOXED_TRUE -> earlyReturnBoxedTrue(impl)
            Strategy.FINISH_ACTIVITY -> finishActivity(method, impl)
            Strategy.FIELD_TRUE -> flipFieldConst(impl, target.fieldName)
            Strategy.FILTER_PROMOTED_LIST ->
                if (method.name == "<init>") {
                    insertPromotedFilterIntoConstructor(method, target)
                } else {
                    buildFilteredListSetter(method, target)
                }
            Strategy.RETURN_ENUM_VALUE -> {
                val constant = target.fieldName ?: return null
                overrideReturnsEnumValue(
                    impl, method.returnType, constant,
                    target.enumDeclaringClass, target.enumFieldName
                )
            }
            Strategy.ENUM_PARAM_PREMIUM -> buildEnumParamPremium(method, target)
            Strategy.SETTER_FORCE_TRUE -> forceSetterValueTrue(method, target)
            Strategy.PREF_WRITE_TRUE ->
                flipPrefWriteTrue(impl, target.fieldName)
            Strategy.FORCE_FALSE -> forceFalseValue(impl, method)
            Strategy.JSON_DEFAULT_TRUE -> flipJsonDefaultTrue(impl, target.fieldName)
            Strategy.FEATURE_FLAG_KEY_TRUE -> forceFeatureFlagKeyTrue(impl, target.fieldName)
            Strategy.PREF_READ_DEFAULT_TRUE -> flipPrefReadDefaultTrue(impl, target.fieldName)
            Strategy.FORCE_CONTAINS_TRUE -> buildForceContainsTrue(impl)
            Strategy.LONG_EXPIRY_FUTURE -> overrideReturnsWide(impl, SAFE_EXPIRY_MILLIS)
            Strategy.REACTIVE_FLIP_TRUE -> flipReactiveTrue(impl)
            Strategy.SUSPEND_TRUE -> buildSuspendTrue(method)
            Strategy.FLOW_TRUE -> buildFlowTrue(method)
            Strategy.STATEFLOW_TRUE -> buildStateFlowTrue(method)
            Strategy.LIVEDATA_TRUE -> buildLiveDataTrue(method)
            Strategy.SHARED_FLOW_TRUE -> buildSharedFlowTrue(method)
            Strategy.CALLER_SIDE_TRUE -> buildCallerSideTrue(method, target)
            Strategy.CALLER_SIDE_PURCHASED -> buildCallerSideConst(method, target, 1)
            Strategy.CALLER_SIDE_RESPONSE_OK -> buildCallerSideConst(method, target, 0)
            Strategy.BRANCH_FLIP -> buildBranchFlip(method, target)
            Strategy.SSL_PROCEED -> TlsBypassScanner.sslProceedBody(method, impl)
            Strategy.TRUST_LIST_RETURN -> TlsBypassScanner.trustListBody(method, impl)
            Strategy.ASSET_REWRITE, Strategy.DOTNET_TRUE, Strategy.SKIP -> null
        }
    }

    /** Same-size replacements, so no branch offsets move. */
    internal fun flipConst(impl: MethodImplementation): MethodImplementation? {
        val mutable = MutableMethodImplementation(impl)
        val instructions = mutable.instructions.toList()
        var changed = false

        for (i in instructions.indices) {
            if (directReturnLiteral(instructions, i) != 0) continue
            val prev = instructions[i - 1]
            val register = (prev as? OneRegisterInstruction)?.registerA ?: continue
            val prevOpcode: Opcode = (prev as Instruction).opcode
            val replacement = if (prevOpcode == Opcode.CONST_4) {
                BuilderInstruction11n(Opcode.CONST_4, register, 1)
            } else {
                BuilderInstruction21s(Opcode.CONST_16, register, 1)
            }
            mutable.replaceInstruction(i - 1, replacement)
            changed = true
        }
        return if (changed) mutable else null
    }

    /**
     * Every `return vX` becomes `goto epilogue`; the epilogue holds
     * `const/16 vX, 0x1` + `return vX`. Labels keep branches valid.
     */
    private fun overrideReturns(impl: MethodImplementation): MethodImplementation? {
        val mutable = MutableMethodImplementation(impl)
        val instructions = mutable.instructions.toList()

        val returnIndices = ArrayList<Int>()
        val registers = LinkedHashSet<Int>()
        instructions.forEachIndexed { index, ins ->
            if (ins.opcode == Opcode.RETURN && ins is OneRegisterInstruction) {
                returnIndices.add(index)
                registers.add(ins.registerA)
            }
        }
        if (returnIndices.isEmpty()) return null
        if (registers.any { it > 255 }) return null

        val epilogues = HashMap<Int, Label>()
        for (r in registers) {
            epilogues[r] = mutable.newLabelForIndex(mutable.instructions.size)
        }

        // Redirect returns first (replacement keeps indices stable).
        for (index in returnIndices.sortedDescending()) {
            val ins = mutable.instructions.getOrNull(index) ?: continue
            if (ins.opcode != Opcode.RETURN || ins !is OneRegisterInstruction) continue
            val label = epilogues[ins.registerA] ?: continue
            mutable.replaceInstruction(index, BuilderInstruction30t(Opcode.GOTO_32, label))
        }

        // Append the success epilogues.
        for (r in registers) {
            mutable.addInstruction(BuilderInstruction21s(Opcode.CONST_16, r, 1))
            mutable.addInstruction(BuilderInstruction11x(Opcode.RETURN, r))
        }

        return mutable
    }

    /**
     * Boxed Boolean gate: every `return-object vX` becomes `goto epilogue`;
     * the epilogue loads `Boolean.TRUE` into vX and returns it.
     */
    /**
     * Enum state getter: every `return-object vX` becomes `goto epilogue`; the
     * epilogue loads the premium enum constant and returns it. Mirrors the
     * boxed-boolean override, but with the enum class's own static field.
     */
    private fun overrideReturnsEnumValue(
        impl: MethodImplementation,
        enumType: String,
        constant: String,
        declaringClass: String? = null,
        fieldName: String? = null
    ): MethodImplementation? {
        val mutable = MutableMethodImplementation(impl)
        val instructions = mutable.instructions.toList()

        val returnIndices = ArrayList<Int>()
        val registers = LinkedHashSet<Int>()
        instructions.forEachIndexed { index, ins ->
            if (ins.opcode == Opcode.RETURN_OBJECT && ins is OneRegisterInstruction) {
                returnIndices.add(index)
                registers.add(ins.registerA)
            }
        }
        if (returnIndices.isEmpty()) return null
        if (registers.any { it > 255 }) return null

        val epilogues = HashMap<Int, Label>()
        for (r in registers) {
            epilogues[r] = mutable.newLabelForIndex(mutable.instructions.size)
        }

        for (index in returnIndices.sortedDescending()) {
            val ins = mutable.instructions.getOrNull(index) ?: continue
            if (ins.opcode != Opcode.RETURN_OBJECT || ins !is OneRegisterInstruction) continue
            val label = epilogues[ins.registerA] ?: continue
            mutable.replaceInstruction(index, BuilderInstruction30t(Opcode.GOTO_32, label))
        }

        // Sealed tiers: the premium value is a subclass singleton field
        // (e.g. MemberStatus$Patron.INSTANCE typed as the subclass).
        val enumField = if (declaringClass != null && fieldName != null) {
            ImmutableFieldReference(declaringClass, fieldName, declaringClass)
        } else {
            ImmutableFieldReference(enumType, constant, enumType)
        }
        for (r in registers) {
            mutable.addInstruction(BuilderInstruction21c(Opcode.SGET_OBJECT, r, enumField))
            mutable.addInstruction(BuilderInstruction11x(Opcode.RETURN_OBJECT, r))
        }
        return mutable
    }

    private fun overrideBoxedTrue(impl: MethodImplementation): MethodImplementation? {
        val mutable = MutableMethodImplementation(impl)
        val instructions = mutable.instructions.toList()

        val returnIndices = ArrayList<Int>()
        val registers = LinkedHashSet<Int>()
        instructions.forEachIndexed { index, ins ->
            if (ins.opcode == Opcode.RETURN_OBJECT && ins is OneRegisterInstruction) {
                returnIndices.add(index)
                registers.add(ins.registerA)
            }
        }
        if (returnIndices.isEmpty()) return null
        if (registers.any { it > 255 }) return null

        val epilogues = HashMap<Int, Label>()
        for (r in registers) {
            epilogues[r] = mutable.newLabelForIndex(mutable.instructions.size)
        }

        for (index in returnIndices.sortedDescending()) {
            val ins = mutable.instructions.getOrNull(index) ?: continue
            if (ins.opcode != Opcode.RETURN_OBJECT || ins !is OneRegisterInstruction) continue
            val label = epilogues[ins.registerA] ?: continue
            mutable.replaceInstruction(index, BuilderInstruction30t(Opcode.GOTO_32, label))
        }

        val trueField = ImmutableFieldReference(BOXED_BOOLEAN, "TRUE", BOXED_BOOLEAN)
        for (r in registers) {
            mutable.addInstruction(BuilderInstruction21c(Opcode.SGET_OBJECT, r, trueField))
            mutable.addInstruction(BuilderInstruction11x(Opcode.RETURN_OBJECT, r))
        }

        return mutable
    }

    /**
     * Installer check: every `return-object vX` becomes `goto epilogue`;
     * the epilogue loads `const-string vX, value` and returns it.
     */
    private fun overrideReturnsString(impl: MethodImplementation, value: String): MethodImplementation? {
        val mutable = MutableMethodImplementation(impl)
        val instructions = mutable.instructions.toList()

        val returnIndices = ArrayList<Int>()
        val registers = LinkedHashSet<Int>()
        instructions.forEachIndexed { index, ins ->
            if (ins.opcode == Opcode.RETURN_OBJECT && ins is OneRegisterInstruction) {
                returnIndices.add(index)
                registers.add(ins.registerA)
            }
        }
        if (returnIndices.isEmpty()) return null
        if (registers.any { it > 255 }) return null

        val epilogues = HashMap<Int, Label>()
        for (r in registers) {
            epilogues[r] = mutable.newLabelForIndex(mutable.instructions.size)
        }

        for (index in returnIndices.sortedDescending()) {
            val ins = mutable.instructions.getOrNull(index) ?: continue
            if (ins.opcode != Opcode.RETURN_OBJECT || ins !is OneRegisterInstruction) continue
            val label = epilogues[ins.registerA] ?: continue
            mutable.replaceInstruction(index, BuilderInstruction30t(Opcode.GOTO_32, label))
        }

        val literal = ImmutableStringReference(value)
        for (r in registers) {
            // Jumbo form carries a 32-bit string index, so large multidex
            // APKs with >65535 strings cannot overflow the 16-bit index.
            mutable.addInstruction(BuilderInstruction31c(Opcode.CONST_STRING_JUMBO, r, literal))
            mutable.addInstruction(BuilderInstruction11x(Opcode.RETURN_OBJECT, r))
        }

        return mutable
    }

    /**
     * Tracker/ad/PairIP wrapper: replace the whole body with `return-void`.
     * Building a fresh implementation also drops the original try/catch
     * ranges, so ART never sees a catch handler whose `move-exception` was
     * turned into a nop.
     */
    private fun neutralize(impl: MethodImplementation): MethodImplementation? {
        if (impl.instructions.none()) return null
        val out = MutableMethodImplementation(impl.registerCount)
        out.addInstruction(BuilderInstruction10x(Opcode.RETURN_VOID))
        return out
    }

    /** PairIP boolean/int guard: body becomes `const/4 v0, 1; return v0`. */
    private fun earlyReturnTrue(impl: MethodImplementation): MethodImplementation? {
        if (impl.registerCount < 1) return null
        val out = MutableMethodImplementation(impl.registerCount)
        out.addInstruction(BuilderInstruction11n(Opcode.CONST_4, 0, 1))
        out.addInstruction(BuilderInstruction11x(Opcode.RETURN, 0))
        return out
    }

    /** PairIP boxed-boolean guard: body becomes `Boolean.TRUE; return-object v0`. */
    private fun earlyReturnBoxedTrue(impl: MethodImplementation): MethodImplementation? {
        if (impl.registerCount < 1) return null
        val out = MutableMethodImplementation(impl.registerCount)
        val trueField = ImmutableFieldReference(BOXED_BOOLEAN, "TRUE", BOXED_BOOLEAN)
        out.addInstruction(BuilderInstruction21c(Opcode.SGET_OBJECT, 0, trueField))
        out.addInstruction(BuilderInstruction11x(Opcode.RETURN_OBJECT, 0))
        return out
    }

    /**
     * PairIP paywall Activity: replace `onStart` with
     * `super.onStart(); finish(); return-void` so the superclass contract is
     * still satisfied (no SuperNotCalledException) and the dialog closes.
     */
    private fun finishActivity(
        method: Method,
        impl: MethodImplementation
    ): MethodImplementation? {
        val isStatic = (method.accessFlags and 0x8) != 0
        if (isStatic) return null
        val paramCount = method.parameterTypes.size + 1
        val thisReg = impl.registerCount - paramCount
        if (thisReg < 0 || thisReg > 15) return null
        val out = MutableMethodImplementation(impl.registerCount)
        val superOnStart = ImmutableMethodReference(
            "Landroid/app/Activity;",
            "onStart",
            emptyList(),
            "V"
        )
        out.addInstruction(
            BuilderInstruction35c(
                Opcode.INVOKE_SUPER,
                1,
                thisReg,
                0,
                0,
                0,
                0,
                superOnStart
            )
        )
        val finish = ImmutableMethodReference(
            "Landroid/app/Activity;",
            "finish",
            emptyList(),
            "V"
        )
        out.addInstruction(
            BuilderInstruction35c(
                Opcode.INVOKE_VIRTUAL,
                1,
                thisReg,
                0,
                0,
                0,
                0,
                finish
            )
        )
        out.addInstruction(BuilderInstruction10x(Opcode.RETURN_VOID))
        return out
    }

    /**
     * Premium boolean field initializer: `const/4 vX, 0x0` before a single
     * `iput-boolean` / `sput-boolean` becomes `const/4 vX, 0x1`.
     * Same instruction size, so branch offsets do not move.
     */
    /** Nearest preceding const-string loaded into [keyRegister], if the first touch of that register is one. */
    /**
     * String feeding [keyRegister] at [invokeIndex], mirroring the
     * analyzer's resolvedStringBefore: direct const-string/jumbo, move
     * chains, StringBuilder append sequences, String.concat and Base64
     * literals decoded just before use. The patcher must resolve keys the
     * same deobfuscated way the analyzer matched them, or a joined key
     * ("is_" + "premium") would never match its reconstructed form.
     */
    internal fun stringKeyBeforePatcher(
        instructions: List<Instruction>,
        invokeIndex: Int,
        keyRegister: Int
    ): String? = resolvedStringBeforePatcher(instructions, invokeIndex, keyRegister, 0)

    private fun resolvedStringBeforePatcher(
        instructions: List<Instruction>,
        invokeIndex: Int,
        keyRegister: Int,
        depth: Int
    ): String? {
        if (depth > 3) return null
        var reg = keyRegister
        var cursor = invokeIndex
        repeat(4) {
            var moved = false
            var j = cursor - 1
            val floor = maxOf(0, cursor - 28)
            while (j >= floor) {
                val ins = instructions[j]
                if (ins is OneRegisterInstruction && ins.registerA == reg) {
                    when {
                        ins.opcode == Opcode.CONST_STRING ||
                            ins.opcode == Opcode.CONST_STRING_JUMBO -> {
                            val ref = (ins as? ReferenceInstruction)?.reference
                                as? StringReference ?: return null
                            return ref.string
                        }
                        ins.opcode.name.startsWith("move-result-object") -> {
                            return reconstructStringFromProducerPatcher(instructions, j - 1, depth)
                        }
                        ins.opcode.name.startsWith("move-object") -> {
                            val two = ins as? TwoRegisterInstruction ?: return null
                            reg = two.registerB
                            cursor = j
                            moved = true
                        }
                        else -> return null
                    }
                    break
                }
                j--
            }
            if (!moved) return null
        }
        return null
    }

    private fun reconstructStringFromProducerPatcher(
        instructions: List<Instruction>,
        producerIndex: Int,
        depth: Int
    ): String? {
        val ins = instructions.getOrNull(producerIndex) ?: return null
        val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference
            ?: return null
        val five = ins as? FiveRegisterInstruction ?: return null
        return when {
            ref.definingClass == "Ljava/lang/StringBuilder;" && ref.name == "toString" -> {
                val builderReg = five.registerC
                val parts = ArrayList<String>()
                var k = producerIndex - 1
                val floor = maxOf(0, producerIndex - 40)
                while (k >= floor) {
                    val surr = (instructions[k] as? ReferenceInstruction)?.reference
                        as? MethodReference
                    val sfive = instructions[k] as? FiveRegisterInstruction
                    if (surr != null && sfive != null && sfive.registerC == builderReg) {
                        val firstParam = surr.parameterTypes.firstOrNull()?.toString()
                        if (surr.name == "append" &&
                            (firstParam == "Ljava/lang/String;" ||
                                firstParam == "Ljava/lang/CharSequence;")
                        ) {
                            val frag = resolvedStringBeforePatcher(
                                instructions, k, sfive.registerD, depth + 1
                            )
                            if (frag != null) parts.add(frag)
                        } else if (surr.name == "<init>" &&
                            firstParam == "Ljava/lang/String;"
                        ) {
                            val frag = resolvedStringBeforePatcher(
                                instructions, k, sfive.registerD, depth + 1
                            )
                            if (frag != null) parts.add(frag)
                            break
                        }
                    }
                    k--
                }
                parts.asReversed().joinToString("").takeIf { it.isNotEmpty() }
            }
            ref.definingClass == "Ljava/lang/String;" && ref.name == "concat" -> {
                val recv = resolvedStringBeforePatcher(
                    instructions, producerIndex, five.registerC, depth + 1
                )
                val arg = resolvedStringBeforePatcher(
                    instructions, producerIndex, five.registerD, depth + 1
                )
                if (recv == null || arg == null) null else recv + arg
            }
            ref.name == "decode" && ref.definingClass.contains("Base64") -> {
                val encoded = resolvedStringBeforePatcher(
                    instructions, producerIndex, five.registerC, depth + 1
                )
                encoded?.let { decodeBase64TextOrNullPatcher(it) }
            }
            else -> null
        }
    }

    /** Mirrors ApkAnalyzer.decodeBase64TextOrNull (see analyzer for rules). */
    private fun decodeBase64TextOrNullPatcher(value: String): String? {
        val s = value.trim()
        if (s.length < 8 || s.length > 512) return null
        val sextets = ArrayList<Int>(s.length)
        for (ch in s) {
            when (ch) {
                '=' -> break
                in 'A'..'Z' -> sextets.add(ch - 'A')
                in 'a'..'z' -> sextets.add(ch - 'a' + 26)
                in '0'..'9' -> sextets.add(ch - '0' + 52)
                '+', '-' -> sextets.add(62)
                '/', '_' -> sextets.add(63)
                '\n', '\r', ' ' -> continue
                else -> return null
            }
        }
        if (sextets.size < 6) return null
        val bytes = ArrayList<Byte>(sextets.size * 3 / 4 + 3)
        var acc = 0
        var bits = 0
        for (v in sextets) {
            acc = (acc shl 6) or v
            bits += 6
            if (bits >= 8) {
                bits -= 8
                bytes.add(((acc shr bits) and 0xFF).toByte())
            }
        }
        if (bytes.isEmpty()) return null
        val text = String(bytes.toByteArray(), Charsets.UTF_8)
        return if (text.all { it.code in 32..126 || it == '\t' }) text else null
    }


    /** 35c slot layout of a storage write/read invoke (slots: 0=C, 1=D, 2=E). */




    /**
     * Index of a literal-boolean load (const 0/1 or sget Boolean.FALSE/TRUE)
     * feeding [register] within the preceding 16 instructions, stopping at
     * any other write. Mirrors the analyzer's findFalseLoadBefore.
     */

    /**
     * SharedPreferences write flip: the literal `const 0x0` loaded into the
     * putBoolean value register becomes `0x1`, same-size replacement.
     */
    /**
     * Index of a `const/4|16 register, 0` load feeding the register used at
     * [index], scanning backwards past a conditional const-1 load to the
     * default-false initialisation. Stops at any other write to the
     * register. Mirrors the analyzer's detection window.
     */

    internal fun writesRegister(ins: Instruction, register: Int): Boolean = when (ins) {
        is OneRegisterInstruction -> ins.registerA == register
        is TwoRegisterInstruction -> ins.registerA == register
        is ThreeRegisterInstruction -> ins.registerA == register
        else -> false
    }

    /**
     * True when [ins] is an invoke taking [register] as an argument.
     */

    /**
     * True when some invoke between [from] and [to] (exclusive) takes
     * [register] as an argument. Used to spot register reuse: a const load
     * that fed an earlier invoke (e.g. the getSharedPreferences mode
     * argument, later reused as the boolean value) must never be flipped
     * in place — that would corrupt the earlier call.
     */

    /**
     * True when [register] is consumed by an invoke at or after [from]
     * before any instruction rewrites it. Used to spot registers that are
     * reused after a prefs call (typically as the next call's mode
     * argument): a forced-true load must be undone right after the call
     * result is captured so the later reuse still sees the original value.
     */


    /**
     * Negative expiry gate force: every return becomes `goto epilogue`, and the
     * epilogue loads the NOT-expired side (0x0 for a primitive boolean,
     * Boolean.FALSE for a boxed boolean) and returns it. Mirrors overrideReturns /
     * overrideBoxedTrue but with the false side.
     */
    private fun forceFalseValue(impl: MethodImplementation, method: Method): MethodImplementation? {
        return if (method.returnType == BOXED_BOOLEAN) {
            overrideBoxedFalse(impl)
        } else {
            overrideReturnsFalse(impl)
        }
    }

    private fun overrideReturnsFalse(impl: MethodImplementation): MethodImplementation? {
        val mutable = MutableMethodImplementation(impl)
        val instructions = mutable.instructions.toList()
        val returnIndices = ArrayList<Int>()
        val registers = LinkedHashSet<Int>()
        instructions.forEachIndexed { index, ins ->
            if (ins.opcode == Opcode.RETURN && ins is OneRegisterInstruction) {
                returnIndices.add(index)
                registers.add(ins.registerA)
            }
        }
        if (returnIndices.isEmpty()) return null
        if (registers.any { it > 255 }) return null

        val epilogues = HashMap<Int, Label>()
        for (r in registers) {
            epilogues[r] = mutable.newLabelForIndex(mutable.instructions.size)
        }
        for (index in returnIndices.sortedDescending()) {
            val ins = mutable.instructions.getOrNull(index) ?: continue
            if (ins.opcode != Opcode.RETURN || ins !is OneRegisterInstruction) continue
            val label = epilogues[ins.registerA] ?: continue
            mutable.replaceInstruction(index, BuilderInstruction30t(Opcode.GOTO_32, label))
        }
        for (r in registers) {
            mutable.addInstruction(BuilderInstruction21s(Opcode.CONST_16, r, 0))
            mutable.addInstruction(BuilderInstruction11x(Opcode.RETURN, r))
        }
        return mutable
    }

    private fun overrideBoxedFalse(impl: MethodImplementation): MethodImplementation? {
        val mutable = MutableMethodImplementation(impl)
        val instructions = mutable.instructions.toList()
        val returnIndices = ArrayList<Int>()
        val registers = LinkedHashSet<Int>()
        instructions.forEachIndexed { index, ins ->
            if (ins.opcode == Opcode.RETURN_OBJECT && ins is OneRegisterInstruction) {
                returnIndices.add(index)
                registers.add(ins.registerA)
            }
        }
        if (returnIndices.isEmpty()) return null
        if (registers.any { it > 255 }) return null

        val epilogues = HashMap<Int, Label>()
        for (r in registers) {
            epilogues[r] = mutable.newLabelForIndex(mutable.instructions.size)
        }
        for (index in returnIndices.sortedDescending()) {
            val ins = mutable.instructions.getOrNull(index) ?: continue
            if (ins.opcode != Opcode.RETURN_OBJECT || ins !is OneRegisterInstruction) continue
            val label = epilogues[ins.registerA] ?: continue
            mutable.replaceInstruction(index, BuilderInstruction30t(Opcode.GOTO_32, label))
        }

        val falseField = ImmutableFieldReference(BOXED_BOOLEAN, "FALSE", BOXED_BOOLEAN)
        for (r in registers) {
            mutable.addInstruction(BuilderInstruction21c(Opcode.SGET_OBJECT, r, falseField))
            mutable.addInstruction(BuilderInstruction11x(Opcode.RETURN_OBJECT, r))
        }
        return mutable
    }

    /**
     * JSONObject.optBoolean/optInt default flip: the literal `const 0x0` loaded
     * into the default-value slot before the `opt*` call becomes `0x1`,
     * same-size replacement.
     */
    internal fun flipJsonDefaultTrue(
        impl: MethodImplementation,
        key: String?
    ): MethodImplementation? {
        val mutable = MutableMethodImplementation(impl)
        val instructions = mutable.instructions.toList()
        var changed = false
        for (i in instructions.indices) {
            val ins = instructions[i]
            if (ins !is ReferenceInstruction) continue
            val ref = ins.reference as? MethodReference ?: continue
            if (ref.definingClass != "Lorg/json/JSONObject;" ||
                (ref.name != "optBoolean" && ref.name != "optInt")
            ) {
                continue
            }
            val five = ins as? FiveRegisterInstruction ?: continue
            if (five.registerCount < 3) continue
            if (key != null &&
                stringKeyBeforePatcher(instructions, i, five.registerD) != key
            ) {
                continue
            }
            if (i == 0) continue
            val prev = instructions[i - 1]
            if (prev !is OneRegisterInstruction || prev !is NarrowLiteralInstruction) continue
            if (prev.registerA != five.registerE) continue
            if (prev.opcode != Opcode.CONST_4 && prev.opcode != Opcode.CONST_16) continue
            if (prev.narrowLiteral != 0) continue
            val replacement = if (prev.opcode == Opcode.CONST_4) {
                BuilderInstruction11n(Opcode.CONST_4, prev.registerA, 1)
            } else {
                BuilderInstruction21s(Opcode.CONST_16, prev.registerA, 1)
            }
            mutable.replaceInstruction(i - 1, replacement)
            changed = true
        }
        return if (changed) mutable else null
    }

    /**
     * Storage read-default flip across backends: the literal false loaded
     * into the default-value register before a read call for [key]
     * (SharedPreferences/EncryptedSharedPreferences getBoolean, MMKV
     * decodeBool, Hawk.get, Paper.read) becomes true. Primitive forms
     * flip a const 0 load; object forms flip a Boolean.FALSE sget load.
     * Same-size replacements keep indices stable; register-reuse
     * protections mirror the original SharedPreferences logic.
     */

    /**
     * Forces every Map.containsKey lookup in the method to report present:
     * inserts `const/4 resultReg, 1` right after each containsKey
     * move-result. Billing purchase pages decide owned-vs-subscribe from
     * exactly this lookup against the Play purchases map.
     */
    private fun buildForceContainsTrue(impl: MethodImplementation): MethodImplementation? {
        val mutable = MutableMethodImplementation(impl)
        val instructions = mutable.instructions.toList()
        data class Insert(val index: Int, val register: Int)
        val inserts = ArrayList<Insert>()
        for (i in instructions.indices) {
            val ref = (instructions[i] as? ReferenceInstruction)?.reference as? MethodReference
                ?: continue
            val isContains = (ref.definingClass == "Ljava/util/Map;" ||
                ref.definingClass == "Ljava/util/HashMap;") && ref.name == "containsKey"
            if (!isContains) continue
            val result = instructions.getOrNull(i + 1) as? OneRegisterInstruction ?: continue
            if (instructions[i + 1].opcode.name.startsWith("move-result")) {
                inserts += Insert(i + 2, result.registerA)
            }
        }
        if (inserts.isEmpty()) return null
        // Apply right-to-left so insertions do not shift pending indices.
        for (insert in inserts.sortedByDescending { it.index }) {
            mutable.addInstruction(
                insert.index,
                BuilderInstruction11n(Opcode.CONST_4, insert.register, 1)
            )
        }
        return mutable
    }

    private fun verifiedForceContainsTrue(impl: MethodImplementation): Boolean {
        val instructions = try {
            impl.instructions.toList()
        } catch (_: Throwable) {
            return false
        }
        for (i in instructions.indices) {
            val ref = (instructions[i] as? ReferenceInstruction)?.reference as? MethodReference
                ?: continue
            val isContains = (ref.definingClass == "Ljava/util/Map;" ||
                ref.definingClass == "Ljava/util/HashMap;") && ref.name == "containsKey"
            if (!isContains) continue
            val result = instructions.getOrNull(i + 1) as? OneRegisterInstruction
                ?: continue
            if (!instructions[i + 1].opcode.name.startsWith("move-result")) continue
            val forced = instructions.getOrNull(i + 2) as? OneRegisterInstruction
                ?: continue
            val narrow = instructions[i + 2] as? NarrowLiteralInstruction ?: continue
            if (forced.registerA == result.registerA && narrow.narrowLiteral == 1 &&
                instructions[i + 2].opcode == Opcode.CONST_4
            ) {
                return true
            }
        }
        return false
    }

    /** A storage read for [key] whose nearest preceding default load is true. */

    /**
     * Long-return override: every `return-wide` becomes a goto to a per-register
     * epilogue that loads [literal] with `const-wide` and returns it. Mirrors
     * [overrideReturnsFalse] for the wide case.
     */
    internal fun overrideReturnsWide(impl: MethodImplementation, literal: Long): MethodImplementation? {
        val mutable = MutableMethodImplementation(impl)
        val instructions = mutable.instructions.toList()
        val returnIndices = ArrayList<Int>()
        val registers = LinkedHashSet<Int>()
        instructions.forEachIndexed { index, ins ->
            if (ins.opcode == Opcode.RETURN_WIDE && ins is OneRegisterInstruction) {
                returnIndices.add(index)
                registers.add(ins.registerA)
            }
        }
        if (returnIndices.isEmpty()) return null
        if (registers.any { it > 255 }) return null

        val epilogues = HashMap<Int, Label>()
        for (r in registers) {
            epilogues[r] = mutable.newLabelForIndex(mutable.instructions.size)
        }
        for (index in returnIndices.sortedDescending()) {
            val ins = mutable.instructions.getOrNull(index) ?: continue
            if (ins.opcode != Opcode.RETURN_WIDE || ins !is OneRegisterInstruction) continue
            val label = epilogues[ins.registerA] ?: continue
            mutable.replaceInstruction(index, BuilderInstruction30t(Opcode.GOTO_32, label))
        }
        for (r in registers) {
            mutable.addInstruction(BuilderInstruction51l(Opcode.CONST_WIDE, r, literal))
            mutable.addInstruction(BuilderInstruction11x(Opcode.RETURN_WIDE, r))
        }
        return mutable
    }

    /** Every return-wide must be immediately preceded by `const-wide vX, literal` into the same register. */
    private fun allReturnsWideConst(impl: MethodImplementation, literal: Long): Boolean {
        val instructions = impl.instructions.toList()
        var returns = 0
        for (i in instructions.indices) {
            val ins = instructions[i]
            if (ins.opcode != Opcode.RETURN_WIDE) continue
            returns++
            val ret = ins as? OneRegisterInstruction ?: return false
            if (i == 0) return false
            val prev = instructions[i - 1]
            if (prev.opcode != Opcode.CONST_WIDE || prev !is OneRegisterInstruction) return false
            if (prev.registerA != ret.registerA) return false
            val wide = (prev as? WideLiteralInstruction)?.wideLiteral ?: return false
            if (wide != literal) return false
        }
        return returns > 0
    }


    /**
     * Call sites that force a reactive premium holder false:
     * `MutableStateFlow(false)` construction (const into the boolean arg),
     * `LiveData.setValue/postValue(false)` on a premium-named field (const),
     * and Rx `subject.onNext(Boolean.FALSE)` on a premium-named subject field
     * (sget). With [flipped] = true the already-patched forms (const 1 /
     * Boolean.TRUE) are matched instead, for verification.
     */



    /** Atomic holders only flip when stored into a premium-named field (see analyzer). */

    /** Mirrors ApkAnalyzer.mutableStateOfStoredPremium for reactive sites. */



    /**
     * Reactive holder flip: rewrite each gated false literal to true at the
     * call site (same-size const replacement, or sget FALSE -> TRUE), in
     * descending index order.
     */

    /** Every gated site now loads the flipped (true) value into its argument register. */

    private data class FeatureFlagSite(
        val resultIndex: Int,
        val resultRegister: Int,
        val boxed: Boolean
    )

    /**
     * Feature-flag SDK invoke sites whose key argument register was loaded
     * with the literal premium [key] (the same shape the analyzer detects):
     * an SDK `getBoolean`/`getValue` call immediately followed by its
     * `move-result`. Gating at these sites — instead of forcing the whole
     * wrapper method to true — leaves every other flag key flowing through
     * the same wrapper untouched.
     */
    private fun featureFlagSdkSites(
        instructions: List<Instruction>,
        key: String
    ): List<FeatureFlagSite> {
        val sites = ArrayList<FeatureFlagSite>()
        for (i in instructions.indices) {
            val ins = instructions[i]
            if (ins !is ReferenceInstruction) continue
            val ref = ins.reference as? MethodReference ?: continue
            if (!ApkAnalyzer.FEATURE_FLAG_SDK.any { ref.definingClass.startsWith(it) }) continue
            if (ref.name !in ApkAnalyzer.FEATURE_FLAG_METHODS) continue
            val five = ins as? FiveRegisterInstruction ?: continue
            if (five.registerCount < 2) continue
            val hasKey = intArrayOf(five.registerC, five.registerD, five.registerE)
                .any { stringKeyBeforePatcher(instructions, i, it) == key }
            if (!hasKey) continue
            val next = instructions.getOrNull(i + 1) ?: continue
            val boxed = when (next.opcode) {
                Opcode.MOVE_RESULT -> false
                Opcode.MOVE_RESULT_OBJECT -> true
                else -> continue
            }
            val resultRegister = (next as? OneRegisterInstruction)?.registerA ?: continue
            sites.add(FeatureFlagSite(i + 1, resultRegister, boxed))
        }
        return sites
    }

    /**
     * Key-scoped feature-flag force: immediately after each matching SDK
     * `move-result`, overwrite the result register with `1` (or
     * `sget-object Boolean.TRUE` for object results). Insertions run in
     * descending index order so earlier sites keep their indices. `const/16`
     * is used unconditionally for the primitive case: `move-result` registers
     * are byte-wide (up to v255), beyond `const/4`'s nibble range.
     */
    internal fun forceFeatureFlagKeyTrue(
        impl: MethodImplementation,
        key: String?
    ): MethodImplementation? {
        if (key.isNullOrBlank()) return null
        val mutable = MutableMethodImplementation(impl)
        val sites = featureFlagSdkSites(mutable.instructions.toList(), key)
        if (sites.isEmpty()) return null
        for (site in sites.sortedByDescending { it.resultIndex }) {
            val instruction: BuilderInstruction = if (site.boxed) {
                BuilderInstruction21c(
                    Opcode.SGET_OBJECT,
                    site.resultRegister,
                    ImmutableFieldReference(BOXED_BOOLEAN, "TRUE", BOXED_BOOLEAN)
                )
            } else {
                BuilderInstruction21s(Opcode.CONST_16, site.resultRegister, 1)
            }
            mutable.addInstruction(site.resultIndex + 1, instruction)
        }
        return mutable
    }

    /** Every gated site is now immediately followed by its forced-true load into the result register. */
    private fun verifiedFeatureFlagKey(impl: MethodImplementation, key: String?): Boolean {
        if (key.isNullOrBlank()) return false
        val instructions = try {
            impl.instructions.toList()
        } catch (_: Throwable) {
            return false
        }
        val sites = featureFlagSdkSites(instructions, key)
        if (sites.isEmpty()) return false
        return sites.all { site ->
            val next = instructions.getOrNull(site.resultIndex + 1) ?: return@all false
            val one = next as? OneRegisterInstruction ?: return@all false
            if (one.registerA != site.resultRegister) {
                false
            } else if (site.boxed) {
                next.opcode == Opcode.SGET_OBJECT &&
                    (next as? ReferenceInstruction)?.let { instr ->
                        (instr.reference as? FieldReference)?.let { ref ->
                            ref.definingClass == BOXED_BOOLEAN &&
                                ref.name == "TRUE" &&
                                ref.type == BOXED_BOOLEAN
                        } == true
                    } == true
            } else {
                (next.opcode == Opcode.CONST_4 || next.opcode == Opcode.CONST_16) &&
                    (next as? NarrowLiteralInstruction)?.narrowLiteral == 1
            }
        }
    }

    /**
     * Boolean setter force: insert `const vVal, 0x1` immediately before the
     * stored write (field iput or prefs putBoolean), overwriting the passed
     * boolean register.
     *
     * [Target.targetIndex] comes from the separate analyzer pass, so it is
     * treated only as a hint: the instruction there is re-verified (store
     * opcode, field name / prefs key) before it is trusted. If it no longer
     * matches, fall back to the single matching store in the method; with zero
     * or several matches there is no safe guess, so the patch is skipped.
     *
     * `const/4` (11n) only addresses registers v0-v15. Stores handled here
     * are nibble-addressed (22c field writes, 35c invoke arguments), so the
     * value register is v0-v15 in any valid dex and `const/4` applies; the
     * `const/16` (21s) branch is a defensive fallback for any other
     * instruction shape, matching every other flip helper in this file.
     */
    internal fun forceSetterValueTrue(
        method: Method,
        target: Target
    ): MethodImplementation? {
        val impl = method.implementation ?: return null
        val mutable = MutableMethodImplementation(impl)
        val instructions = mutable.instructions.toList()

        fun storeValueRegisterAt(index: Int): Int? {
            val ins = instructions.getOrNull(index) ?: return null
            if (target.isPrefsSetter) {
                StorageStrategies.isPutBooleanInvoke(ins) ?: return null
                val five = ins as? FiveRegisterInstruction ?: return null
                if (five.registerCount < 3) return null
                val key = target.fieldName
                if (key != null &&
                    stringKeyBeforePatcher(instructions, index, five.registerD) != key
                ) {
                    return null
                }
                return five.registerE
            }
            if (ins.opcode != Opcode.IPUT_BOOLEAN && ins.opcode != Opcode.SPUT_BOOLEAN) {
                return null
            }
            val ref = (ins as? ReferenceInstruction)?.reference as? FieldReference ?: return null
            if (target.fieldName != null && ref.name != target.fieldName) return null
            return (ins as? OneRegisterInstruction)?.registerA
        }

        val match = target.targetIndex
            .takeIf { it in instructions.indices }
            ?.let { idx -> storeValueRegisterAt(idx)?.let { idx to it } }
            ?: run {
                val matches = instructions.indices.mapNotNull { idx ->
                    storeValueRegisterAt(idx)?.let { idx to it }
                }
                if (matches.size != 1) return null
                matches[0]
            }
        val (index, valueRegister) = match
        val constOne: BuilderInstruction = when (valueRegister) {
            in 0..15 -> BuilderInstruction11n(Opcode.CONST_4, valueRegister, 1)
            in 16..255 -> BuilderInstruction21s(Opcode.CONST_16, valueRegister, 1)
            else -> return null
        }
        mutable.addInstruction(index, constOne)
        return mutable
    }

    /** The store is now immediately preceded by a const 1 into its value register. */
    private fun verifiedSetterForce(impl: MethodImplementation, target: Target): Boolean {
        val instructions = try {
            impl.instructions.toList()
        } catch (_: Throwable) {
            return false
        }
        for (i in instructions.indices) {
            val ins = instructions[i]
            if (target.isPrefsSetter) {
                StorageStrategies.isPutBooleanInvoke(ins) ?: continue
                val five = ins as? FiveRegisterInstruction ?: continue
                if (five.registerCount < 3) continue
                val key = target.fieldName
                if (key != null &&
                    stringKeyBeforePatcher(instructions, i, five.registerD) != key
                ) {
                    continue
                }
                if (constOneBefore(instructions, i, five.registerE)) return true
            } else {
                if (ins.opcode != Opcode.IPUT_BOOLEAN &&
                    ins.opcode != Opcode.SPUT_BOOLEAN
                ) {
                    continue
                }
                if (ins !is ReferenceInstruction) continue
                val ref = ins.reference as? FieldReference ?: continue
                if (target.fieldName != null && ref.name != target.fieldName) continue
                val valueReg = (ins as? OneRegisterInstruction)?.registerA ?: continue
                if (constOneBefore(instructions, i, valueReg)) return true
            }
        }
        return false
    }

    internal fun constOneBefore(
        instructions: List<Instruction>,
        index: Int,
        register: Int
    ): Boolean {
        if (index <= 0) return false
        var j = index - 1
        val floor = maxOf(0, index - 16)
        while (j >= floor) {
            val ins = instructions[j]
            val one = ins as? OneRegisterInstruction
            val narrow = ins as? NarrowLiteralInstruction
            if (one != null && narrow != null && one.registerA == register &&
                (ins.opcode == Opcode.CONST_4 || ins.opcode == Opcode.CONST_16)
            ) {
                return narrow.narrowLiteral == 1
            }
            if (writesRegister(ins, register)) return false
            j--
        }
        return false
    }

    /** A storage write for [key] whose value load is now true. */

    private fun flipFieldConst(
        impl: MethodImplementation,
        fieldName: String? = null
    ): MethodImplementation? {
        val mutable = MutableMethodImplementation(impl)
        val field = findFieldConst(mutable.instructions.toList(), 0, fieldName) ?: return null
        val replacement = if (field.opcode == Opcode.CONST_4) {
            BuilderInstruction11n(Opcode.CONST_4, field.register, 1)
        } else {
            BuilderInstruction21s(Opcode.CONST_16, field.register, 1)
        }
        mutable.replaceInstruction(field.index, replacement)
        return mutable
    }

    // ---------------------------------------------------------------------
    // Verification
    // ---------------------------------------------------------------------

    /**
     * Reference-table sizes from the dex header (little-endian uint32s:
     * string_ids_size @0x38, type_ids_size @0x40, proto_ids_size @0x48,
     * field_ids_size @0x50, method_ids_size @0x58). Each table is limited
     * to 65536 entries per dex file; strategies that introduce new refs
     * (Boolean.TRUE, resumeWith, ...) can push a near-limit dex over.
     */
    private fun dexRefCounts(bytes: ByteArray): Map<String, Int>? {
        if (bytes.size < 0x5C) return null
        fun u32(offset: Int): Int =
            (bytes[offset].toInt() and 0xFF) or
                ((bytes[offset + 1].toInt() and 0xFF) shl 8) or
                ((bytes[offset + 2].toInt() and 0xFF) shl 16) or
                ((bytes[offset + 3].toInt() and 0xFF) shl 24)
        return linkedMapOf(
            "strings" to u32(0x38),
            "types" to u32(0x40),
            "protos" to u32(0x48),
            "fields" to u32(0x50),
            "methods" to u32(0x58)
        )
    }

    private fun verifyDex(
        entryName: String,
        bytes: ByteArray,
        targets: List<Target>,
        tempDir: File
    ): List<String> {
        val tmp = File(
            tempDir,
            "verify_${entryName.replace('/', '_').replace('\\', '_')}"
        )
        val results = ArrayList<String>()
        try {
            tmp.writeBytes(bytes)
            val reloaded = try {
                val head = if (bytes.size >= 8) bytes.copyOfRange(0, 8) else ByteArray(0)
                DexFileFactory.loadDexFile(tmp, dexOpcodes(head))
            } catch (t: Throwable) {
                return listOf("$entryName FAILED: rebuilt dex does not parse (${t.message})")
            }

            val patched = HashMap<String, Boolean>()
            for (cls in reloaded.classes) {
                for (method in cls.methods) {
                    val sig = signatureOf(cls.type, method)
                    val matching = targets.filter { it.signature == sig }
                    if (matching.isEmpty()) continue
                    // A caller method can carry one target per gate it invokes.
                    patched[sig] = matching.all { verifiedTrue(method, it) }
                }
            }

            for (t in targets) {
                val ok = patched[t.signature]
                if (ok == null) {
                    results.add("$entryName FAILED: ${t.signature} missing after rebuild")
                } else if (!ok) {
                    results.add("$entryName FAILED: ${t.signature} still returns the old value")
                }
            }
            if (results.isEmpty()) {
                results.add("$entryName ok: ${targets.size} method(s) rewritten and re-parsed")
                dexRefCounts(bytes)?.let { counts ->
                    val nearLimit = counts.values.any { it >= 65_436 }
                    results.add(
                        "$entryName refs: strings=${counts["strings"]}, types=${counts["types"]}, " +
                            "protos=${counts["protos"]}, fields=${counts["fields"]}, methods=${counts["methods"]} " +
                            "(limit 65536 each)" +
                            if (nearLimit) " — WARNING: a ref table is within 100 of the 64K limit" else ""
                    )
                }
            }
        } finally {
            tmp.delete()
        }
        return results
    }

    private fun verifiedTrue(method: Method, target: Target): Boolean {
        val impl = method.implementation ?: return false
        return when (target.strategy) {
            Strategy.CONST_FLIP, Strategy.RETURN_OVERRIDE -> allReturnsConstOne(impl)
            Strategy.BOXED_TRUE -> allBoxedReturnsTrue(impl)
            Strategy.RETURN_STRING -> allReturnsConstString(impl, target.stringValue ?: INSTALLER_PACKAGE)
            Strategy.NEUTRALIZE -> neutralized(impl)
            Strategy.EARLY_TRUE -> earlyReturnsTrue(impl)
            Strategy.EARLY_BOXED_TRUE -> earlyBoxedTrue(impl)
            Strategy.FINISH_ACTIVITY -> finishedActivity(impl)
            Strategy.FIELD_TRUE -> {
                val expected = target.fieldName
                val instructions = try {
                    impl.instructions.toList()
                } catch (_: Throwable) {
                    return false
                }
                if (expected == null) {
                    findFieldConst(instructions, 1) != null
                } else {
                    findFieldConst(instructions, 1, expected) != null
                }
            }
            Strategy.FILTER_PROMOTED_LIST -> containsPromotedFilter(impl)
            Strategy.RETURN_ENUM_VALUE -> {
                val constant = target.fieldName ?: return false
                allReturnsEnumValue(
                    impl, method.returnType, constant,
                    target.enumDeclaringClass, target.enumFieldName
                )
            }
            Strategy.ENUM_PARAM_PREMIUM -> verifiedEnumParamPremium(method, target)
            Strategy.SETTER_FORCE_TRUE -> verifiedSetterForce(impl, target)
            Strategy.PREF_WRITE_TRUE -> {
                val key = target.fieldName ?: return false
                StorageStrategies.verifiedPrefWrite(impl, key)
            }
            Strategy.FORCE_FALSE -> {
                if (method.returnType == BOXED_BOOLEAN) allBoxedReturnsFalse(impl)
                else allReturnsConstZero(impl)
            }
            Strategy.JSON_DEFAULT_TRUE -> {
                val key = target.fieldName
                verifiedJsonDefault(impl, key)
            }
            Strategy.FEATURE_FLAG_KEY_TRUE -> verifiedFeatureFlagKey(impl, target.fieldName)
            Strategy.PREF_READ_DEFAULT_TRUE -> {
                val key = target.fieldName ?: return false
                StorageStrategies.verifiedPrefReadDefault(impl, key)
            }
            Strategy.FORCE_CONTAINS_TRUE -> verifiedForceContainsTrue(impl)
            Strategy.LONG_EXPIRY_FUTURE -> allReturnsWideConst(impl, SAFE_EXPIRY_MILLIS)
            Strategy.REACTIVE_FLIP_TRUE -> ReactiveStrategies.verifiedReactiveFlip(impl)
            Strategy.SUSPEND_TRUE -> verifiedSuspendTrue(impl)
            Strategy.CALLER_SIDE_TRUE -> verifiedCallerSideTrue(
                impl, target.gateSignature ?: target.signature, target.method.implementation
            )
            Strategy.CALLER_SIDE_PURCHASED -> verifiedCallerSideConst(
                impl, target.gateSignature ?: PURCHASE_STATE_SIG,
                target.method.implementation, 1
            )
            Strategy.CALLER_SIDE_RESPONSE_OK -> verifiedCallerSideConst(
                impl, target.gateSignature ?: RESPONSE_CODE_SIG,
                target.method.implementation, 0
            )
            Strategy.BRANCH_FLIP -> verifiedBranchFlip(impl, target)
            Strategy.SHARED_FLOW_TRUE -> verifiedSharedFlowTrue(impl)
            Strategy.FLOW_TRUE -> verifiedFlowTrue(impl)
            Strategy.STATEFLOW_TRUE -> verifiedHolderTrue(
                impl, "Lkotlinx/coroutines/flow/StateFlowImpl;"
            )
            Strategy.LIVEDATA_TRUE -> verifiedHolderTrue(
                impl, "Landroidx/lifecycle/MutableLiveData;"
            )
            Strategy.SSL_PROCEED -> TlsBypassScanner.isSslProceedBody(impl)
            Strategy.TRUST_LIST_RETURN -> TlsBypassScanner.isTrustListBody(impl)
            Strategy.ASSET_REWRITE, Strategy.DOTNET_TRUE, Strategy.SKIP -> false
        }
    }

    /** Register most recently loaded with Boolean.TRUE before [beforeIndex]. */
    private fun trueRegisterBefore(
        instructions: List<org.jf.dexlib2.iface.instruction.Instruction>,
        beforeIndex: Int
    ): Int? {
        for (i in beforeIndex - 1 downTo 0) {
            val ins = instructions[i]
            if (ins.opcode == Opcode.SGET_OBJECT &&
                (ins as? ReferenceInstruction)?.let { instr ->
                    (instr.reference as? FieldReference)?.let { ref ->
                        ref.definingClass == BOXED_BOOLEAN && ref.name == "TRUE"
                    } == true
                } == true
            ) {
                return (ins as? OneRegisterInstruction)?.registerA
            }
        }
        return null
    }

    private fun invokeIndex(
        instructions: List<org.jf.dexlib2.iface.instruction.Instruction>,
        definingClass: String,
        name: String
    ): Int = instructions.indexOfFirst { ins ->
        (ins as? ReferenceInstruction)?.let { instr ->
            (instr.reference as? MethodReference)?.let { ref ->
                ref.definingClass == definingClass && ref.name == name
            } == true
        } == true
    }

    /**
     * Holder construction check (StateFlowImpl(true) / MutableLiveData(true)):
     * the `<init>` invoke's first argument register (35c registerD; C is the
     * receiver) must be the register loaded with Boolean.TRUE.
     */
    private fun verifiedHolderTrue(impl: MethodImplementation, holderClass: String): Boolean {
        val instructions = try {
            impl.instructions.toList()
        } catch (_: Throwable) {
            return false
        }
        val ctorIndex = invokeIndex(instructions, holderClass, "<init>")
        if (ctorIndex < 0) return false
        val trueReg = trueRegisterBefore(instructions, ctorIndex) ?: return false
        val invoke = instructions[ctorIndex] as? FiveRegisterInstruction ?: return false
        return invoke.registerCount >= 2 && invoke.registerD == trueReg
    }

    /** SharedFlow check: MutableSharedFlowImpl built and tryEmit(true) called on it. */
    private fun verifiedSharedFlowTrue(impl: MethodImplementation): Boolean {
        val instructions = try {
            impl.instructions.toList()
        } catch (_: Throwable) {
            return false
        }
        if (invokeIndex(instructions, "Lkotlinx/coroutines/flow/MutableSharedFlowImpl;", "<init>") < 0) {
            return false
        }
        val emitIndex = invokeIndex(
            instructions, "Lkotlinx/coroutines/flow/MutableSharedFlowImpl;", "tryEmit"
        )
        if (emitIndex < 0) return false
        val trueReg = trueRegisterBefore(instructions, emitIndex) ?: return false
        val invoke = instructions[emitIndex] as? FiveRegisterInstruction ?: return false
        return invoke.registerCount >= 2 && invoke.registerD == trueReg
    }

    /** Operand-level FLOW_TRUE check: a NEW_ARRAY whose length register
     * last held const 1, an APUT_OBJECT whose index register last held
     * const 0 (index 1 into a length-1 array crashes at runtime), and
     * the FlowKt.flowOf invoke. Presence-only checks missed that bug.
     */
    private fun verifiedFlowTrue(impl: MethodImplementation): Boolean {
        val constValues = HashMap<Int, Int>()
        var sawSizedArray = false
        var sawZeroIndexAput = false
        var sawFlowOf = false
        for (instruction in impl.instructions) {
            when (instruction.opcode) {
                Opcode.CONST_4, Opcode.CONST_16 -> {
                    val narrow = instruction as? NarrowLiteralInstruction
                    val reg = (instruction as? OneRegisterInstruction)?.registerA
                    if (narrow != null && reg != null) constValues[reg] = narrow.narrowLiteral
                }
                Opcode.NEW_ARRAY -> {
                    // 22c format: registerA = array, registerB = size.
                    val two = instruction as? TwoRegisterInstruction
                    if (two != null && constValues[two.registerB] == 1) sawSizedArray = true
                }
                Opcode.APUT_OBJECT -> {
                    // 23x format: registerA = value, registerB = array, registerC = index.
                    val three = instruction as? ThreeRegisterInstruction
                    if (three != null && constValues[three.registerC] == 0) sawZeroIndexAput = true
                }
                Opcode.INVOKE_STATIC -> {
                    val ref = (instruction as? ReferenceInstruction)?.reference as? MethodReference
                    if (ref != null &&
                        ref.definingClass == "Lkotlinx/coroutines/flow/FlowKt;" &&
                        ref.name == "flowOf"
                    ) {
                        sawFlowOf = true
                    }
                }
                else -> {}
            }
        }
        return sawSizedArray && sawZeroIndexAput && sawFlowOf
    }

    /** Every return must be a direct `const/16|4 vX, 0x1; return vX` pair. */
    private fun allReturnsConstOne(impl: MethodImplementation): Boolean {
        val instructions = impl.instructions.toList()
        var returns = 0
        for (i in instructions.indices) {
            if (instructions[i].opcode != Opcode.RETURN) continue
            returns++
            if (directReturnLiteral(instructions, i) != 1) return false
        }
        return returns > 0
    }

    /** Every return must be a direct `const/16|4 vX, 0x0; return vX` pair. */
    private fun allReturnsConstZero(impl: MethodImplementation): Boolean {
        val instructions = impl.instructions.toList()
        var returns = 0
        for (i in instructions.indices) {
            if (instructions[i].opcode != Opcode.RETURN) continue
            returns++
            if (directReturnLiteral(instructions, i) != 0) return false
        }
        return returns > 0
    }

    /** Every return-object must be Boolean.FALSE (sget-object FALSE + return-object). */
    private fun allBoxedReturnsFalse(impl: MethodImplementation): Boolean {
        val instructions = try {
            impl.instructions.toList()
        } catch (_: Throwable) {
            return false
        }
        var returns = 0
        for (i in instructions.indices) {
            if (instructions[i].opcode != Opcode.RETURN_OBJECT) continue
            returns++
            if (i == 0) return false
            val prev = instructions[i - 1]
            if (prev.opcode != Opcode.SGET_OBJECT) return false
            val ref = (prev as? ReferenceInstruction)?.reference as? FieldReference ?: return false
            if (ref.definingClass != BOXED_BOOLEAN || ref.name != "FALSE") return false
        }
        return returns > 0
    }

    /** A putBoolean/opt* call for [key] whose immediately preceding default load is const 1. */
    private fun verifiedJsonDefault(impl: MethodImplementation, key: String?): Boolean {
        val instructions = try {
            impl.instructions.toList()
        } catch (_: Throwable) {
            return false
        }
        for (i in instructions.indices) {
            val ins = instructions[i]
            if (ins !is ReferenceInstruction) continue
            val ref = ins.reference as? MethodReference ?: continue
            if (ref.definingClass != "Lorg/json/JSONObject;" ||
                (ref.name != "optBoolean" && ref.name != "optInt")
            ) {
                continue
            }
            val five = ins as? FiveRegisterInstruction ?: continue
            if (five.registerCount < 3) continue
            if (key != null &&
                stringKeyBeforePatcher(instructions, i, five.registerD) != key
            ) {
                continue
            }
            if (i == 0) continue
            val prev = instructions[i - 1]
            if (prev !is OneRegisterInstruction || prev !is NarrowLiteralInstruction) continue
            if (prev.registerA != five.registerE) continue
            if (prev.opcode != Opcode.CONST_4 && prev.opcode != Opcode.CONST_16) continue
            if (prev.narrowLiteral == 1) return true
        }
        return false
    }

    /** The body is now a single `return-void`. */
    private fun neutralized(impl: MethodImplementation): Boolean {
        val instructions = try {
            impl.instructions.toList()
        } catch (_: Throwable) {
            return false
        }
        return instructions.size == 1 && instructions[0].opcode == Opcode.RETURN_VOID
    }

    /** The body is now exactly `const/4 v0, 1; return v0`. */
    private fun earlyReturnsTrue(impl: MethodImplementation): Boolean {
        val instructions = try {
            impl.instructions.toList()
        } catch (_: Throwable) {
            return false
        }
        if (instructions.size != 2) return false
        val const = instructions[0]
        val ret = instructions[1]
        if (const.opcode != Opcode.CONST_4 || ret.opcode != Opcode.RETURN) return false
        val literal = (const as? NarrowLiteralInstruction)?.narrowLiteral ?: return false
        val constReg = (const as? OneRegisterInstruction)?.registerA ?: return false
        val retReg = (ret as? OneRegisterInstruction)?.registerA ?: return false
        return literal == 1 && constReg == retReg
    }

    /** The body is now exactly `sget-object v0, Boolean.TRUE; return-object v0`. */
    private fun earlyBoxedTrue(impl: MethodImplementation): Boolean {
        val instructions = try {
            impl.instructions.toList()
        } catch (_: Throwable) {
            return false
        }
        if (instructions.size != 2) return false
        val get = instructions[0]
        val ret = instructions[1]
        if (get.opcode != Opcode.SGET_OBJECT || ret.opcode != Opcode.RETURN_OBJECT) return false
        val field = (get as? ReferenceInstruction)?.reference as? FieldReference ?: return false
        if (field.definingClass != BOXED_BOOLEAN || field.name != "TRUE") return false
        val getReg = (get as? OneRegisterInstruction)?.registerA ?: return false
        val retReg = (ret as? OneRegisterInstruction)?.registerA ?: return false
        return getReg == retReg
    }

    /** The body is now `invoke-super onStart; invoke-virtual finish; return-void`. */
    private fun finishedActivity(impl: MethodImplementation): Boolean {
        val instructions = try {
            impl.instructions.toList()
        } catch (_: Throwable) {
            return false
        }
        if (instructions.size != 3) return false
        if (instructions[0].opcode != Opcode.INVOKE_SUPER) return false
        if (instructions[1].opcode != Opcode.INVOKE_VIRTUAL) return false
        return instructions[2].opcode == Opcode.RETURN_VOID
    }

    /** Every return-object must be preceded by `const-string vX, value` into the same register. */
    private fun allReturnsConstString(impl: MethodImplementation, value: String): Boolean {
        val instructions = impl.instructions.toList()
        var returns = 0
        for (i in instructions.indices) {
            val ins = instructions[i]
            if (ins.opcode != Opcode.RETURN_OBJECT) continue
            returns++
            val ret = ins as? OneRegisterInstruction ?: return false
            if (i == 0) return false
            val prev = instructions[i - 1]
            if ((prev.opcode != Opcode.CONST_STRING && prev.opcode != Opcode.CONST_STRING_JUMBO) ||
                prev !is OneRegisterInstruction
            ) {
                return false
            }
            if (prev.registerA != ret.registerA) return false
            val ref = (prev as? ReferenceInstruction)?.reference as? StringReference ?: return false
            if (ref.string != value) return false
        }
        return returns > 0
    }

    /** Every return-object must be preceded by the premium enum constant into the same register. */
    private fun allReturnsEnumValue(
        impl: MethodImplementation,
        enumType: String,
        constant: String,
        declaringClass: String? = null,
        fieldName: String? = null
    ): Boolean {
        val instructions = impl.instructions.toList()
        var returns = 0
        for (i in instructions.indices) {
            val ins = instructions[i]
            if (ins.opcode != Opcode.RETURN_OBJECT) continue
            returns++
            val ret = ins as? OneRegisterInstruction ?: return false
            if (i == 0) return false
            val prev = instructions[i - 1]
            if (prev.opcode != Opcode.SGET_OBJECT || prev !is OneRegisterInstruction) return false
            if (prev.registerA != ret.registerA) return false
            val ref = (prev as? ReferenceInstruction)?.reference as? FieldReference ?: return false
            // Sealed tiers load the subclass singleton (Patron.INSTANCE);
            // plain enums load <enumType>.<CONSTANT>.
            val expectedClass = declaringClass ?: enumType
            val expectedName = fieldName ?: constant
            if (ref.definingClass != expectedClass || ref.name != expectedName) return false
        }
        return returns > 0
    }

    /** Every return-object must be preceded by Boolean.TRUE into the same register. */
    private fun allBoxedReturnsTrue(impl: MethodImplementation): Boolean {
        val instructions = impl.instructions.toList()
        var returns = 0
        for (i in instructions.indices) {
            val ins = instructions[i]
            if (ins.opcode != Opcode.RETURN_OBJECT) continue
            returns++
            val ret = ins as? OneRegisterInstruction ?: return false
            if (i == 0) return false
            val prev = instructions[i - 1]
            if (prev.opcode != Opcode.SGET_OBJECT || prev !is OneRegisterInstruction) return false
            if (prev.registerA != ret.registerA) return false
            val ref = (prev as? ReferenceInstruction)?.reference as? FieldReference ?: return false
            if (ref.definingClass != BOXED_BOOLEAN || ref.name != "TRUE") return false
        }
        return returns > 0
    }

    /**
     * Second-parser check for the binary manifest: after the dex-level
     * verification (verifyDex already reloads patched dex with a fresh
     * DexFileFactory), ask the framework PackageManager to parse the signed
     * output's manifest. Catches ManifestRenamer corruption that no dex or
     * signature check can see. Fails the patch when the output does not
     * parse — such an APK would not install anyway.
     *
     * PackageManager cannot parse split APKs at all: `getPackageArchiveInfo`
     * returns null for every split (only the base APK parses, and splits
     * usually carry no `package` attribute). So a null result falls back to
     * a direct binary-manifest structure check (ManifestRenamer.manifestIdentity)
     * instead of failing — otherwise every bundle patch would fail on its
     * first split, however valid the output is.
     */
    /**
     * Compiled (binary) res/xml entries whose string pool still contains
     * [packageName]. Package renames rewrite plaintext XML but cannot
     * rewrite compiled AXML pools in place, so callers surface these as a
     * warning instead of silently shipping a broken FileProvider path.
     */
    private fun binaryXmlPackageRefs(apk: File, packageName: String): List<String> {
        if (packageName.isBlank()) return emptyList()
        val needle16 = packageName.toByteArray(Charsets.UTF_16LE)
        val needle8 = packageName.toByteArray(Charsets.UTF_8)
        fun contains(haystack: ByteArray, needle: ByteArray): Boolean {
            if (needle.isEmpty() || needle.size > haystack.size) return false
            var i = 0
            while (i + needle.size <= haystack.size) {
                if (haystack[i] == needle[0]) {
                    var j = 1
                    while (j < needle.size && haystack[i + j] == needle[j]) j++
                    if (j == needle.size) return true
                }
                i++
            }
            return false
        }
        return try {
            ZipFile(apk).use { zip ->
                zip.entries().asSequence()
                    .filter {
                        it.name.startsWith("res/xml/") && it.name.endsWith(".xml") &&
                            it.size in 1..2_000_000
                    }
                    .mapNotNull { entry ->
                        val bytes = try {
                            zip.getInputStream(entry).use { it.readBytes() }
                        } catch (_: Throwable) {
                            null
                        } ?: return@mapNotNull null
                        val isAxml = bytes.size >= 4 &&
                            bytes[0] == 0x03.toByte() && bytes[1].toInt() == 0 &&
                            bytes[2] == 0x08.toByte() && bytes[3].toInt() == 0
                        if (isAxml && (contains(bytes, needle16) || contains(bytes, needle8))) {
                            entry.name
                        } else {
                            null
                        }
                    }
                    .toList()
            }
        } catch (_: Throwable) {
            emptyList()
        }
    }

    private fun verifyManifestParses(context: Context, apk: File, verification: MutableList<String>) {
        // Check if the APK file exists and is readable
        if (!apk.exists() || !apk.canRead() || apk.length() == 0L) {
            throw IllegalStateException(
                "APK file is corrupted or cannot be read: ${apk.name}"
            )
        }
        
        // Check if it's a valid APK (contains AndroidManifest.xml)
        if (!ApkContainer.isApk(apk)) {
            throw IllegalStateException(
                "APK is invalid or corrupted: ${apk.name}. " +
                "The file may be damaged or not a valid Android APK."
            )
        }
        
        val info = try {
            @Suppress("DEPRECATION")
            context.packageManager.getPackageArchiveInfo(apk.absolutePath, 0)
        } catch (t: Throwable) {
            throw IllegalStateException(
                "Signed APK manifest does not parse: ${t.message ?: t.toString()}\n\n" +
                "This may indicate:\n" +
                "• Corrupted APK file\n" +
                "• Invalid package name in manifest\n" +
                "• Missing or damaged AndroidManifest.xml"
            )
        }
        if (info != null) {
            verification.add("manifest parses: ${info.packageName}")
            return
        }

        // PackageManager returns null for every split APK, however valid:
        // it only parses base APKs, and split manifests usually have no
        // `package` attribute. Verify the binary manifest structure
        // directly before declaring the output unparseable.
        val identity = try {
            ManifestRenamer.manifestIdentity(readManifestBytes(apk))
        } catch (_: Throwable) {
            null
        }
        if (identity != null) {
            verification.add(
                buildString {
                    append("manifest parses (direct binary check")
                    identity.splitName?.let { append(": split=").append(it) }
                    identity.packageName?.let { append(": package=").append(it) }
                    append(")")
                }
            )
            return
        }

        throw IllegalStateException(
            "Signed APK manifest does not parse (PackageManager returned no info for ${apk.name}).\n\n" +
            "Possible causes:\n" +
            "• APK file is corrupted or incomplete\n" +
            "• Package name is invalid or empty\n" +
            "• Manifest file is missing or malformed"
        )
    }

    /** SHA-256 hex of a file's bytes, streamed. */
    private fun sha256HexOfFile(file: File): String {
        val digest = java.security.MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buf = ByteArray(64 * 1024)
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                digest.update(buf, 0, n)
            }
        }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }

    /** SHA-256 hex of every named (non-directory) zip entry's uncompressed content. */
    private fun entryContentHashes(apk: File): LinkedHashMap<String, String> {
        val out = LinkedHashMap<String, String>()
        ZipFile(apk).use { zip ->
            val buf = ByteArray(64 * 1024)
            for (entry in zip.entries()) {
                if (entry.isDirectory || entry.name in out) continue
                val digest = java.security.MessageDigest.getInstance("SHA-256")
                zip.getInputStream(entry).use { input ->
                    while (true) {
                        val n = input.read(buf)
                        if (n < 0) break
                        digest.update(buf, 0, n)
                    }
                }
                out[entry.name] = digest.digest().joinToString("") { "%02x".format(it) }
            }
        }
        return out
    }

    /**
     * Content manifest of a patch: entries whose uncompressed content
     * differs between [input] and [output] (plus "<removed>" markers for
     * dropped entries, e.g. the original signature files).
     */
    private fun changedEntryHashes(input: File, output: File): Map<String, String> {
        val before = entryContentHashes(input)
        val after = entryContentHashes(output)
        val changed = LinkedHashMap<String, String>()
        for ((name, hash) in after) {
            if (before[name] != hash) changed[name] = hash
        }
        for (name in before.keys) {
            if (name !in after) changed[name] = "<removed>"
        }
        return changed
    }

    private fun verifyApk(apk: File, verification: MutableList<String>) {
        val result = try {
            ApkVerifier.Builder(apk).build().verify()
        } catch (t: Throwable) {
            throw IllegalStateException("Could not verify the signed APK: ${t.message}")
        }
        // Result.errors only holds top-level issues; signer-level failures
        // (e.g. a v1 JAR_SIG_* error) leave it empty while isVerified stays
        // false and signerCertificates stays empty, even though v2/v3 verify
        // cleanly. Use allErrors so the real failure is visible. Android 7+
        // ignores v1 when a signing block is present, so when every failure
        // is v1-only and v2/v3 are clean the APK still installs there:
        // accept it and surface the v1 failure as a note instead of failing.
        val allErrors = result.allErrors
        val v1OnlyFailure = !result.isVerified &&
            (result.isVerifiedUsingV2Scheme || result.isVerifiedUsingV3Scheme ||
                result.isVerifiedUsingV31Scheme) &&
            allErrors.isNotEmpty() &&
            allErrors.all { it.issue.name.startsWith("JAR_SIG_") } &&
            result.v2SchemeSigners.none { it.containsErrors() } &&
            result.v3SchemeSigners.none { it.containsErrors() } &&
            result.v31SchemeSigners.none { it.containsErrors() } &&
            result.sourceStampInfo?.containsErrors() != true
        if (!result.isVerified && !v1OnlyFailure) {
            val errors = allErrors.ifEmpty { result.warnings }.take(3).joinToString("; ")
            throw IllegalStateException(
                "APK signature verification failed: $errors " +
                    "(v1=${result.isVerifiedUsingV1Scheme}, " +
                    "v2=${result.isVerifiedUsingV2Scheme}, " +
                    "v3=${result.isVerifiedUsingV3Scheme}, " +
                    "signers=${result.signerCertificates.size})"
            )
        }

        val entries = try {
            ZipFile(apk).use { it.size() }
        } catch (t: Throwable) {
            throw IllegalStateException("Signed APK is not a readable zip: ${t.message}")
        }

        val schemes = buildList {
            if (result.isVerifiedUsingV1Scheme) add("v1")
            if (result.isVerifiedUsingV2Scheme) add("v2")
            if (result.isVerifiedUsingV3Scheme) add("v3")
        }.ifEmpty { listOf("unknown") }

        verification.add(
            "signature verified (${schemes.joinToString("+")}), $entries zip entries" +
                if (v1OnlyFailure) {
                    "; v1 JAR signature failed (${allErrors.first()}) — " +
                        "ignored on Android 7+, may not install on older Android"
                } else {
                    ""
                }
        )
        verification.add(alignmentCheck(apk))
    }

    /**
     * Post-patch zip alignment check: uncompressed (STORED) entries must start
     * on a 4-byte boundary; uncompressed native libraries on a 16 KB boundary
     * ([SO_ALIGNMENT_BYTES], matching the repacker) so the loader can map them
     * directly on both 4 KB and 16 KB page-size devices. Returns one summary line.
     */
    internal fun alignmentCheck(apk: File): String {
        // Streaming version: reads only the tail (EOCD search), the
        // central directory, and each local header — never the whole
        // APK (the previous implementation readBytes()ed multi-GB files).
        fun u16(data: ByteArray, o: Int): Int =
            (data[o].toInt() and 0xFF) or ((data[o + 1].toInt() and 0xFF) shl 8)
        fun u32(data: ByteArray, o: Int): Long =
            (data[o].toLong() and 0xFF) or
                ((data[o + 1].toLong() and 0xFF) shl 8) or
                ((data[o + 2].toLong() and 0xFF) shl 16) or
                ((data[o + 3].toLong() and 0xFF) shl 24)
        fun u64(data: ByteArray, o: Int): Long {
            var v = 0L
            for (k in 7 downTo 0) v = (v shl 8) or (data[o + k].toLong() and 0xFF)
            return v
        }
        return try {
            RandomAccessFile(apk, "r").use { raf ->
                val len = raf.length()
                if (len < 22) {
                    return "alignment check skipped: zip directory not found"
                }
                val tailSize = minOf(len, 66000L).toInt()
                val tailStart = len - tailSize
                val tail = ByteArray(tailSize)
                raf.seek(tailStart)
                raf.readFully(tail)
                var eocd = -1
                var ti = tailSize - 22
                while (ti >= 0) {
                    if (u32(tail, ti) == 0x06054b50L) {
                        eocd = ti
                        break
                    }
                    ti--
                }
                if (eocd < 0) {
                    return "alignment check skipped: zip directory not found"
                }
                var count = u16(tail, eocd + 10).toLong()
                var cdSize = u32(tail, eocd + 12)
                var cdOffset = u32(tail, eocd + 16)
                val max32 = 0xFFFFFFFFL
                if (count == 0xFFFFL || cdSize == max32 || cdOffset == max32) {
                    // Zip64 locator sits in the 20 bytes before the EOCD.
                    val locatorPos = (tailStart + eocd - 20).coerceAtLeast(0)
                    val loc = ByteArray(20)
                    raf.seek(locatorPos)
                    raf.readFully(loc)
                    if (u32(loc, 0) == 0x07064b50L) {
                        val z64 = ByteArray(56)
                        raf.seek(u64(loc, 8))
                        raf.readFully(z64)
                        if (u32(z64, 0) == 0x06064b50L) {
                            count = u64(z64, 32)
                            cdSize = u64(z64, 40)
                            cdOffset = u64(z64, 48)
                        }
                    }
                }
                var stored = 0
                var checkedNative = 0
                val bad = ArrayList<String>()
                val header = ByteArray(46)
                val localHeader = ByteArray(30)
                var off = cdOffset
                var index = 0L
                while (index < count && off >= 0 && off + 46 <= len) {
                    raf.seek(off)
                    raf.readFully(header)
                    if (u32(header, 0) != 0x02014b50L) break
                    val method = u16(header, 10)
                    val nameLen = u16(header, 28)
                    val extraLen = u16(header, 30)
                    val commentLen = u16(header, 32)
                    var localOff = u32(header, 42)
                    val nameBytes = ByteArray(nameLen)
                    raf.readFully(nameBytes)
                    val extraBytes = ByteArray(extraLen)
                    raf.readFully(extraBytes)
                    if (localOff == max32) {
                        // Zip64 extra: values in order for maxed fields
                        // (uncompressed, compressed, offset).
                        var eo = 0
                        while (eo + 4 <= extraBytes.size) {
                            val id = u16(extraBytes, eo)
                            val sz = u16(extraBytes, eo + 2)
                            if (id == 0x0001) {
                                var vo = eo + 4
                                if (u32(header, 24) == max32) vo += 8
                                if (u32(header, 20) == max32) vo += 8
                                if (vo + 8 <= eo + 4 + sz) localOff = u64(extraBytes, vo)
                                break
                            }
                            eo += 4 + sz
                        }
                    }
                    val name = String(nameBytes, Charsets.UTF_8)
                    if (method == 0 && localOff in 0 until len - 30) {
                        raf.seek(localOff)
                        raf.readFully(localHeader)
                        if (u32(localHeader, 0) == 0x04034b50L) {
                            stored++
                            val dataOff = localOff + 30 +
                                u16(localHeader, 26) + u16(localHeader, 28)
                            if (name.endsWith(".so")) checkedNative++
                            val align = (if (name.endsWith(".so")) SO_ALIGNMENT_BYTES else 4).toLong()
                            if (dataOff % align != 0L && bad.size < 4) {
                                bad.add("$name (offset $dataOff is not $align-byte aligned)")
                            }
                        }
                    }
                    off += 46 + nameLen + extraLen + commentLen
                    index++
                }
                if (bad.isEmpty()) {
                    "alignment ok: $stored stored entries ($checkedNative native libs) are aligned"
                } else {
                    "alignment warning: ${bad.joinToString("; ")} — the APK may still install, " +
                        "but zipalign is recommended"
                }
            }
        } catch (_: Throwable) {
            "alignment check skipped: could not read the APK"
        }
    }

    /**
     * Output file name for a patched APK/bundle: the input stem when one is
     * known (`_2c254d19-patched-123456789.apks`), else the generic
     * `patched-<stamp>` fallback. The numeric stamp stays at the end so
     * [com.apkpatcher.util.FileUtil.pruneOldOutputs] can group runs.
     */
    internal fun patchedOutputName(stem: String?, stamp: Long, extension: String): String {
        val clean = stem?.replace(Regex("[^A-Za-z0-9._-]+"), "-")?.trim('-', '.', ' ')
            ?.trimEnd('.')
            ?.takeIf { it.isNotBlank() && it != "patched" }
        return if (clean != null) "$clean-patched-$stamp.$extension" else "patched-$stamp.$extension"
    }

    /**
     * Writes the .apks archive. Entry names preserve the original split
     * names from the input bundle (e.g. `split_config.arm64_v8a.apk`)
     * instead of generic `split_N.apk`; the base entry is always
     * `base.apk`, which bundle installers expect. Names are flattened,
     * sanitized and de-duplicated.
     */
    internal fun writeApksArchive(archive: File, apks: List<File>, entryNames: List<String>) {
        archive.parentFile?.mkdirs()
        val used = HashSet<String>()
        ZipOutputStream(FileOutputStream(archive)).use { zos ->
            apks.forEachIndexed { index, apk ->
                val raw = if (index == 0) {
                    "base.apk"
                } else {
                    entryNames.getOrNull(index)
                        ?.substringAfterLast('/')
                        ?.substringAfterLast('\\')
                        ?.replace(Regex("[^A-Za-z0-9._()-]"), "_")
                        ?.trim('.', ' ')
                        ?.takeIf { it.isNotBlank() }
                        ?: "split_$index.apk"
                }
                val base = if (raw.endsWith(".apk", ignoreCase = true)) raw else "$raw.apk"
                var name = base
                var counter = 1
                while (!used.add(name)) {
                    name = base.removeSuffix(".apk") + "_$counter.apk"
                    counter++
                }
                zos.putNextEntry(ZipEntry(name))
                apk.inputStream().use { it.copyTo(zos) }
                zos.closeEntry()
            }
        }
    }

    /** Re-packs and signs a split with the bundled key, optionally changing its package ID. */
    private fun resign(
        context: Context,
        input: File,
        output: File,
        newPackage: String? = null
    ) {
        val tempDir = File(
            context.cacheDir,
            "resign_${System.currentTimeMillis()}_${input.name.hashCode()}_" +
                UUID.randomUUID().toString().take(8)
        )
        tempDir.mkdirs()
        try {
            val unsigned = File(tempDir, "unsigned.apk")
            val assets = if (newPackage != null) {
                mapOf("AndroidManifest.xml" to rewriteManifest(input, null, newPackage).bytes)
            } else {
                emptyMap()
            }
            repack(input, unsigned, emptyMap(), assets, tempDir)
            output.parentFile?.mkdirs()
            try {
                signApk(unsigned, output)
            } catch (t: Throwable) {
                output.delete()
                throw t
            }
        } finally {
            tempDir.deleteRecursively()
        }
    }

    // ---------------------------------------------------------------------
    // APK repacking (aligned zip writer)
    // ---------------------------------------------------------------------

    /**
     * Fails fast when the output directory is nearly full: patching needs the
     * base APK plus per-entry compressed temp files plus the signed output —
     * about 3x the input. Callers turn this into a user-facing message.
     */
    /**
     * Formerly the fail-fast gate for the non-Zip64 repacker. The writer
     * is Zip64-capable now (sizes/counts/offsets beyond the classic
     * fields ride in Zip64 extras + EOCD64, see [writeZip]), so no
     * size/entry-count hard limit remains. Kept as a no-op gate so the
     * call sites and tests stay stable.
     */
    internal fun zip64LimitWarning(apk: File): String? = null

    private fun requireFreeSpaceForPatch(context: Context, outputDir: File, inputBytes: Long) {
        val required = inputBytes * 3L + 64L * 1024 * 1024
        val dir = outputDir.takeIf { it.isDirectory } ?: outputDir.parentFile ?: File(".")
        // Allocatable bytes (free space the system can make available,
        // including cache it may clear on our behalf) rather than raw
        // freeSpace, which under-reports on nearly-full devices — the
        // same measure FileUtil uses for import copies.
        val free = FileUtil.allocatableBytes(context, dir)
        if (free < required) {
            throw IllegalStateException(
                "Not enough free space: patching needs about " +
                    "${required / (1024 * 1024)} MB (the APK plus its re-compressed copy, " +
                    "temps and signed output) but only ${free / (1024 * 1024)} MB is free. " +
                    "Clear some space in the output folder and try again."
            )
        }
    }

    private class OutEntry(
        val name: String,
        val method: Int,
        val alignment: Int,
        val crc: Long,
        val compressedSize: Long,
        val size: Long,
        /** Original DOS time/date for unmodified entries (1980-01-01 default). */
        val dosTime: Int = 0,
        val dosDate: Int = 0x21,
        val open: () -> InputStream
    )

    /** DOS date/time pair from an epoch-millis zip entry time (1980-01-01 fallback). */
    private fun dosTimeDateFromMillis(timeMs: Long): Pair<Int, Int> {
        if (timeMs <= 0L) return 0 to 0x21
        val cal = java.util.Calendar.getInstance().apply { timeInMillis = timeMs }
        val year = cal.get(java.util.Calendar.YEAR).coerceIn(1980, 2107)
        val dosDate = ((year - 1980) shl 9) or
            ((cal.get(java.util.Calendar.MONTH) + 1) shl 5) or
            cal.get(java.util.Calendar.DAY_OF_MONTH)
        val dosTime = (cal.get(java.util.Calendar.HOUR_OF_DAY) shl 11) or
            (cal.get(java.util.Calendar.MINUTE) shl 5) or
            (cal.get(java.util.Calendar.SECOND) / 2)
        return dosTime to dosDate
    }

    /**
     * Spools a rewritten dex to a temp file instead of holding every
     * patched dex in heap at once (multidex APKs can be 100+ MB of dex).
     * [repack] streams these files back through the zip writer.
     */
    private fun spoolPatchedDex(tempDir: File, entryName: String, bytes: ByteArray): File {
        val f = File(
            tempDir,
            "patcheddex_" + entryName.replace('/', '_').replace('\\', '_')
        )
        f.writeBytes(bytes)
        return f
    }

    /** True when heap/system memory is near exhaustion (scan watchdog policy). */
    private fun memoryPressureStop(context: Context): Boolean {
        val runtime = Runtime.getRuntime()
        val used = runtime.totalMemory() - runtime.freeMemory()
        val available = try {
            val am = context.getSystemService(ActivityManager::class.java)
            if (am == null) {
                Long.MAX_VALUE
            } else {
                val info = ActivityManager.MemoryInfo()
                am.getMemoryInfo(info)
                info.availMem
            }
        } catch (_: Throwable) {
            Long.MAX_VALUE
        }
        return MemoryWatchdogLogic.shouldStop(used, runtime.maxMemory(), available)
    }

    private fun repack(
        inputApk: File,
        outFile: File,
        patchedDex: Map<String, File>,
        patchedAssets: Map<String, ByteArray>,
        tempDir: File
    ) {
        ZipFile(inputApk).use { zip ->
            val entries = ArrayList<OutEntry>()
            var counter = 0

            // Bundles carry a handful of duplicates (e.g. stale drawable copies);
            // keep the first occurrence so entries are never written twice.
            val seenNames = HashSet<String>()
            for (entry in zip.entries()) {
                val name = entry.name
                if (isSignatureFile(name)) continue
                if (!seenNames.add(name)) continue

                val patchedFile = patchedDex[name]
                if (patchedFile != null) {
                    // Spool-backed rewritten dex: CRC/size streamed from disk.
                    val alignment = if (name.endsWith(".so")) SO_ALIGNMENT_BYTES else 4
                    val crc = CRC32()
                    val buf = ByteArray(64 * 1024)
                    patchedFile.inputStream().use { input ->
                        while (true) {
                            val n = input.read(buf)
                            if (n < 0) break
                            crc.update(buf, 0, n)
                        }
                    }
                    entries.add(
                        OutEntry(
                            name, ZipEntry.STORED, alignment,
                            crc.value, patchedFile.length(), patchedFile.length()
                        ) { patchedFile.inputStream() }
                    )
                    continue
                }
                val patched = patchedAssets[name]
                if (patched != null) {
                    // Always store the real CRC of the rewritten bytes so standard
                    // ZIP readers (including Android's ZipFile) accept the entry.
                    // Keep patched native libraries page-aligned (16 KB) so
                    // extractNativeLibs=false apps can mmap them on 4 KB and
                    // 16 KB page-size devices, matching the forceStored branch.
                    val alignment = if (name.endsWith(".so")) SO_ALIGNMENT_BYTES else 4
                    entries.add(
                        OutEntry(
                            name, ZipEntry.STORED, alignment,
                            crcOf(patched), patched.size.toLong(), patched.size.toLong()
                        ) { ByteArrayInputStream(patched) }
                    )
                    continue
                }

                if (entry.isDirectory) {
                    val (dirTime, dirDate) = dosTimeDateFromMillis(entry.time)
                    entries.add(
                        OutEntry(name, ZipEntry.STORED, 4, 0, 0, 0, dosTime = dirTime, dosDate = dirDate) {
                            ByteArrayInputStream(ByteArray(0))
                        }
                    )
                    continue
                }

                // Preserve the original compression method: entries aapt stored
                // uncompressed (res/raw media, fonts, dex in Play bundles) must
                // stay STORED — openRawResourceFd/openFd (MediaPlayer.create,
                // mmap loaders) fail with "probably compressed" otherwise.
                val forceStored = entry.method == ZipEntry.STORED ||
                    name == "resources.arsc" || name.endsWith(".so")
                if (forceStored) {
                    // 16 KB alignment keeps native libraries loadable on both
                    // 4 KB and 16 KB page-size Android devices.
                    val alignment = if (name.endsWith(".so")) SO_ALIGNMENT_BYTES else 4
                    val (storedTime, storedDate) = dosTimeDateFromMillis(entry.time)
                    entries.add(
                        OutEntry(
                            name, ZipEntry.STORED, alignment, entry.crc, entry.size, entry.size,
                            dosTime = storedTime, dosDate = storedDate
                        ) {
                            zip.getInputStream(entry)
                        }
                    )
                } else {
                    val tmp = File(tempDir, "compressed_${counter++}")
                    val crc = CRC32()
                    var size = 0L

                    FileOutputStream(tmp).use { fos ->
                        val deflater = Deflater(Deflater.DEFAULT_COMPRESSION, true)
                        try {
                            val dos = DeflaterOutputStream(fos, deflater, 64 * 1024)
                            zip.getInputStream(entry).use { input ->
                                val buf = ByteArray(64 * 1024)
                                while (true) {
                                    val n = input.read(buf)
                                    if (n < 0) break
                                    crc.update(buf, 0, n)
                                    size += n
                                    dos.write(buf, 0, n)
                                }
                            }
                            dos.finish()
                            dos.flush()
                        } finally {
                            deflater.end()
                        }
                    }

                    val (deflatedTime, deflatedDate) = dosTimeDateFromMillis(entry.time)
                    entries.add(
                        OutEntry(
                            name, ZipEntry.DEFLATED, 0, crc.value, tmp.length(), size,
                            dosTime = deflatedTime, dosDate = deflatedDate
                        ) {
                            tmp.inputStream()
                        }
                    )
                }
            }

            writeZip(outFile, entries)
        }
    }

    private fun writeZip(outFile: File, entries: List<OutEntry>) {
        // Zip64-capable writer: field values that exceed the classic
        // 32-bit (sizes/offsets) or 16-bit (entry count) limits are
        // written as 0xFFFFFFFF/0xFFFF sentinels with the real values in
        // Zip64 extra fields, plus a Zip64 end-of-central-directory
        // record + locator when anything needs them.
        val max32 = 0xFFFFFFFFL
        outFile.parentFile?.mkdirs()

        fun putU16(buf: ByteArray, off: Int, v: Int) {
            buf[off] = (v and 0xFF).toByte()
            buf[off + 1] = ((v ushr 8) and 0xFF).toByte()
        }
        fun putU64(buf: ByteArray, off: Int, v: Long) {
            for (i in 0..7) buf[off + i] = ((v ushr (8 * i)) and 0xFF).toByte()
        }
        fun zip64Extra(values: List<Long>): ByteArray {
            if (values.isEmpty()) return ByteArray(0)
            val buf = ByteArray(4 + values.size * 8)
            putU16(buf, 0, 0x0001)
            putU16(buf, 2, values.size * 8)
            values.forEachIndexed { i, v -> putU64(buf, 4 + i * 8, v) }
            return buf
        }

        RandomAccessFile(outFile, "rw").use { raf ->
            raf.setLength(0)

            data class CdRecord(
                val nameBytes: ByteArray,
                val method: Int,
                val crc: Long,
                val compressedSize: Long,
                val size: Long,
                val localOffset: Long,
                val flags: Int,
                val versionNeeded: Int,
                val dosTime: Int,
                val dosDate: Int,
                val zip64Extra: ByteArray
            )

            val records = ArrayList<CdRecord>()
            var needZip64 = entries.size > 0xFFFF

            for (e in entries) {
                val nameBytes = e.name.toByteArray(Charsets.UTF_8)
                val localOffset = raf.filePointer
                val sizeZip64 = e.size >= max32 || e.compressedSize >= max32
                val offsetZip64 = localOffset >= max32
                if (sizeZip64 || offsetZip64) needZip64 = true

                // Local-header Zip64 extra carries both sizes whenever
                // either one is maxed (spec order: uncompressed, compressed).
                val localZip64 = if (sizeZip64) {
                    zip64Extra(listOf(e.size, e.compressedSize))
                } else {
                    ByteArray(0)
                }

                var extra = ByteArray(0)
                if (e.alignment > 1) {
                    val base = localOffset + 30 + nameBytes.size + 6 + localZip64.size
                    val pad = ((e.alignment - (base % e.alignment)) % e.alignment).toInt()
                    extra = ByteArray(6 + pad)
                    extra[0] = 0x35
                    extra[1] = 0xD9.toByte()
                    val payloadLen = 2 + pad
                    extra[2] = (payloadLen and 0xFF).toByte()
                    extra[3] = ((payloadLen ushr 8) and 0xFF).toByte()
                    extra[4] = (e.alignment and 0xFF).toByte()
                    extra[5] = ((e.alignment ushr 8) and 0xFF).toByte()
                }

                // Bit 11 (0x0800): entry name is UTF-8. Set it only when
                // the name actually needs it; version needed rises to
                // 63 (Zip 6.3) for flagged entries, per spec.
                val utf8Flag = if (nameBytes.any { it < 0 }) 0x0800 else 0
                var versionNeeded = if (utf8Flag != 0) 63 else 20
                if (sizeZip64 || offsetZip64) versionNeeded = maxOf(versionNeeded, 45)
                raf.writeU32(0x04034b50L)   // local file header
                raf.writeU16(versionNeeded) // version needed
                raf.writeU16(utf8Flag)      // flags
                raf.writeU16(e.method)
                raf.writeU16(e.dosTime)     // time
                raf.writeU16(e.dosDate)     // date
                raf.writeU32(e.crc)
                raf.writeU32(if (e.compressedSize >= max32) max32 else e.compressedSize)
                raf.writeU32(if (e.size >= max32) max32 else e.size)
                raf.writeU16(nameBytes.size)
                raf.writeU16(extra.size + localZip64.size)
                raf.write(nameBytes)
                raf.write(extra)
                raf.write(localZip64)

                e.open().use { input ->
                    val buf = ByteArray(64 * 1024)
                    while (true) {
                        val n = input.read(buf)
                        if (n < 0) break
                        raf.write(buf, 0, n)
                    }
                }

                // Central-directory Zip64 extra: values in fixed order
                // (uncompressed, compressed, offset, disk) for exactly
                // the fields written as sentinels above.
                val cdValues = ArrayList<Long>(3)
                if (e.size >= max32) cdValues.add(e.size)
                if (e.compressedSize >= max32) cdValues.add(e.compressedSize)
                if (offsetZip64) cdValues.add(localOffset)
                records.add(
                    CdRecord(
                        nameBytes, e.method, e.crc, e.compressedSize, e.size, localOffset,
                        utf8Flag, versionNeeded, e.dosTime, e.dosDate, zip64Extra(cdValues)
                    )
                )
            }

            val cdStart = raf.filePointer
            for (r in records) {
                raf.writeU32(0x02014b50L)   // central directory header
                raf.writeU16(20)            // version made by
                raf.writeU16(r.versionNeeded) // version needed
                raf.writeU16(r.flags)       // flags
                raf.writeU16(r.method)
                raf.writeU16(r.dosTime)     // time
                raf.writeU16(r.dosDate)     // date
                raf.writeU32(r.crc)
                raf.writeU32(if (r.compressedSize >= max32) max32 else r.compressedSize)
                raf.writeU32(if (r.size >= max32) max32 else r.size)
                raf.writeU16(r.nameBytes.size)
                raf.writeU16(r.zip64Extra.size)
                raf.writeU16(0)             // comment len
                raf.writeU16(0)             // disk start
                raf.writeU16(0)             // internal attrs
                raf.writeU32(0)             // external attrs
                raf.writeU32(if (r.localOffset >= max32) max32 else r.localOffset)
                raf.write(r.nameBytes)
                raf.write(r.zip64Extra)
            }
            val cdSize = raf.filePointer - cdStart
            if (cdSize >= max32 || cdStart >= max32) needZip64 = true

            if (needZip64) {
                val zip64EocdOffset = raf.filePointer
                raf.writeU32(0x06064b50L)   // Zip64 end of central directory
                raf.writeU64(44)            // size of remainder of this record
                raf.writeU16(45)            // version made by
                raf.writeU16(45)            // version needed
                raf.writeU32(0)             // disk number
                raf.writeU32(0)             // disk with CD start
                raf.writeU64(records.size.toLong())
                raf.writeU64(records.size.toLong())
                raf.writeU64(cdSize)
                raf.writeU64(cdStart)
                raf.writeU32(0x07064b50L)   // Zip64 locator
                raf.writeU32(0)             // disk with Zip64 EOCD
                raf.writeU64(zip64EocdOffset)
                raf.writeU32(1)             // total disks
            }

            raf.writeU32(0x06054b50L)       // end of central directory
            raf.writeU16(0)                 // disk number
            raf.writeU16(0)                 // cd start disk
            raf.writeU16(minOf(records.size, 0xFFFF))
            raf.writeU16(minOf(records.size, 0xFFFF))
            raf.writeU32(minOf(cdSize, max32))
            raf.writeU32(minOf(cdStart, max32))
            raf.writeU16(0)                 // comment len
        }
    }

    private fun RandomAccessFile.writeU16(value: Int) {
        write(value and 0xFF)
        write((value ushr 8) and 0xFF)
    }

    private fun RandomAccessFile.writeU32(value: Long) {
        write((value and 0xFF).toInt())
        write(((value ushr 8) and 0xFF).toInt())
        write(((value ushr 16) and 0xFF).toInt())
        write(((value ushr 24) and 0xFF).toInt())
    }

    private fun RandomAccessFile.writeU64(value: Long) {
        for (i in 0..7) write(((value ushr (8 * i)) and 0xFF).toInt())
    }

    private fun isSignatureFile(name: String): Boolean {
        if (!name.startsWith("META-INF/")) return false
        val upper = name.uppercase()
        return upper.endsWith(".SF") || upper.endsWith(".RSA") || upper.endsWith(".DSA") ||
            upper.endsWith(".EC") || upper == "META-INF/MANIFEST.MF"
    }

    private fun crcOf(data: ByteArray): Long = CRC32().apply { update(data) }.value

    // ---------------------------------------------------------------------
    // Signing
    // ---------------------------------------------------------------------

    // Delegating wrappers kept for internal callers/tests after the
    // storage/reactive strategy extraction into their own files.
    internal fun flipPrefWriteTrue(
        impl: MethodImplementation, key: String?
    ): MethodImplementation? = StorageStrategies.flipPrefWriteTrue(impl, key)

    internal fun flipPrefReadDefaultTrue(
        impl: MethodImplementation, key: String?
    ): MethodImplementation? = StorageStrategies.flipPrefReadDefaultTrue(impl, key)

    internal fun flipReactiveTrue(
        impl: MethodImplementation
    ): MethodImplementation? = ReactiveStrategies.flipReactiveTrue(impl)

    private fun signApk(
        input: File,
        output: File,
        useV1: Boolean = true
    ) {
        // The private key stays inside Android Keystore and is never bundled in the APK.
        DeviceApkSigner.sign(input, output, useV1)
    }

    private fun signatureOf(classType: String, method: Method): String {
        val params = method.parameterTypes.joinToString("") { it.toString() }
        return "$classType->${method.name}($params)${method.returnType}"
    }
}

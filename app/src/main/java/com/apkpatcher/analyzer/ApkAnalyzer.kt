package com.apkpatcher.analyzer

import android.util.Log
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import org.jf.dexlib2.Opcode
import org.jf.dexlib2.Opcodes
import org.jf.dexlib2.iface.ClassDef
import org.jf.dexlib2.iface.Method
import org.jf.dexlib2.iface.instruction.Instruction
import org.jf.dexlib2.iface.instruction.NarrowLiteralInstruction
import org.jf.dexlib2.iface.instruction.OffsetInstruction
import org.jf.dexlib2.iface.instruction.OneRegisterInstruction
import org.jf.dexlib2.iface.instruction.ReferenceInstruction
import org.jf.dexlib2.iface.instruction.ThreeRegisterInstruction
import org.jf.dexlib2.iface.instruction.TwoRegisterInstruction
import org.jf.dexlib2.iface.instruction.formats.Instruction21t
import org.jf.dexlib2.iface.reference.FieldReference
import org.jf.dexlib2.iface.reference.MethodReference
import org.jf.dexlib2.iface.reference.StringReference
import kotlinx.serialization.Serializable
import java.io.File
import java.util.zip.ZipFile

@Serializable
data class AnalysisResult(
    val type: Type,
    val location: String,
    val method: String,
    val line: Int? = null,
    val confidence: Int,
    val description: String,
    val patchHint: String,
    val className: String = "",
    val classType: String = "",
    val methodSignature: String = "",
    val returnType: String = "",
    val steps: List<String> = emptyList(),
    val patchable: Boolean = false,
    /**
     * True when this (SDK/third-party) gate cannot be patched in place but
     * app-owned callers invoke it with a boolean result that caller-side
     * patching can force at the call site instead. [callerSignatures]
     * lists the app-owned caller methods (full signatures).
     */
    val callerPatchable: Boolean = false,
    val callerSignatures: List<String> = emptyList(),
    /** App method reads Purchase.getPurchaseState(); flipped to PURCHASED at this call site. */
    val purchaseStateGate: Boolean = false,
    /** App method reads BillingResult.getResponseCode(); flipped to OK (0) at this call site. */
    val responseCodeGate: Boolean = false,
    /** App method reads an entitlement isActive(); flipped to true at this call site. */
    val entitlementGate: Boolean = false,
    /** Signature of the SDK getter to flip at the call site (entitlement/purchase/response gates). */
    val callerGateSignature: String? = null,
    /** Root/emulator check getter; forced false when patched. */
    val rootCheck: Boolean = false,
    /**
     * True when the value most likely comes from the network with no local
     * boolean source, so forcing the getter locally may not unlock
     * server-rechecked features. Advisory only; patching still applies.
     */
    val serverEnforced: Boolean = false,
    /** Void method whose premium branch can be neutralized (see BRANCH_FLIP). */
    val branchFlip: Boolean = false,
    val branchIndex: Int = -1,
    /** True when the branch should be forced taken (goto), false = never taken (nop). */
    val branchTakeTarget: Boolean = false,
    val callerCount: Int = 0,
    val evidence: List<String> = emptyList(),
    /** Set for findings inside a plain JS asset (React Native / Cordova / Ionic). */
    val assetPath: String? = null,
    val assetToken: String? = null,
    /** Non-null when an engine-specific binary patcher rewrites this finding: "dotnet" or "elf". */
    val patchEngine: String? = null,
    /** True when the opt-in third-party scan included a library/SDK class. Always manual-only. */
    val thirdParty: Boolean = false,
    /** Simple model getter whose forced value may make the app dereference missing companion data. */
    val risky: Boolean = false,
    /**
     * Analyzer-recommended default selection: true only for direct entitlement
     * evidence (strong-named/prefs/suspend/billing gates, caller-side SDK fixes,
     * verified asset rewrites). Collateral structural/entitlement-flag/tracker
     * findings stay unchecked until the user selects them or applies a preset.
     */
    val autoSelect: Boolean = false,
    /** Premium enum constant for enum-state getters (for example "PREMIUM"). */
    val enumConstant: String? = null,
    /** Sealed-tier spoof: subclass declaring the singleton field (null for real enums). */
    val enumDeclaringClass: String? = null,
    /** Sealed-tier spoof: singleton field name on [enumDeclaringClass] (e.g. INSTANCE). */
    val enumFieldName: String? = null,
    /** This finding is a boolean setter whose stored value can be forced true. */
    val setterForce: Boolean = false,
    /** Instruction index of the field write / prefs put inside the setter. */
    val setterIndex: Int = -1,
    /** True when the setter writes SharedPreferences instead of a field. */
    val setterIsPrefs: Boolean = false,
    /** Field name or prefs key written by the setter. */
    val setterFieldName: String? = null,
    /** This finding flips a literal false SharedPreferences putBoolean write. */
    val prefWrite: Boolean = false,
    /** This finding detects an isExpired/isTrialExpired gate that should be forced false (not-expired side). */
    val expiryGate: Boolean = false,
    /** This finding is an ad-visibility gate (showAds/shouldShowAds/...) forced false. */
    val adShowGate: Boolean = false,
    /** This finding flips a JSONObject.optBoolean/optInt premium-key default from false/0 to true/1. */
    val jsonDefaultFlip: Boolean = false,
    /** This finding flips a SharedPreferences.getBoolean(key, false) default to true. */
    val prefReadDefaultFlip: Boolean = false,
    /** This finding forces Map.containsKey(productId) purchase lookups true (owned state). */
    val purchaseMapGate: Boolean = false,
    /** This finding is a long-returning expiry getter forced to a far-future timestamp. */
    val longExpiryGate: Boolean = false,
    /** Boolean accessor delegating to a reactive value holder (StateFlow/LiveData/Rx getValue). */
    val reactiveAccessor: Boolean = false,
    /** Reactive premium holder initialized/set to false (StateFlow init, LiveData setValue, Rx onNext). */
    val reactiveFlip: Boolean = false,
    /** Method touches the RevenueCat SDK (Purchases/CustomerInfo entitlement reads). */
    val revenueCatTouch: Boolean = false,
    /** Method touches the Adapty SDK (access-level/entitlement reads). */
    val adaptyTouch: Boolean = false,
    /** This finding detects a feature-flag SDK boolean wrapper over a premium key. */
    val featureFlagSdk: Boolean = false,
    /**
     * File name of the APK/split that owns this DEX finding (for example
     * "base.apk" or "split_config.arm64_v8a.apk"). Bundle patching uses it to
     * route each finding to the APK that actually carries the method; null for
     * legacy findings saved before this field existed, in which case the
     * patcher falls back to locating the class across the bundle.
     */
    val sourceApkName: String? = null,
    /**
     * Dex entry that defines this finding's class (for example
     * "classes2.dex" or "assets/payload.dex"). The patcher rewrites
     * exactly this entry in place (plus root dex entries); empty for
     * non-dex findings and legacy saved records.
     */
    val dexEntry: String = "",
    /**
     * Human-readable scoring trail ("base 30", "+28 · billing SDK touch",
     * "−20 · no callers recorded", "+9 · reachable from 2 UI entry points",
     * "confidence = 87"). Shown in the finding card so the confidence
     * number is auditable instead of a black box.
     */
    val scoreBreakdown: List<String> = emptyList(),
    /**
     * Local storage backend the gate reads/writes through when detected:
     * SharedPreferences, EncryptedSharedPreferences, DataStore, MMKV,
     * Hawk, Paper, SQLite or Realm.
     */
    val storageBackend: String? = null,
    /** Entitlement/paywall SDK detected in the method, when known. */
    val sdkName: String? = null,
    /**
     * True when a premium-looking key was found in a ±12 instruction window
     * around a storage/SDK/billing call (windowed detection), rather than
     * merely somewhere in a possibly large method body.
     */
    val windowedGate: Boolean = false,
    /** True when a premium signal was found in the method's annotations
     *  (Room @Query SQL, Retrofit path, @JavascriptInterface bridge). */
    val annotationGate: Boolean = false,
    /** True for a BuildConfig-class static-initializer premium field flip. */
    val buildConfigGate: Boolean = false,
    /** Per-package learning: times this signature was applied for this package. */
    val learnedApplied: Int = 0,
    /** Per-package learning: times this signature was skipped/deselected. */
    val learnedSkipped: Int = 0
) {
    enum class Type {
        ROOT_GATE,
        BILLING_GATE,
        PREF_GATE,
        NETWORK_VERIFY,
        OBSCURED_LOGIC,
        BRANCH_GATE,
        FLAG_TOGGLE,
        PREMIUM_CHECK,
        LICENSE_GATE,
        COROUTINE_GATE,
        ENCRYPTED_CONFIG,
        WEB_GATE,
        HERMES_GATE,
        NATIVE_GATE,
        RESOURCE_GATE,
        UNITY_METADATA,
        FLUTTER_SNAPSHOT,
        XAMARIN_ASSEMBLY,
        GODOT_SCRIPT,
        UNREAL_PAK,
        LUA_GATE,
        TAMPER_CHECK,
        INSTALL_SOURCE,
        PROMOTED_CONTENT,
        TRACKER_CALL,
        PAIRIP_GUARD,
        PAIRIP_NATIVE,
        TLS_PINNING
    }
}

/**
 * Finds premium/VIP/Pro gates by evidence rather than by name alone.
 *
 * Signals used per method:
 *  - strong name match (isPremium, isVip, hasSubscription, ...)
 *  - dex string literals (premium/vip/subscription/licence/SKU text)
 *  - Google Play Billing touch (com.android.billingclient.*)
 *  - SharedPreferences boolean gate
 *  - Firebase Remote Config boolean gate
 *  - structural shape (small zero-arg boolean getter) for R8/ProGuard builds
 *
 * Callers are counted across the whole APK, including interface dispatch, so a gate
 * implemented behind an interface still looks "used". Only app-own classes are reported.
 */
object ApkAnalyzer {
    private const val MAX_RESULTS = 60
    private const val MAX_SCORED_CANDIDATES = 240
    private const val MAX_CANDIDATES = 4000
    private const val MIN_CONFIDENCE = 45
    private const val ROOT_GATE_MIN_CALLERS = 2
    private const val MAX_GRAPH_EDGES = 200_000
    private const val ENTRY_PATH_DEPTH = 8

    private const val BOXED_BOOLEAN = "Ljava/lang/Boolean;"

    /** InstallSourceInfo getters that expose an install-source signal. */

    /** Field names that are strong evidence of a premium flag (mIsVip, isPremium, isPro…). */
    internal val PREMIUM_FIELD = Regex(
        "(?i)(premium|vip|subscri|subrecord|sub_record|sub-record|licen[cs]|purchas|entitle|paywall|unlock|" +
            "trial|adfree|no_?ads|ispro\\b|haspro\\b|temp_?pro|pro$|" +
            "pro(?:user|member|version|mode|feature|unlock|access|plan|status|active|upgrade)|(?<![a-z])pro(?![a-z]))"
    )

    /** Generic boolean field names accepted only inside a premium-named class. */

    /** Method names that suggest a gate when combined with coroutine / crypto evidence. */

    /** Async/task state getters: forcing true corrupts job/state logic, never a gate. */

    /** Boolean methods whose true value means "show an ad" (force the false side). */

    /** Method names that suggest a signature / integrity check. */

    /** String literals that suggest a signature / certificate comparison. */

    /** Method names whose boolean means "something is wrong", so forcing true is unsafe. */

    /** Negative install-source check names (e.g. isSideloaded), where forcing true would be wrong. */

    /** JSONObject.optBoolean / optInt default-value calls on premium keys. */

    /** R8/ProGuard class name tokenizer for premium package/class context. */

    /** Dex entry ordering key (classes.dex, classes2.dex, ...). */

    /** Manifest package attribute shape for app-root detection. */

    /** Well-known SDK/framework packages excluded as app roots. */

    /** Feature-flag / remote-config SDK packages whose String-keyed boolean getter is a premium gate. */
    internal val FEATURE_FLAG_SDK = setOf(
        "Lcom/google/firebase/remoteconfig/",
        "Lcom/launchdarkly/",
        "Lcom/optimizely/",
        "Lcom/splitsoftware/",
        "Lcom/posthog/",
        "Lio/flagsmith/",
        "Lio/launchdarkly/",
        "Lcom/statsig/",
        "Lio/getunleash/",
        "Lcom/getunleash/",
        "Lcom/growthbook/",
        "Lcom/configcat/",
        "Lcom/devcycle/"
    )

    /** Boolean flag getter names across the SDKs above (prefix-restricted, so generic names are safe here). */
    internal val FEATURE_FLAG_METHODS = setOf(
        "getBoolean", "getValue", "checkGate", "isEnabled", "isFeatureEnabled",
        "boolVariation", "hasFeatureFlag", "getFlag",
        // LaunchDarkly variation(), Split getTreatment(), Unleash getVariant():
        // return types vary (Object/String/Variant), so these only count on
        // boolean-returning app wrappers (couldFeatureFlagSdk gate upstream).
        "variation", "getTreatment", "getVariant"
    )

    /** String literals that betray root/emulator detection code. */
    internal val ROOT_INDICATOR_STRINGS = listOf(
        "/system/bin/su", "/system/xbin/su", "superuser.apk", "test-keys",
        "goldfish", "ranchu", "magisk", "busybox", "rootbeer"
    )

    internal val ROOT_METHOD_NAME = Regex("(?i)(rooted|isroot|checkroot|magisk|superuser|emulator)")

    private val EMULATOR_BUILD_FIELDS = setOf(
        "FINGERPRINT", "MODEL", "MANUFACTURER", "HARDWARE", "PRODUCT", "BOARD", "DEVICE"
    )

    /**
     * Ad / analytics / tracking SDK packages. App-owned void wrappers that only
     * call into these can be neutralised (body -> return-void) to deactivate
     * Firebase Analytics / Performance, ad SDKs and event trackers.
     */

    /** Android / lifecycle entry points never neutralised as tracker wrappers. */



    /** UI/entry class markers that make a premium-sounding class name a false positive. */

    /** Companion nullable state (expiry/token) that a forced boolean getter may dereference. */


    /** String getter names that mark an item as promoted/sponsored content. */

    /** Enum constant names that represent the paid entitlement exactly. */

    /** Enum constant names that look like a paid tier when not exact. */

    /** Names suggesting an entitlement/subscription state holder or getter. */

    /** Class-name markers for entitlement/billing state holders. */

    /** Method names meaning "this entitlement has ended" (force the false side). */

    /**
     * Long getter names that return a duration/period, not an expiry timestamp
     * (e.g. `getExpirationPeriodInseconds()` returning 60). Forcing a far-future
     * timestamp into a duration field can overflow downstream date math.
     */

    /** Boolean preference-loader wrapper names (`loadSavedPreferencesBoolean`, `getBoolean`, ...). */

    /** Config-style getter prefixes excluded from the entitlement-flag rule. */

    /** Parameter types that look like capability/feature/entitlement keys. */

    /** Class-name markers that identify UI / process entry points. */

    /** Literals in the dex that are strong evidence of a paid gate. */

    /** Third-party SDKs that must never be reported as app gates. */

    private data class BooleanFieldWrite(
        val constIndex: Int,
        val register: Int,
        val fieldName: String,
        val fieldRef: String,
        /** True for int entitlement-state fields (0 = free, 1 = premium). */
        val isInt: Boolean = false
    )

    private data class CandidateInfo(
        val classType: String,
        val dottedClass: String,
        val methodName: String,
        val returnType: String,
        val params: String,
        val signature: String,
        val paramCount: Int,
        val nameMatch: Boolean,
        val classContext: Boolean,
        val hasImplementation: Boolean,
        val body: Body,
        val evidence: List<String>,
        val billingTouch: Boolean,
        val prefTouch: Boolean,
        val dataStoreTouch: Boolean = false,
        val remoteConfigTouch: Boolean,
        val stringHit: Boolean,
        val invokesAnything: Boolean,
        val writesField: Boolean,
        val licenseTouch: Boolean,
        val cryptoTouch: Boolean,
        val coroutineTouch: Boolean,
        val suspendMethod: Boolean,
        val flowReturn: Boolean,
        val fieldWrite: BooleanFieldWrite?,
        val tamperCheck: Boolean = false,
        val installerSpoof: Boolean = false,
        val trackerInit: Boolean = false,
        val signatureHash: Boolean = false,
        val delegateGate: Boolean = false,
        val promotedGetter: Boolean = false,
        val enumStateGate: Boolean = false,
        val enumConstant: String? = null,
        val enumDeclaringClass: String? = null,
        val enumFieldName: String? = null,
        val entitlementFlag: Boolean = false,
        val featureGate: Boolean = false,
        val setterForce: Boolean = false,
        val setterIndex: Int = -1,
        val setterIsPrefs: Boolean = false,
        val setterFieldName: String? = null,
        val prefWrite: Boolean = false,
        val expiryGate: Boolean = false,
        val adShowGate: Boolean = false,
        val jsonDefaultFlip: Boolean = false,
        val featureFlagSdk: Boolean = false,
        val prefReadDefaultFlip: Boolean = false,
        val prefWrapperGate: Boolean = false,
        val flowGate: Boolean = false,
        val tierSwitchGate: Boolean = false,
        val enumSourceGate: Boolean = false,
        val mapPremiumGate: Boolean = false,
        val purchaseMapGate: Boolean = false,
        val dtoDefaultFlip: Boolean = false,
        val longExpiryGate: Boolean = false,
        val reactiveAccessor: Boolean = false,
        val reactiveFlip: Boolean = false,
        val revenueCatTouch: Boolean = false,
        val adaptyTouch: Boolean = false,
        val riskyGetter: Boolean = false,
        val branchFlip: Boolean = false,
        val branchIndex: Int = -1,
        val branchTakeTarget: Boolean = false,
        val storageBackend: String? = null,
        val sdkName: String? = null,
        val windowedGate: Boolean = false,
        val annotationGate: Boolean = false,
        val buildConfigGate: Boolean = false,
        val lazyGate: Boolean = false,
        val singleWriterGetter: Boolean = false,
        val fieldGetterShape: Boolean = false,
        val getterFieldRef: String? = null,
        val dynamicDexLoad: Boolean = false,
        val purchaseStateGate: Boolean = false,
        val responseCodeGate: Boolean = false,
        val entitlementGate: Boolean = false,
        val callerGateSignature: String? = null,
        val rootCheck: Boolean = false
    )

    // Internal (not private) so detector regressions can be unit-tested
    // directly, like detectAppRoots/isAppOwn elsewhere in this file.
    /** Recognised string-decryptor shape; keyKind: 0=body const, 1=int param, 2=string param. */
    private data class DecryptorShape(val keyKind: Int, val constKey: Int)

    /**
     * Bounded recogniser for the common obfuscator string decryptor:
     * `String name(String cipher, K key)` that xor-deobfuscates each char
     * (via StringBuilder or char[]) and returns toString()/new String.
     * Only the key source is classified; callers fold with concrete const
     * arguments and validate the printable result before trusting it.
     */
    private fun analyzeDecryptorShape(method: Method): DecryptorShape? {
        if (method.returnType.toString() != "Ljava/lang/String;") return null
        val params = method.parameterTypes.map { it.toString() }
        if (params.firstOrNull() != "Ljava/lang/String;") return null
        val impl = method.implementation ?: return null
        val instructions = try {
            impl.instructions.toList()
        } catch (_: Throwable) {
            return null
        }
        fun paramRegister(index: Int): Int? {
            if (index !in params.indices) return null
            var fromEnd = 0
            for (i in params.lastIndex downTo index) {
                fromEnd += if (params[i] == "J" || params[i] == "D") 2 else 1
            }
            return impl.registerCount - fromEnd
        }
        var hasCharAt = false
        var hasBuilder = false
        var hasNewString = false
        var hasRem = false
        var shape: DecryptorShape? = null
        for (ins in instructions) {
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference
            if (ref != null) {
                when {
                    ref.definingClass == "Ljava/lang/String;" && ref.name == "charAt" ->
                        hasCharAt = true
                    ref.definingClass == "Ljava/lang/StringBuilder;" &&
                        (ref.name == "append" || ref.name == "<init>" || ref.name == "toString") ->
                        hasBuilder = true
                    ref.definingClass == "Ljava/lang/String;" && ref.name == "<init>" ->
                        hasNewString = true
                }
            }
            when (ins.opcode) {
                Opcode.REM_INT, Opcode.REM_INT_2ADDR, Opcode.REM_INT_LIT8,
                Opcode.REM_INT_LIT16 -> hasRem = true
                Opcode.XOR_INT_LIT8, Opcode.XOR_INT_LIT16 -> {
                    val lit = (ins as? NarrowLiteralInstruction)?.narrowLiteral
                    if (lit != null) shape = DecryptorShape(0, lit)
                }
                Opcode.XOR_INT, Opcode.XOR_INT_2ADDR -> {
                    val keyReg = paramRegister(1)
                    val operands = ArrayList<Int>()
                    if (ins is ThreeRegisterInstruction) {
                        operands.add(ins.registerB)
                        operands.add(ins.registerC)
                    } else if (ins is TwoRegisterInstruction) {
                        operands.add(ins.registerA)
                        operands.add(ins.registerB)
                    }
                    if (keyReg != null && keyReg in operands) {
                        if (params.getOrNull(1) == "I") {
                            shape = DecryptorShape(1, 0)
                        } else if (params.getOrNull(1) == "Ljava/lang/String;") {
                            shape = DecryptorShape(2, 0)
                        }
                    }
                }
                else -> {}
            }
        }
        val recognized = shape ?: return null
        if (!hasCharAt) return null
        if (!hasBuilder && !hasNewString) return null
        if (recognized.keyKind == 2 && !hasRem) return null
        return recognized
    }

    internal data class Body(
        var hasConstTrue: Boolean = false,
        var hasConstFalse: Boolean = false,
        var hasReturn: Boolean = false,
        var hasNetworkCall: Boolean = false,
        var hasBranch: Boolean = false,
        var hasObfuscation: Boolean = false,
        var constLine: Int = 0,
        var constRegister: Int = -1,
        var instrCount: Int = 0,
        /** Dotted owner.name of the first boolean field read by the method. */
        var boolFieldRead: String? = null,
        /** Instruction index of a boolean-test branch whose target side is paywall-ish. */
        var branchFlipIndex: Int = -1,
        /** True when execution should always take the branch target. */
        var branchTakeTarget: Boolean = false
    )

    private data class Scored(
        val candidate: CandidateInfo,
        val callers: List<String>,
        val confidence: Int,
        val tier: Int,
        val entryReach: Int = 0,
        val entryPath: List<String>? = null,
        val fieldWriter: String? = null,
        val scoreBreakdown: List<String> = emptyList()
    )

    /** Cheap-score stage result before the call-graph walk. */
    private data class CheapScored(
        val candidate: CandidateInfo,
        val tier: Int,
        val score: Int,
        val breakdown: List<String>
    )

    suspend fun scan(
        apkFile: File,
        includeThirdParty: Boolean = false,
        onResult: (AnalysisResult) -> Unit
    ) = scanBundle(listOf(apkFile), includeThirdParty, onResult = onResult)

    /**
     * Bundle-aware scan: candidates and caller edges are pooled across
     * every APK in the bundle, so an app-owned caller in the base APK
     * invoking an SDK gate defined in a split is detected (and routed
     * for caller-side patching). A dex container that fails to load is
     * skipped without aborting the remaining APKs.
     */
    suspend fun scanBundle(
        apkFiles: List<File>,
        includeThirdParty: Boolean = false,
        onProgress: ((String) -> Unit)? = null,
        onResult: (AnalysisResult) -> Unit
    ) = withContext(Dispatchers.IO) {
        // List dex entries up front, but load each dex only while it is
        // being scanned. Keeping all 15+ dex byte buffers plus their parsed
        // classes alive at once is what exhausted memory and got the scan
        // killed on large bundles.
        val dexSources = LinkedHashMap<File, List<String>>()
        for (apkFile in apkFiles) {
            currentCoroutineContext().ensureActive()
            try {
                ZipFile(apkFile).use { zip ->
                    val dexNames = ArrayList<String>()
                    val entries = zip.entries()
                    while (entries.hasMoreElements()) {
                        val entryName = entries.nextElement().name
                        if (entryName.endsWith(".dex")) dexNames.add(entryName)
                    }
                    dexSources[apkFile] = dexNames.sortedBy { name ->
                        DEX_NUMBER.matchEntire(name.substringAfterLast('/'))
                            ?.groupValues?.get(1)?.toIntOrNull() ?: Int.MAX_VALUE
                    }
                }
            } catch (e: Exception) {
                Log.w("ApkAnalyzer", "Could not list dex entries in ${apkFile.name}; scan skipped", e)
            }
        }
        if (dexSources.isEmpty()) return@withContext
        val dexesTotal = dexSources.values.fold(0) { acc, names -> acc + names.size }

        suspend fun forEachDex(block: suspend (File, org.jf.dexlib2.iface.DexFile, String) -> Unit) {
            for ((apkFile, entryNames) in dexSources) {
                currentCoroutineContext().ensureActive()
                val zip = try {
                    ZipFile(apkFile)
                } catch (e: Exception) {
                    Log.w("ApkAnalyzer", "Could not open ${apkFile.name}; scan skipped", e)
                    continue
                }
                zip.use {
                    for (entryName in entryNames) {
                        currentCoroutineContext().ensureActive()
                        val dexFile = try {
                            val entry = zip.getEntry(entryName) ?: continue
                            // Zip-bomb guard: never decompress an entry whose
                            // declared size is past the cap.
                            if (entry.size > MAX_DEX_ENTRY_BYTES) {
                                Log.w(
                                    "ApkAnalyzer",
                                    "Dex entry $entryName in ${apkFile.name} declares ${entry.size} bytes " +
                                        "(cap $MAX_DEX_ENTRY_BYTES); skipped"
                                )
                                continue
                            }
                            // Byte-array constructor, not fromInputStream: the
                            // latter sizes its buffer from InputStream.available(),
                            // which is unreliable on zip entry streams.
                            val bytes = zip.getInputStream(entry).use { it.readBytes() }
                            org.jf.dexlib2.dexbacked.DexBackedDexFile(Opcodes.getDefault(), bytes)
                        } catch (e: Exception) {
                            Log.w("ApkAnalyzer", "Could not load dex $entryName in ${apkFile.name}; skipped", e)
                            null
                        } ?: continue
                        block(apkFile, dexFile, entryName)
                    }
                }
            }
        }

        val sourceBySignature = HashMap<String, String>()
        // Class type -> dex entry that defines it (root dexes sort first,
        // so duplicates keep the root entry). Stamped onto findings as
        // dexEntry so the patcher can rewrite embedded dex in place.
        val entryByClassType = HashMap<String, String>()

        // ---- Pre-pass: index classes, enum constants and sealed tiers ----
        val allClassTypes = ArrayList<String>()
        val classSuper = HashMap<String, String?>()
        val dispatchTypes = HashSet<String>()
        // Enum class -> (field name -> real constant name). R8 obfuscates
        // field names (I, J, K...); real names survive only as <clinit>
        // constructor string arguments, so matching uses real names while
        // patching still needs the field name.
        val enumConstants = HashMap<String, List<Pair<String, String>>>()
        // Sealed-class tiers: superclass -> (declaring subclass, INSTANCE
        // field name, tier name). E.g. MemberStatus$Patron.INSTANCE for a
        // getter returning a sealed tier type (e.g. MemberStatus$Patron).
        val sealedTierConstants =
            HashMap<String, MutableList<Triple<String, String, String>>>()
        // Annotation strings by method signature + direct supertypes, for
        // Room @Query inheritance: generated _Impl dispatchers carry no
        // annotations of their own; the @Query lives on the abstract DAO
        // method or interface declaration they override.
        val annotationBySignature = HashMap<String, MutableList<String>>()
        val superTypes = HashMap<String, List<String>>()

        onProgress?.invoke("Indexing classes…")
        forEachDex { _, dexFile, entryName ->
            for (cls: ClassDef in dexFile.classes) {
                currentCoroutineContext().ensureActive()
                val classType = cls.type
                if (classType !in entryByClassType) entryByClassType[classType] = entryName
                allClassTypes.add(classType)
                classSuper[classType] = cls.superclass
                if ((cls.accessFlags and 0x600) != 0) dispatchTypes.add(classType)
                superTypes[classType] = buildList {
                    cls.superclass?.let { add(it) }
                    addAll(cls.interfaces)
                }
                for (m in cls.methods) {
                    val strings = StringResolution.annotationStrings(m)
                    if (strings.isNotEmpty()) {
                        annotationBySignature
                            .getOrPut(signatureOf(classType, m)) { ArrayList() }
                            .addAll(strings)
                    }
                }
                if (!includeThirdParty && LIBRARY_PREFIXES.any { classType.startsWith(it) }) {
                    continue
                }
                if (cls.superclass == "Ljava/lang/Enum;") {
                    val enumFields = cls.fields
                        .filter { it.type == cls.type && (it.accessFlags and 0x19) == 0x19 }
                    if (enumFields.isNotEmpty()) {
                        // Recover real constant names: <clinit> passes each
                        // name string to the enum constructor right before
                        // sput-object-ing the constant into its field.
                        val realNames = HashMap<String, String>()
                        val clinitImpl = cls.methods
                            .firstOrNull { it.name == "<clinit>" }
                            ?.implementation
                        if (clinitImpl != null) {
                            var pending: String? = null
                            for (ins in clinitImpl.instructions) {
                                val ref = (ins as? ReferenceInstruction)?.reference ?: continue
                                when (ref) {
                                    is StringReference -> pending = ref.string
                                    is FieldReference -> {
                                        val p = pending
                                        if (p != null &&
                                            ref.definingClass == classType &&
                                            ref.type == classType
                                        ) {
                                            realNames[ref.name] = p
                                            pending = null
                                        }
                                    }
                                    else -> {}
                                }
                            }
                        }
                        enumConstants[classType] = enumFields.map { field ->
                            field.name to (realNames[field.name] ?: field.name)
                        }
                    }
                    continue
                }
                val superclass = cls.superclass ?: continue
                // Plain Kotlin `object` singletons (superclass Object) are not
                // sealed tiers: indexing them lets a premium-named singleton
                // (e.g. PremiumFeaturesProvider) hijack every erased-Object
                // getter and rewrite it to return the wrong type.
                if (superclass == "Ljava/lang/Object;") continue
                val singletons = cls.fields
                    .filter { it.type == cls.type && (it.accessFlags and 0x19) == 0x19 }
                if (singletons.isEmpty()) continue
                val tierName = classType.removePrefix("L").removeSuffix(";")
                    .substringAfterLast('$').substringAfterLast('/')
                for (field in singletons) {
                    sealedTierConstants.getOrPut(superclass) { ArrayList() }
                        .add(Triple(classType, field.name, tierName))
                }
            }
        }

        // App roots are known before the expensive code scan, so library and
        // unrelated third-party classes can be skipped entirely (unless the
        // opt-in third-party scan is enabled).
        val appRoots = detectAppRoots(apkFiles.first(), allClassTypes)
        val appOwnSet = allClassTypes.filterTo(HashSet()) { isAppOwn(it, appRoots) }
        fun includedClass(classType: String): Boolean = includeThirdParty || classType in appOwnSet

        // ---- Pass 1: evidence-bearing candidates (app-owned code only) ----
        val fieldWrites = HashMap<String, MutableList<Pair<String, String>>>()
        // Whole-program census of boolean/int field-write sites (dotted
        // "Owner.field" keys, matching Body.boolFieldRead): a tiny getter
        // returning a field with exactly one writer site is an entitlement
        // holder even when both names are obfuscated.
        val allFieldWriteCounts = HashMap<String, Int>()
        val candidates = LinkedHashMap<String, CandidateInfo>()
        var pass1Dex = 0
        forEachDex { sourceApk, dexFile, _ ->
            pass1Dex++
            onProgress?.invoke("Scanning code… (dex $pass1Dex/$dexesTotal)")
            for (cls: ClassDef in dexFile.classes) {
                currentCoroutineContext().ensureActive()
                val classType = cls.type
                if (!includedClass(classType)) continue

                val dotted = classType.replace('/', '.').removePrefix("L").removeSuffix(";")
                val simple = dotted.substringAfterLast('.')
                // Generated DataBinding implementations are never premium gates:
                // their boolean getters (hasPendingBindings, field reads) only
                // scored as candidates when a class/field name happened to
                // contain a premium token (e.g. ...SubscriptionBindingImpl).
                if (classType.contains("/databinding/") && simple.endsWith("BindingImpl")) {
                    continue
                }
                // PairIP's own classes are owned by PairIpDisabler (dedicated
                // PAIRIP findings with neutralization). Generic detection
                // only duplicates them as confusing manual findings under
                // OBFUSCATED / PREMIUM CHECK / ENCRYPTED CONFIG.
                if (classType.startsWith("Lcom/pairip/")) {
                    continue
                }
                val obfuscatedClass = isObfuscatedClass(classType)
                // Obfuscated classes (single-letter names) in premium-named
                // packages (store/billing, compose/subscribe, ...) still
                // carry gate context from their package segments.
                val packageContext = hasPremiumPackageContext(dotted)
                val namedContext = !isUiLikeClass(simple) &&
                    ((classHasContext(simple) && !obfuscatedClass) || packageContext)
                val riskyCompanionField = cls.fields.any { field ->
                    val t = field.type
                    (t.startsWith("L") || t.startsWith("[") || t == "J") &&
                        RISKY_COMPANION_FIELD.containsMatchIn(field.name)
                }
                // Pooled class-level evidence (premium strings / billing SDK
                // touches / entitlement-model getter shape anywhere in the
                // class). Only needed when the class has no name/package
                // context, e.g. a fully obfuscated VIP repository holding its
                // keys in other methods. Lazily computed to avoid a second
                // instruction scan otherwise. Evidence counts as context for
                // structural/medium candidacy of this class's getters.
                // Materialize the method list once per class: DexBacked
                // class data is reparsed on every getMethods() call.
                val methods = cls.methods.toList()
                val evidenceOutcome: Pair<Boolean, Map<Int, List<Instruction>>> =
                    if (namedContext ||
                        isUiLikeClass(simple) ||
                        LIBRARY_PREFIXES.any { classType.startsWith(it) }
                    ) {
                        // Library/UI classes dominate huge APKs; scanning their
                        // instructions for evidence is pure overhead (third-party
                        // candidates are manual-only anyway).
                        false to emptyMap()
                    } else {
                        classPremiumEvidence(cls, methods)
                    }
                val classPremiumEvidence = evidenceOutcome.first
                val instructionCache = evidenceOutcome.second
                val classContext = namedContext || classPremiumEvidence
                // Business-logic "Service" classes (PremiumService, BillingService)
                // are UI-marker matches by name, which forces classContext off.
                // Their premium package segment still carries context, and the
                // reactive/Flow detectors below should be allowed to use it.
                val effectiveContext = classContext || packageContext

                val decryptorShapes = HashMap<String, DecryptorShape?>()
                for ((methodIndex, method) in methods.withIndex()) {
                    val methodName = method.name
                    if (methodName.startsWith("access$")) continue

                    val returnTypeName = method.returnType.toString()
                    val isBoolRet = isBooleanReturn(returnTypeName)
                    val strong = strongNameMatch(methodName, returnTypeName)
                    val rootNameHit = isBoolRet && ROOT_METHOD_NAME.containsMatchIn(methodName)
                    val paramTypes = method.parameterTypes
                    val paramCount = paramTypes.size
                    val firstParam = if (paramCount > 0) paramTypes[0].toString() else ""
                    val couldFeatureFlagSdk =
                        isBoolRet && firstParam == "Ljava/lang/String;"

                    val impl = method.implementation
                    val instructions: List<Instruction> =
                        instructionCache[methodIndex]
                            ?: try {
                                impl?.instructions?.toList().orEmpty()
                            } catch (_: Exception) {
                                emptyList()
                            }

                    for (ins in instructions) {
                        val op = ins.opcode
                        if (op == Opcode.IPUT_BOOLEAN || op == Opcode.SPUT_BOOLEAN ||
                            op == Opcode.IPUT || op == Opcode.SPUT
                        ) {
                            val ref = (ins as? ReferenceInstruction)?.reference
                                as? FieldReference ?: continue
                            val owner = ref.definingClass.removePrefix("L")
                                .removeSuffix(";").replace('/', '.')
                            val key = "$owner.${ref.name}"
                            allFieldWriteCounts[key] =
                                (allFieldWriteCounts[key] ?: 0) + 1
                        }
                    }

                    var dynamicDexLoad = false
                    var purchaseStateGate = false
                    var responseCodeGate = false
                    var entitlementGate = false
                    var callerGateSignature: String? = null
                    var rootStringHit = false
                    var emulatorFieldHit = false
                    var billingTouch = false
                    var revenueCatTouch = false
                    var adaptyTouch = false
                    var prefTouch = false
                    var dataStoreTouch = false
                    var remoteConfigTouch = false
                    var invokesAnything = false
                    var writesField = false
                    var stringHit = false
                    var licenseTouch = false
                    var cryptoTouch = false
                    var coroutineTouch = false
                    var packageInfoCall = false
                    var checkSignaturesCall = false
                    var signatureClassRef = false
                    var signatureFieldRef = false
                    var signatureFlagRef = false
                    var signatureLiteralHit = false
                    var installerCall = false
                    var trackerCall = false
                    var digestGetInstanceCall = false
                    var base64EncodeCall = false
                    var delegateStrongCall = false
                    var setContainsCall = false
                    var foreignCall = false
                    var hasBoolOrIntPut = false
                    var hasPrefPutBoolean = false
                    var hasPrefGetBoolean = false
                    var hasJsonOptCall = false
                    var hasReactiveGetter = false
                    var hasReactiveSite = false
                    var hasOrdinalSwitch = false
                    var hasFeatureFlagCall = false
                    var storageBackend: String? = null
                    var sdkName: String? = null
                    var hasStorageReadCall = false
                    var hasStorageWriteCall = false
                    var lastConstString: String? = null
                    val evidence = ArrayList<String>()

                    for (instr in instructions) {
                        // Opcode.name already carries the lowercase smali
                        // spelling ("invoke-virtual", "iput-boolean", ...);
                        // no per-instruction string allocation is needed.
                        val opcode = instr.opcode
                        val op = opcode.name
                        if (op.startsWith("iput") || op.startsWith("sput")) writesField = true
                        if (op.startsWith("packed-switch") || op.startsWith("sparse-switch")) {
                            hasOrdinalSwitch = true
                        }
                        if (opcode == Opcode.IPUT_BOOLEAN || opcode == Opcode.SPUT_BOOLEAN ||
                            opcode == Opcode.IPUT || opcode == Opcode.SPUT
                        ) {
                            hasBoolOrIntPut = true
                        }
                        if (instr !is ReferenceInstruction) continue

                        when (val ref = instr.reference) {
                            is StringReference -> {
                                val s = ref.string
                                if (SIGNATURE_LITERAL.containsMatchIn(s)) {
                                    signatureLiteralHit = true
                                    if (evidence.size < 6) {
                                        evidence.add("literal \"${s.take(48)}\"")
                                    }
                                }
                                if (isPremiumString(s)) {
                                    stringHit = true
                                    if (evidence.size < 6) {
                                        evidence.add("string \"${s.take(60)}\"")
                                    }
                                } else {
                                    // Deobfuscation-lite: Base64-encoded and
                                    // split-concatenated premium strings
                                    // ("aXNfcHJlbWl1bQ==", "is_" + "premium").
                                    val decoded = StringResolution.decodeBase64TextOrNull(s)
                                    val joined = lastConstString?.let { it + s }
                                        ?.takeIf { it.length <= 120 }
                                    val deobfuscated = listOfNotNull(decoded, joined)
                                        .firstOrNull { isPremiumString(it) }
                                    if (deobfuscated != null) {
                                        stringHit = true
                                        if (evidence.size < 6) {
                                            evidence.add(
                                                "deobfuscated string \"${deobfuscated.take(60)}\""
                                            )
                                        }
                                    }
                                }
                                if (s.length < 200 &&
                                    ROOT_INDICATOR_STRINGS.any { s.contains(it, ignoreCase = true) }
                                ) {
                                    rootStringHit = true
                                }
                                lastConstString = s
                            }
                            is MethodReference -> {
                                val dc = ref.definingClass
                                val refName = ref.name
                                val refRet = ref.returnType.toString()
                                val isInvoke = op.startsWith("invoke")
                                if (isInvoke) invokesAnything = true
                                if (isInvoke) {
                                    if (isBooleanReturn(refRet) &&
                                        (strongNameMatch(refName, refRet) ||
                                            dc.contains("/billing/", ignoreCase = true))
                                    ) {
                                        delegateStrongCall = true
                                        if (evidence.size < 6) {
                                            evidence.add(
                                                "delegates to " +
                                                    dc.substringAfterLast('/').removeSuffix(";") +
                                                    "." + refName
                                            )
                                        }
                                    }
                                    if (TRACKER_PREFIXES.any { dc.startsWith(it) }) {
                                        trackerCall = true
                                        if (evidence.size < 6) {
                                            evidence.add(
                                                "tracker ${dc.substringAfterLast('/').removeSuffix(";")}.$refName"
                                            )
                                        }
                                    } else if (!dc.startsWith("Ljava/") &&
                                        !dc.startsWith("Landroid/") &&
                                        !dc.startsWith("Lkotlin/")
                                    ) {
                                        foreignCall = true
                                    }
                                    if (dc == "Ldalvik/system/DexClassLoader;" ||
                                        dc == "Ldalvik/system/PathClassLoader;" ||
                                        dc == "Ldalvik/system/InMemoryDexClassLoader;" ||
                                        dc == "Ldalvik/system/DexFile;"
                                    ) {
                                        dynamicDexLoad = true
                                        if (evidence.size < 6) {
                                            evidence.add(
                                                "loads dex dynamically (" +
                                                    dc.substringAfterLast('/').removeSuffix(";") +
                                                    "." + refName + ")"
                                            )
                                        }
                                    }
                                    if (dc == "Lcom/android/billingclient/api/Purchase;" &&
                                        refName == "getPurchaseState"
                                    ) {
                                        purchaseStateGate = true
                                        if (callerGateSignature == null) {
                                            callerGateSignature =
                                                "$dc->$refName(${ref.parameterTypes.joinToString("")})${ref.returnType}"
                                        }
                                    }
                                    if (dc == "Lcom/android/billingclient/api/BillingResult;" &&
                                        refName == "getResponseCode"
                                    ) {
                                        responseCodeGate = true
                                        if (callerGateSignature == null) {
                                            callerGateSignature =
                                                "$dc->$refName(${ref.parameterTypes.joinToString("")})${ref.returnType}"
                                        }
                                    }
                                    if (refName == "isActive" &&
                                        (dc.contains("EntitlementInfo") ||
                                            dc.contains("AccessLevel") ||
                                            dc.startsWith("Lcom/revenuecat/") ||
                                            dc.contains("/adapty/", ignoreCase = true))
                                    ) {
                                        entitlementGate = true
                                        if (callerGateSignature == null) {
                                            callerGateSignature =
                                                "$dc->$refName(${ref.parameterTypes.joinToString("")})${ref.returnType}"
                                        }
                                    }
                                    // Same-class string decryptor folding: when a
                                    // recognised decryptor is called with const
                                    // arguments, fold the xor and keep the result
                                    // only if it is printable and premium-looking.
                                    val decryptorShape = decryptorShapes.getOrPut(
                                        "$dc->$refName(${ref.parameterTypes.joinToString("")})${ref.returnType}"
                                    ) {
                                        val sibling = methods.firstOrNull { candidate ->
                                            candidate.name == refName &&
                                                candidate.returnType.toString() == ref.returnType.toString() &&
                                                candidate.parameterTypes.map { it.toString() } ==
                                                    ref.parameterTypes.map { it.toString() } &&
                                                candidate !== method
                                        }
                                        if (sibling != null) analyzeDecryptorShape(sibling) else null
                                    }
                                    if (decryptorShape != null) {
                                        val regs = invokeArgRegisters(instr).orEmpty()
                                        val cipher = regs.getOrNull(0)?.let {
                                            StringResolution.resolvedStringBefore(
                                                instructions, instructions.indexOf(instr), it, 0
                                            )
                                        }
                                        if (cipher != null && cipher.length in 2..256) {
                                            val folded = when (decryptorShape.keyKind) {
                                                0 -> cipher.map {
                                                    (it.code xor decryptorShape.constKey).toChar()
                                                }.joinToString("")
                                                1 -> regs.getOrNull(1)?.let { keyReg ->
                                                    StringResolution.intConstBefore(
                                                        instructions, instructions.indexOf(instr), keyReg
                                                    )
                                                }?.let { k ->
                                                    cipher.map { (it.code xor k).toChar() }.joinToString("")
                                                }
                                                else -> regs.getOrNull(1)?.let { keyReg ->
                                                    StringResolution.resolvedStringBefore(
                                                        instructions, instructions.indexOf(instr), keyReg, 0
                                                    )
                                                }?.takeIf { it.isNotEmpty() }?.let { k ->
                                                    cipher.mapIndexed { idx, ch ->
                                                        (ch.code xor k[idx % k.length].code).toChar()
                                                    }.joinToString("")
                                                }
                                            }
                                            if (folded != null && folded != cipher &&
                                                folded.all { it.code in 32..126 || it == '\t' } &&
                                                isPremiumString(folded)
                                            ) {
                                                stringHit = true
                                                if (evidence.size < 6) {
                                                    evidence.add(
                                                        "deobfuscated string \"${folded.take(48)}\" (decryptor $refName)"
                                                    )
                                                }
                                            }
                                        }
                                    }
                                }
                                if (dc == "Landroid/content/pm/PackageManager;" &&
                                    (refName == "getPackageInfo" ||
                                        refName == "getPackageArchiveInfo" ||
                                        refName == "checkSignatures")
                                ) {
                                    if (refName == "checkSignatures") {
                                        checkSignaturesCall = true
                                    } else {
                                        packageInfoCall = true
                                    }
                                    if (evidence.size < 6) evidence.add("PackageManager.$refName")
                                }
                                if (dc == "Landroid/content/pm/Signature;") {
                                    signatureClassRef = true
                                    if (evidence.size < 6) evidence.add("Signature.$refName")
                                }
                                if (dc == "Landroid/content/pm/PackageManager;" &&
                                    (refName == "getInstallerPackageName" ||
                                        refName == "getInstallSourceInfo")
                                ) {
                                    installerCall = true
                                    if (evidence.size < 6) evidence.add("PackageManager.$refName")
                                }
                                if (dc == "Landroid/content/pm/InstallSourceInfo;" &&
                                    refName in INSTALL_SOURCE_INFO_GETTERS
                                ) {
                                    installerCall = true
                                    if (evidence.size < 6) evidence.add("InstallSourceInfo.$refName")
                                }
                                if (dc.startsWith("Lcom/android/billingclient/")) {
                                    billingTouch = true
                                    if (evidence.size < 6) evidence.add("billing $refName")
                                    if ((refName == "queryPurchasesAsync" || refName == "queryProductDetailsAsync") &&
                                        evidence.size < 6
                                    ) {
                                        evidence.add("billing v6+ async API $refName")
                                    }
                                    // Play Billing Library 7/8: purchases are
                                    // gated on BillingResult response codes and
                                    // acknowledgePurchase acknowledgements.
                                    if ((refName == "acknowledgePurchase" ||
                                            refName == "getResponseCode" ||
                                            refName == "getPurchaseState" ||
                                            refName == "isAcknowledged") && evidence.size < 6
                                    ) {
                                        evidence.add("Play Billing v7+ response/ack path $refName")
                                    }
                                }
                                if (dc.startsWith("Lcom/revenuecat/purchases")) {
                                    revenueCatTouch = true
                                    if (sdkName == null) sdkName = "RevenueCat"
                                    if (evidence.size < 6) evidence.add("RevenueCat $refName")
                                }
                                if (dc.startsWith("Lcom/adapty/")) {
                                    adaptyTouch = true
                                    if (sdkName == null) sdkName = "Adapty"
                                    if (evidence.size < 6) evidence.add("Adapty $refName")
                                }
                                val paywallSdkLabel = when {
                                    dc.startsWith("Lcom/superwall/") -> "Superwall"
                                    dc.startsWith("Lcom/qonversion/") -> "Qonversion"
                                    dc.startsWith("Lcom/purchasely/") -> "Purchasely"
                                    dc.startsWith("Lcom/stripe/") -> "Stripe"
                                    dc.startsWith("Lcom/braintreepayments/") -> "Braintree"
                                    dc.startsWith("Lcom/paddle/") -> "Paddle"
                                    dc.startsWith("Lcom/glassfy/") -> "Glassfy"
                                    dc.startsWith("Lcom/apphud/") -> "Apphud"
                                    dc.startsWith("Lru/rustore/") -> "RuStore"
                                    dc.startsWith("Lcom/onestore/") -> "OneStore"
                                    dc.startsWith("Lcom/nami") -> "Nami"
                                    dc.startsWith("Lcom/unity/purchasing/") ||
                                        dc.startsWith("Lcom/unity/services/purchasing/") -> "Unity IAP"
                                    dc.startsWith("Lcom/huawei/hms/iap/") ||
                                        dc.startsWith("Lcom/huawei/hms/purchasing/") -> "Huawei IAP"
                                    dc.startsWith("Lcom/amazon/device/iap/") ||
                                        dc.startsWith("Lcom/amazon/iap/") -> "Amazon IAP"
                                    dc.startsWith("Lcom/samsung/android/iap/") ||
                                        dc.startsWith("Lcom/samsung/android/purchasing/") ->
                                        "Samsung IAP"
                                    else -> null
                                }
                                if (paywallSdkLabel != null) {
                                    billingTouch = true
                                    if (sdkName == null) sdkName = paywallSdkLabel
                                    if (evidence.size < 6) evidence.add("$paywallSdkLabel $refName")
                                }
                                // Additional local storage backends beyond
                                // SharedPreferences/DataStore: MMKV, Hawk,
                                // Paper, SQLite/Cursor, Realm and encrypted
                                // preferences. All are local stored-value
                                // sources, so they set prefTouch like prefs.
                                val storageLabel = when {
                                    dc.startsWith("Lcom/tencent/mmkv/") -> "MMKV"
                                    dc.startsWith("Lcom/orhanobut/hawk/") -> "Hawk"
                                    dc.startsWith("Lio/paperdb/") -> "Paper"
                                    dc.startsWith("Landroid/database/sqlite/") ||
                                        dc == "Landroid/database/Cursor;" -> "SQLite"
                                    dc.startsWith("Lio/realm/") -> "Realm"
                                    dc.contains("EncryptedSharedPreferences") ->
                                        "EncryptedSharedPreferences"
                                    else -> null
                                }
                                if (storageLabel != null) {
                                    prefTouch = true
                                    if (storageBackend == null) storageBackend = storageLabel
                                    if (evidence.size < 6) {
                                        evidence.add("$storageLabel $refName")
                                    }
                                    when (storageLabel) {
                                        "MMKV" -> {
                                            if (refName == "decodeBool") hasStorageReadCall = true
                                            if (refName == "encode") hasStorageWriteCall = true
                                        }
                                        "Hawk" -> {
                                            if (refName == "get") hasStorageReadCall = true
                                            if (refName == "put") hasStorageWriteCall = true
                                        }
                                        "Paper" -> {
                                            if (refName == "read") hasStorageReadCall = true
                                            if (refName == "write") hasStorageWriteCall = true
                                        }
                                        "EncryptedSharedPreferences" -> {
                                            if (refName == "getBoolean") hasStorageReadCall = true
                                        }
                                    }
                                }
                                if (dc == "Landroid/content/SharedPreferences;" && refName == "getBoolean") {
                                    prefTouch = true
                                    hasPrefGetBoolean = true
                                    if (storageBackend == null) {
                                        storageBackend = "SharedPreferences"
                                    }
                                    if (evidence.size < 6) evidence.add("prefs getBoolean")
                                }
                                if (dc == "Landroid/content/SharedPreferences\$Editor;" &&
                                    refName == "putBoolean"
                                ) {
                                    hasPrefPutBoolean = true
                                }
                                if (dc == "Lorg/json/JSONObject;" &&
                                    (refName == "optBoolean" || refName == "optInt")
                                ) {
                                    hasJsonOptCall = true
                                }
                                if (refName == "getValue" || refName == "booleanValue" ||
                                    (refName == "get" &&
                                        (dc == "Ljava/util/concurrent/atomic/AtomicBoolean;" ||
                                            dc.startsWith("Ljava/util/concurrent/atomic/AtomicReference;")))
                                ) {
                                    hasReactiveGetter = true
                                }
                                if (refName == "setValue" || refName == "postValue" ||
                                    refName == "onNext" ||
                                    // Compose mutableStateOf(false) factory:
                                    // the holder is created here, so the
                                    // reactive-flip detector must see it.
                                    (refName == "mutableStateOf" &&
                                        dc.contains("compose/runtime")) ||
                                    (refName == "<init>" && dc.contains("StateFlow")) ||
                                    ((refName == "<init>" || refName == "set" || refName == "lazySet") &&
                                        (dc == "Ljava/util/concurrent/atomic/AtomicBoolean;" ||
                                            dc.startsWith("Ljava/util/concurrent/atomic/AtomicReference;")) &&
                                        ref.returnType.toString() == "V")
                                ) {
                                    hasReactiveSite = true
                                }
                                if (couldFeatureFlagSdk && refName in FEATURE_FLAG_METHODS &&
                                    FEATURE_FLAG_SDK.any { dc.startsWith(it) }
                                ) {
                                    hasFeatureFlagCall = true
                                }
                                if (dc.startsWith("Landroidx/datastore/") ||
                                    refName.contains("booleanPreferencesKey") ||
                                    dc.contains("DataStore")
                                ) {
                                    dataStoreTouch = true
                                    if (storageBackend == null) storageBackend = "DataStore"
                                    if (evidence.size < 6) evidence.add("DataStore $refName")
                                    if (dc.contains("MutablePreferences") &&
                                        (refName == "set" || refName == "put")
                                    ) {
                                        hasStorageWriteCall = true
                                    }
                                }
                                if (dc.startsWith("Lcom/google/firebase/remoteconfig/") && refName == "getBoolean") {
                                    remoteConfigTouch = true
                                    if (evidence.size < 6) evidence.add("remote config getBoolean")
                                }
                                if (dc.startsWith("Lcom/android/vending/licensing/") ||
                                    dc.startsWith("Lcom/google/android/vending/licensing/")
                                ) {
                                    licenseTouch = true
                                    if (evidence.size < 6) evidence.add("license SDK $refName")
                                }
                                if (dc.startsWith("Ljavax/crypto/") ||
                                    dc.startsWith("Landroidx/security/crypto/") ||
                                    dc == "Ljava/security/MessageDigest;" ||
                                    dc == "Ljava/security/Signature;"
                                ) {
                                    cryptoTouch = true
                                    if (evidence.size < 6) evidence.add("crypto $refName")
                                }
                                if (dc == "Ljava/security/MessageDigest;" &&
                                    refName == "getInstance"
                                ) {
                                    digestGetInstanceCall = true
                                }
                                if (dc == "Landroid/util/Base64;" &&
                                    refName == "encodeToString"
                                ) {
                                    base64EncodeCall = true
                                }
                                if (dc == "Ljava/lang/Enum;" && refName == "ordinal") {
                                    hasOrdinalSwitch = true
                                }
                                if ((dc == "Ljava/util/Set;" && refName == "contains") ||
                                    (dc == "Ljava/util/List;" && refName == "contains") ||
                                    (dc == "Ljava/util/Collection;" && refName == "contains") ||
                                    (dc == "Ljava/util/Map;" && refName == "containsKey")
                                ) {
                                    setContainsCall = true
                                }
                                if (dc.startsWith("Lkotlinx/coroutines/") ||
                                    dc == "Lkotlin/coroutines/Continuation;"
                                ) {
                                    coroutineTouch = true
                                    if (evidence.size < 6) evidence.add("coroutines $refName")
                                }
                            }
                            is FieldReference -> {
                                val fdc = ref.definingClass
                                val fname = ref.name
                                if (fdc == "Landroid/content/pm/PackageInfo;" &&
                                    fname == "installerPackageName"
                                ) {
                                    installerCall = true
                                    if (evidence.size < 6) evidence.add("PackageInfo.installerPackageName")
                                }
                                if (fdc == "Landroid/content/pm/PackageInfo;" &&
                                    (fname == "signatures" || fname == "signingInfo")
                                ) {
                                    signatureFieldRef = true
                                    if (evidence.size < 6) evidence.add("PackageInfo.$fname")
                                }
                                if (fdc == "Landroid/os/Build;" &&
                                    fname in EMULATOR_BUILD_FIELDS
                                ) {
                                    emulatorFieldHit = true
                                }
                                if (fdc == "Landroid/content/pm/PackageManager;" &&
                                    (fname == "GET_SIGNATURES" || fname == "GET_SIGNING_CERTIFICATES")
                                ) {
                                    signatureFlagRef = true
                                    if (evidence.size < 6) evidence.add("PackageManager.$fname")
                                }
                            }
                            else -> {}
                        }
                    }

                    // Windowed detection: a premium-looking key/load within
                    // ±12 instructions of a storage/SDK/billing/strong call
                    // attributes evidence locally instead of relying on a
                    // premium string somewhere in a large method body.
                    var windowedGate = false
                    if (instructions.size >= 8) {
                        for ((wIndex, wIns) in instructions.withIndex()) {
                            val wRef = (wIns as? ReferenceInstruction)?.reference
                                as? MethodReference ?: continue
                            if (!wIns.opcode.name.startsWith("invoke")) continue
                            val wdc = wRef.definingClass
                            val interesting = wdc.startsWith("Landroid/content/SharedPreferences") ||
                                wdc.startsWith("Landroidx/datastore/") ||
                                wdc.startsWith("Lcom/tencent/mmkv/") ||
                                wdc.startsWith("Lcom/orhanobut/hawk/") ||
                                wdc.startsWith("Lio/paperdb/") ||
                                wdc.startsWith("Landroid/database/") ||
                                wdc.startsWith("Lio/realm/") ||
                                wdc.contains("EncryptedSharedPreferences") ||
                                wdc.startsWith("Lcom/revenuecat/") ||
                                wdc.startsWith("Lcom/adapty/") ||
                                wdc.startsWith("Lcom/stripe/") ||
                                wdc.startsWith("Lcom/braintreepayments/") ||
                                wdc.startsWith("Lcom/paddle/") ||
                                wdc.startsWith("Lcom/glassfy/") ||
                                wdc.startsWith("Lcom/apphud/") ||
                                wdc.startsWith("Lru/rustore/") ||
                                wdc.startsWith("Lcom/onestore/") ||
                                wdc.startsWith("Lcom/superwall/") ||
                                wdc.startsWith("Lcom/qonversion/") ||
                                wdc.startsWith("Lcom/purchasely/") ||
                                wdc.startsWith("Lcom/unity/") ||
                                wdc.startsWith("Lcom/huawei/hms/iap/") ||
                                wdc.startsWith("Lcom/amazon/") ||
                                (isBooleanReturn(wRef.returnType.toString()) &&
                                    strongNameMatch(wRef.name, wRef.returnType.toString()))
                            if (!interesting) continue
                            val hits = StringResolution.windowPremiumStrings(instructions, wIndex, 12)
                                .filter { isPremiumString(it) || PREMIUM_FIELD.containsMatchIn(it) }
                            if (hits.isNotEmpty()) {
                                windowedGate = true
                                if (evidence.size < 6) {
                                    evidence.add(
                                        "premium key/prefix \"${hits.first().take(48)}\" beside " +
                                            "${wRef.name} (windowed ±12)"
                                    )
                                }
                                break
                            }
                        }
                    }

                    val suspendMethod = paramTypes.any {
                        it.toString() == "Lkotlin/coroutines/Continuation;"
                    }
                    val flowReturn = returnTypeName.startsWith("Lkotlinx/coroutines/flow/") &&
                        returnTypeName.endsWith("Flow;")
                    if (suspendMethod || flowReturn) {
                        coroutineTouch = true
                        if (evidence.size < 6) {
                            evidence.add(
                                when {
                                    flowReturn -> "returns $returnTypeName"
                                    else -> "suspend method"
                                }
                            )
                        }
                    }
                    var fieldWrite =
                        if (hasBoolOrIntPut) detectBooleanFieldWrite(instructions) else null
                    // BuildConfig static premium flags: AGP generates a
                    // *BuildConfig class whose <clinit> initializes every
                    // flag field; a premium-named boolean initialized to
                    // false is a gate even though <clinit> itself is shared
                    // by all fields (register reuse defeats the generic
                    // single-use guard in detectBooleanFieldWrite).
                    val buildConfigWrite =
                        if (classType.endsWith("/BuildConfig;") && methodName == "<clinit>") {
                            detectBuildConfigFieldWrite(instructions, classType)
                        } else {
                            null
                        }
                    if (buildConfigWrite != null && fieldWrite == null) {
                        fieldWrite = buildConfigWrite
                    }
                    val buildConfigGate = buildConfigWrite != null
                    if (buildConfigGate && evidence.size < 6) {
                        evidence.add(
                            "BuildConfig premium field `${buildConfigWrite!!.fieldName}` initialized false"
                        )
                    }
                    // SharedPreferences write of a literal false under a
                    // premium-looking key: flipping that write survives even
                    // when the reading gate lives in another class.
                    val prefWriteInfo =
                        if (hasPrefPutBoolean || hasStorageWriteCall) {
                            detectPrefWrite(instructions)
                        } else {
                            null
                        }
                    val prefWrite = prefWriteInfo != null
                    if (prefWrite && fieldWrite == null) {
                        fieldWrite = prefWriteInfo
                    }
                    // Boolean setter storing its parameter into a premium
                    // field (or prefs): forcing the stored value to true
                    // survives refreshes that call the setter with false.
                    val setterEligible = impl != null &&
                        (returnTypeName == "V" || returnTypeName == classType) &&
                        paramCount > 0 && (hasBoolOrIntPut || hasPrefPutBoolean || hasStorageWriteCall)
                    val setterInfo = if (setterEligible) {
                        detectSetterForce(method, classType, effectiveContext, instructions, impl)
                    } else {
                        null
                    }
                    val setterForce = setterInfo != null
                    if (setterForce && fieldWrite == null) {
                        fieldWrite = BooleanFieldWrite(
                            constIndex = setterInfo.index,
                            register = setterInfo.paramRegister,
                            fieldName = setterInfo.name,
                            fieldRef = setterInfo.fieldRef
                        )
                    }
                    var methodSignature: String? = null
                    if (fieldWrite != null) {
                        val sig = signatureOf(classType, method)
                        methodSignature = sig
                        fieldWrites.getOrPut(fieldWrite.fieldRef) { ArrayList() }
                            .add(classType to sig)
                        writesField = true
                        if (evidence.size < 6) {
                            evidence.add("writes ${fieldWrite.fieldRef} = false")
                        }
                    }

                    // Negative expiry gate: isExpired/isTrialExpired/hasExpired -> force the
                    // NOT-expired side (false), so the feature stays unlocked past the stored date.
                    // Real-world shapes take a Context (install-age checks such as
                    // AdsControl.isExpired(Context)), so allow that single
                    // parameter alongside the zero-arg form.
                    val expiryGate = isBoolRet &&
                        (paramCount == 0 ||
                            (paramCount == 1 && firstParam == "Landroid/content/Context;")) &&
                        NEGATIVE_EXPIRY_NAME.containsMatchIn(methodName)
                    if (expiryGate && evidence.size < 6) {
                        evidence.add("negative expiry gate $methodName")
                    }

                    // Ad-visibility gate: showAds/shouldShowAds/getShowAds ->
                    // force false (no ads), the opposite side from premium gates.
                    val adShowGate = impl != null &&
                        isBoolRet &&
                        AD_SHOW_NAME.containsMatchIn(methodName) &&
                        methodName !in LIFECYCLE_NAMES
                    if (adShowGate && evidence.size < 6) {
                        evidence.add("ad-visibility gate $methodName")
                    }

                    // JSONObject.optBoolean/optInt default flip on a premium key.
                    val jsonDefaultKey =
                        if (hasJsonOptCall) detectJsonDefaultFlip(instructions) else null
                    val jsonDefaultFlip = jsonDefaultKey != null
                    if (jsonDefaultFlip && evidence.size < 6) {
                        evidence.add("JSON default flip on key `$jsonDefaultKey`")
                    }

                    // Storage read default flip on a premium key:
                    // SharedPreferences/EncryptedSharedPreferences
                    // getBoolean(key, false), MMKV decodeBool(key, false),
                    // Hawk.get(key, false), Paper.read(key, false).
                    val prefReadKey =
                        if (hasPrefGetBoolean || hasStorageReadCall) {
                            detectPrefReadDefaultFlip(instructions)
                        } else {
                            null
                        }
                    val prefReadDefaultFlip = prefReadKey != null
                    if (prefReadDefaultFlip && evidence.size < 6) {
                        evidence.add("storage read default flip on key `$prefReadKey`")
                    }

                    // Pure boolean getter delegating to a prefs boolean loader
                    // under a premium key (isAppPurchased(Context) ->
                    // loadSavedPreferencesBoolean(ctx, "APP_PURCHASED_STATUS")).
                    // The direct-getBoolean shapes above miss this wrapper form;
                    // the method itself is the gate, so forcing its result is
                    // both the unlock and immune to later billing/server syncs
                    // that rewrite the stored preference.
                    val prefWrapperKey =
                        if (isBoolRet && instructions.size in 1..24 &&
                            instructions.any { it.opcode.name.startsWith("invoke") }
                        ) {
                            detectPrefWrapperGate(instructions)
                        } else {
                            null
                        }
                    val prefWrapperGate = prefWrapperKey != null && !writesField
                    if (prefWrapperGate) {
                        prefTouch = true
                        if (evidence.size < 6) {
                            evidence.add("loads premium pref `$prefWrapperKey` via a boolean prefs wrapper")
                        }
                    }

                    // Long-returning expiry getter (getExpiryTime() -> far-future).
                    // Duration getters are excluded: they return a span, not a
                    // timestamp (getExpirationPeriodInseconds, calculateExpirationLeftMs,
                    // calculateExpirationMs). Forcing 2099 into a remaining-time
                    // getter corrupts downstream expiry scheduling.
                    val longExpiryGate = impl != null && returnTypeName == "J" &&
                        paramCount == 0 && LONG_EXPIRY_NAME.containsMatchIn(methodName) &&
                        !DURATION_GETTER_NAME.containsMatchIn(methodName) &&
                        !methodName.endsWith("Ms")
                    if (longExpiryGate && evidence.size < 6) {
                        evidence.add("long expiry getter $methodName")
                    }

                    // Boolean accessor delegating to a reactive value holder.
                    val reactiveAccessor = if (isBoolRet && hasReactiveGetter) {
                        ReactiveDetectors.detectReactiveBooleanAccessor(
                            method, instructions, strong, effectiveContext, classPremiumEvidence
                        )
                    } else {
                        false
                    }
                    if (reactiveAccessor && evidence.size < 6) {
                        evidence.add("reactive value accessor $methodName")
                    }

                    // Reactive premium holder initialized/set to false.
                    val reactiveFlip = if (hasReactiveSite) {
                        ReactiveDetectors.detectReactiveFlip(instructions, classContext, stringHit)
                    } else {
                        false
                    }
                    if (reactiveFlip && evidence.size < 6) {
                        evidence.add("reactive premium holder forced false")
                    }

                    // Kotlin `by lazy` delegate boolean getter: the getter
                    // body is just Lazy.getValue on the delegate field; the
                    // premium logic lives in the initializer lambda. Forcing
                    // the getter (generic strategies) bypasses the delegate.
                    val lazyGate = isBoolRet && impl != null &&
                        (strong || effectiveContext) &&
                        instructions.any { ins ->
                            val ref = (ins as? ReferenceInstruction)?.reference
                                as? MethodReference
                            ref != null && ref.name == "getValue" &&
                                ref.definingClass.contains("Lazy")
                        }
                    if (lazyGate && evidence.size < 6) {
                        evidence.add("Kotlin by-lazy delegate gate")
                    }

                    // Single-expression field getter shape: a <=6-insn,
                    // invoke-free boolean getter returning a field read.
                    // Whether that field has exactly one writer site is
                    // decided after pass 1 (singleWriterGetter).
                    val getterFieldRef: String? =
                        if (isBoolRet && paramCount == 0 &&
                            instructions.size in 1..6 &&
                            instructions.none { it.opcode.name.startsWith("invoke") } &&
                            instructions.lastOrNull()?.opcode == Opcode.RETURN
                        ) {
                            instructions.firstOrNull {
                                it.opcode == Opcode.IGET_BOOLEAN ||
                                    it.opcode == Opcode.SGET_BOOLEAN
                            }?.let { ins ->
                                val ref = (ins as? ReferenceInstruction)?.reference
                                    as? FieldReference
                                ref?.let {
                                    val owner = it.definingClass.removePrefix("L")
                                        .removeSuffix(";").replace('/', '.')
                                    "$owner.${it.name}"
                                }
                            }
                        } else {
                            null
                        }
                    val fieldGetterShape = getterFieldRef != null
                    val fieldGetterCandidate = fieldGetterShape &&
                        (strong ||
                            PREMIUM_FIELD.containsMatchIn(
                                getterFieldRef!!.substringAfterLast('.')
                            ))
                    if (fieldGetterCandidate && evidence.size < 6) {
                        evidence.add("returns entitlement field ${getterFieldRef}")
                    }

                    // Annotation-carried premium signals: Room @Query SQL,
                    // Retrofit paths, and @JavascriptInterface bridges
                    // whose premium meaning lives in annotations rather
                    // than in the method body instructions.
                    val annotationHit = if (impl != null &&
                        (isBoolRet || returnTypeName == "Ljava/lang/Object;" ||
                            flowReturn ||
                            returnTypeName == "Landroidx/lifecycle/LiveData;" ||
                            returnTypeName == "Landroidx/lifecycle/MutableLiveData;")
                    ) {
                        val own = StringResolution.annotationStrings(method)
                        val allStrings = if (own.any { PREMIUM_FIELD.containsMatchIn(it) }) {
                            own
                        } else {
                            own + inheritedAnnotationStrings(
                                classType, method, superTypes, annotationBySignature
                            )
                        }
                        allStrings.firstOrNull { PREMIUM_FIELD.containsMatchIn(it) }
                    } else {
                        null
                    }
                    val jsBridgeGate = impl != null && isBoolRet &&
                        StringResolution.hasJavascriptInterfaceAnnotation(method) &&
                        (strong || effectiveContext || stringHit)
                    val annotationGate = (annotationHit != null || jsBridgeGate) &&
                        !isUiShowPredicateName(methodName)
                    if (annotationGate && evidence.size < 6) {
                        evidence.add(
                            when {
                                annotationHit != null ->
                                    "annotation premium signal \"${annotationHit.take(48)}\""
                                else -> "@JavascriptInterface bridge gate"
                            }
                        )
                    }
                    // Room @Query boolean queries (including generated _Impl
                    // dispatchers inheriting the annotation): label the
                    // storage backend so the report/UI can show Room, and
                    // keep the generic annotation-gate patching path.
                    val roomQueryGate = annotationGate && annotationHit != null &&
                        (StringResolution.annotationStrings(method) +
                            inheritedAnnotationStrings(
                                classType, method, superTypes, annotationBySignature
                            )).any { it.contains("androidx.room.Query") }
                    if (roomQueryGate) {
                        if (storageBackend == null) storageBackend = "Room"
                        if (evidence.size < 6) {
                            evidence.add(
                                "Room @Query boolean query \"${annotationHit?.take(48).orEmpty()}\""
                            )
                        }
                    }

                    // Feature-flag / remote-config SDK boolean wrapper over a premium key.
                    val featureFlagKey = if (couldFeatureFlagSdk && hasFeatureFlagCall) {
                        detectFeatureFlagSdkWrapper(method, instructions)
                    } else {
                        null
                    }
                    val featureFlagSdk = featureFlagKey != null
                    if (featureFlagSdk && evidence.size < 6) {
                        evidence.add("feature-flag SDK wrapper on key `$featureFlagKey`")
                    }

                    // Signature / integrity check in app code: after re-signing it
                    // fails, so it is the most common reason a patched APK refuses
                    // to launch. Only positive-named boolean checks are auto-patchable.
                    // Strong signature evidence (Signature API, signatures field,
                    // GET_SIGNATURES flag, checkSignatures) is enough on its own so
                    // obfuscated methods are covered too; a bare getPackageInfo call
                    // still needs a signature-ish name, class or string literal.
                    val strongSignatureRef = signatureFieldRef || signatureFlagRef ||
                        signatureClassRef || checkSignaturesCall
                    val weakSignatureRef = packageInfoCall &&
                        (signatureLiteralHit ||
                            SIGNATURE_CHECK_NAME.containsMatchIn(methodName))
                    val tamperCheck = isBoolRet && impl != null &&
                        !NEGATIVE_CHECK_NAME.containsMatchIn(methodName) &&
                        (strongSignatureRef || weakSignatureRef)

                    // Installer check: String wrappers around
                    // PackageManager.getInstallerPackageName / getInstallSourceInfo /
                    // PackageInfo.installerPackageName, plus boolean / boxed-boolean /
                    // int checks whose name is not negative. Apps often gate features
                    // on "installed from Play Store".
                    val installerSpoof = impl != null &&
                        installerCall &&
                        paramCount <= 2 &&
                        when (returnTypeName) {
                            "Ljava/lang/String;", "I" -> true
                            "Z", BOXED_BOOLEAN ->
                                !NEGATIVE_INSTALLER_NAME.containsMatchIn(methodName)
                            else -> false
                        }

                    // Signature-hash helper: a String method that digests the APK
                    // signing certificate and Base64-encodes it. Many servers
                    // compare that value with the official Play certificate and
                    // serve a "this build is not official" payload when it differs
                    // after re-signing. Patching it back to the original digest
                    // keeps the request identity intact without touching the real
                    // signature.
                    val signatureHash = impl != null &&
                        returnTypeName == "Ljava/lang/String;" &&
                        (signatureFieldRef || signatureClassRef || signatureFlagRef) &&
                        digestGetInstanceCall && base64EncodeCall &&
                        methodName !in LIFECYCLE_NAMES &&
                        instructions.size in 6..220

                    // Delegate wrapper: a tiny boolean method whose whole job is
                    // to return a strong-named premium getter on another object
                    // (for example `return repo.getSubscription().isSubscribed()`).
                    // This is often the check the UI and ad code actually branch
                    // on, while the model getter itself is unsafe to force
                    // because internal expiry logic dereferences its companion
                    // fields. Forcing the wrapper cannot trigger that logic.
                    val delegateGate = impl != null &&
                        isBoolRet &&
                        delegateStrongCall &&
                        !writesField &&
                        // Inverted delegates (xor with 1, e.g. shouldShowAds =
                        // !purchased) must not be force-true patched.
                        instructions.none { it.opcode.name.startsWith("xor") } &&
                        // No boolean-combining arithmetic: a delegate passes
                        // the premium result through (possibly branchily,
                        // e.g. `super.H() || trialActive`), it does not
                        // compute a new value from several flags with
                        // and/or/not ops.
                        instructions.none {
                            val op = it.opcode.name
                            op.startsWith("and-") || op.startsWith("or-") ||
                                op.startsWith("not-")
                        } &&
                        // UI-display predicates (showLock, shouldShowPaywall,
                        // isShowingAd): true means "display it", so a
                        // force-true rewrite does the opposite of unlocking.
                        // A typical showLock() is
                        // `isVip() && isLockOn() && appSwitchEnabled` — the
                        // VIP delegate is a finding itself (App.isVip);
                        // forcing the combined predicate showed the lock
                        // screen on every launch. Branchy OR wrappers like
                        // EditorFormat.H (`super.H() || trial`) stay eligible:
                        // their name carries no display semantics and forcing
                        // true is the intended unlock.
                        !isUiShowPredicateName(methodName) &&
                        methodName !in LIFECYCLE_NAMES &&
                        methodName != "<init>" && methodName != "<clinit>" &&
                        instructions.size in 2..16

                    // Promoted-content marker: a simple String getter such as
                    // Article.getPromoted() returning "1" for promoted items.
                    // Patching it to "0" stops promoted rendering, and the
                    // patcher additionally filters promoted items out of
                    // adapter lists that carry this model type.
                    val promotedGetter = impl != null &&
                        returnTypeName == "Ljava/lang/String;" &&
                        paramCount == 0 &&
                        PROMOTED_GETTER_NAME.containsMatchIn(methodName) &&
                        methodName !in LIFECYCLE_NAMES &&
                        instructions.size in 1..24

                    // Enum state gate: a zero-arg getter returning an enum whose
                    // constants include a paid tier (EntitlementState.PREMIUM and
                    // similar). Many call sites compare the enum directly and
                    // bypass boolean helpers such as isPremium(), so forcing the
                    // boolean alone does not unlock the feature; returning the
                    // premium constant from this getter does.
                    // Ordinal-switch limits factory keyed by an enum tier
                    // (Q.a(tier) -> per-tier limits): forcing the tier helpers
                    // is not enough while limits still branch on the raw tier.
                    // Also covers suspend tier setters (setTier(tier, cont)
                    // into a StateFlow) that feed downstream collectors.
                    val enumParamTypes = paramTypes
                        .map { it.toString() }
                        .filter { it in enumConstants }
                    val enumParamType = enumParamTypes.singleOrNull()
                    // Premium constant (by field name) of the enum parameter
                    // type, if that enum has one (tier enums do; effect
                    // category enums like Lva/h; must never be claimed).
                    val premiumEnumByParam = enumParamType?.let { ep ->
                        enumConstants[ep]
                            ?.firstOrNull { PREMIUM_ENUM_CONSTANT.matches(it.second) }?.first
                            ?: enumConstants[ep]
                                ?.firstOrNull { PREMIUM_ENUM_HINT.containsMatchIn(it.second) }?.first
                    }
                    // Enum param propagated into an invoke (StateFlow setters,
                    // downstream factories). Continuation types are often
                    // obfuscated, so name-based suspend detection misses
                    // setters like LH9/r;.a(tier, cont) — operand use does not.
                    val enumParamPassed = if (enumParamType != null && impl != null) {
                        val enumIdx = paramTypes.indexOfFirst { it.toString() == enumParamType }
                        val isStaticM = (method.accessFlags and 0x8) != 0
                        var totalW = if (isStaticM) 0 else 1
                        for (pt in paramTypes) {
                            val t = pt.toString()
                            totalW += if (t == "J" || t == "D") 2 else 1
                        }
                        var preg = impl.registerCount - totalW
                        if (preg >= 0 && !isStaticM) preg++
                        if (preg < 0 || enumIdx < 0) {
                            false
                        } else {
                            for (pi in 0 until enumIdx) {
                                val t = paramTypes[pi].toString()
                                preg += if (t == "J" || t == "D") 2 else 1
                            }
                            val targetReg = preg
                            instructions.any { ins ->
                                invokeArgRegisters(ins)?.contains(targetReg) == true
                            }
                        }
                    } else {
                        false
                    }
                    val tierSwitchGate = impl != null && enumParamType != null &&
                        premiumEnumByParam != null &&
                        (hasOrdinalSwitch || suspendMethod || enumParamPassed) &&
                        !isBoolRet && returnTypeName != "V" &&
                        methodName !in LIFECYCLE_NAMES &&
                        instructions.size in 3..2000

                    // Match on the real constant name (second), patch by field
                    // name (first) — R8 obfuscates the field names.
                    val premiumEnumByReturn = enumConstants[returnTypeName]
                        ?.firstOrNull { PREMIUM_ENUM_CONSTANT.matches(it.second) }?.first
                        ?: enumConstants[returnTypeName]
                            ?.firstOrNull { PREMIUM_ENUM_HINT.containsMatchIn(it.second) }?.first
                    // Methods on the enum class itself (tier comparison helpers
                    // returning boolean) key off their own class's constants.
                    val premiumEnumOwn = if (cls.superclass == "Ljava/lang/Enum;") {
                        enumConstants[classType]
                            ?.firstOrNull { PREMIUM_ENUM_CONSTANT.matches(it.second) }?.first
                            ?: enumConstants[classType]
                                ?.firstOrNull { PREMIUM_ENUM_HINT.containsMatchIn(it.second) }?.first
                    } else {
                        null
                    }
                    val premiumEnumConstant =
                        premiumEnumByReturn ?: premiumEnumOwn ?: premiumEnumByParam
                    // Sealed-class tiers (e.g. MemberStatus$Patron.INSTANCE):
                    // the premium tier is a subclass singleton, not an enum
                    // constant on the return type itself.
                    val premiumSealedTier = if (premiumEnumConstant == null) {
                        val tiers = sealedTierConstants[returnTypeName]
                        tiers?.firstOrNull { PREMIUM_ENUM_CONSTANT.matches(it.third) }
                            ?: tiers?.firstOrNull { PREMIUM_ENUM_HINT.containsMatchIn(it.third) }
                    } else {
                        null
                    }
                    val enumConstantName = premiumEnumConstant ?: premiumSealedTier?.third
                    val enumDeclaringClass = premiumSealedTier?.first
                        ?: if (tierSwitchGate) enumParamType else null
                    val enumFieldName = premiumSealedTier?.second
                        ?: if (tierSwitchGate) premiumEnumByParam else null
                    // Entitlement source mapping: a String -> tier-enum
                    // converter (server tier strings mapped via name()/
                    // hashCode switches). Forcing its return to the premium
                    // constant overrides the server value at the source,
                    // before every downstream gate reads the tier.
                    val hasEnumNameSwitch = instructions.any { ins ->
                        val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference
                        ref != null && (
                            (ref.definingClass == "Ljava/lang/Enum;" && ref.name == "name") ||
                                (ref.definingClass == "Ljava/lang/String;" &&
                                    (ref.name == "hashCode" || ref.name == "equals"))
                            )
                    }
                    val enumSourceGate = impl != null &&
                        paramCount == 1 && firstParam == "Ljava/lang/String;" &&
                        premiumEnumConstant != null &&
                        returnTypeName != "Ljava/lang/Object;" &&
                        cls.superclass != "Ljava/lang/Enum;" &&
                        methodName != "valueOf" &&
                        methodName !in LIFECYCLE_NAMES &&
                        instructions.size in 3..400 &&
                        hasEnumNameSwitch &&
                        (STATE_NAME_HINT.containsMatchIn(methodName) ||
                            STATE_NAME_HINT.containsMatchIn(returnTypeName) ||
                            classContext ||
                            classType.contains("/network/", ignoreCase = true) ||
                            classType.contains("Mapper", ignoreCase = true))
                    if (enumSourceGate && evidence.size < 6) {
                        evidence.add(
                            "converts a string value to the premium tier enum (server/source mapping)"
                        )
                    }
                    val enumStateGate = impl != null &&
                        enumConstantName != null &&
                        // Erased-generic getters (Metro Factory.invoke(): Object)
                        // must never be enum-spoofed: the erased return type
                        // carries no tier information and the rewrite breaks casts.
                        // Tier-switch methods (suspend setters returning Object)
                        // are exempt: their enum parameter carries the tier.
                        (returnTypeName != "Ljava/lang/Object;" || tierSwitchGate) &&
                        // Zero-arg tier getters, the enum's own single-arg
                        // comparison helper (tier.atLeast(PREMIUM) shapes), and
                        // ordinal-switch limits factories keyed by a tier param.
                        (paramCount == 0 ||
                            (paramCount == 1 && firstParam == classType &&
                                cls.superclass == "Ljava/lang/Enum;") ||
                            tierSwitchGate || enumSourceGate) &&
                        (tierSwitchGate || enumSourceGate ||
                            STATE_NAME_HINT.containsMatchIn(methodName) ||
                            STATE_NAME_HINT.containsMatchIn(returnTypeName) ||
                            classContext) &&
                        methodName !in LIFECYCLE_NAMES &&
                        (instructions.size in 1..40 || tierSwitchGate || enumSourceGate)

                    // Ad / analytics wrapper: a small void method whose only
                    // non-framework calls go to known tracker SDKs. Skipping it
                    // deactivates Firebase Analytics / Performance, ads, etc.
                    val trackerInit = impl != null &&
                        returnTypeName == "V" &&
                        trackerCall && !foreignCall && !writesField &&
                        methodName != "<init>" && methodName != "<clinit>" &&
                        methodName !in LIFECYCLE_NAMES &&
                        instructions.size <= 40

                    val isGetter = isBoolRet &&
                        paramCount == 0 &&
                        impl != null &&
                        instructions.size in 1..40 &&
                        !invokesAnything &&
                        !writesField &&
                        !suspendMethod

                    // Async/task state getters (isRunning/isDone/isCancelled)
                    // are never premium gates; forcing them corrupts logic.
                    val taskStateGetter = TASK_STATE_NAME.matches(methodName)

                    // Simple zero-arg model getters of any forced-success type
                    // (boolean, int state, boxed boolean). Forcing one on a
                    // class that also carries expiry/token state can make its
                    // callers dereference the missing companion data, so these
                    // are marked risky and excluded by default.
                    val isSimpleGetter = (
                        isBoolRet ||
                            returnTypeName == "I" ||
                            returnTypeName == BOXED_BOOLEAN
                        ) &&
                        paramCount == 0 &&
                        impl != null &&
                        instructions.size in 1..40 &&
                        !invokesAnything &&
                        !writesField &&
                        !suspendMethod

                    // Entitlement flag getter: a simple boolean getter on an
                    // entitlement/billing state class (for example a data class
                    // with plus/adsFree/tipster fields). Each flag gates its own
                    // feature, so forcing isPremium() alone leaves them locked;
                    // these getters often have very few callers, which used to
                    // filter them out entirely. Config-style getters are excluded.
                    val entitlementFlag = isGetter &&
                        ENTITLEMENT_CLASS.containsMatchIn(simple) &&
                        !CONFIG_GETTER_NAME.containsMatchIn(methodName) &&
                        !methodName.startsWith("component")

                    // Storage-map premium gate: a small boolean getter whose
                    // result is a Map/SharedPreferences lookup of a premium
                    // key (e.g. containsKey("subRecord") on the subscription
                    // store). Obfuscated method/class names hide these from
                    // name/context heuristics, so the key literal is the
                    // evidence. Size-capped so larger logic that transforms
                    // the lookup (ad-availability xor paths) is excluded.
                    val mapPremiumKey = if (impl != null && isBoolRet &&
                        instructions.size in 3..24 && !taskStateGetter
                    ) {
                        detectMapPremiumKey(instructions)
                    } else {
                        null
                    }
                    val mapPremiumGate = mapPremiumKey != null
                    if (mapPremiumGate && evidence.size < 6) {
                        evidence.add("premium key \"$mapPremiumKey\" present in storage map")
                    }

                    // Purchase-map gate: billing UI decides owned vs
                    // subscribe with Map.containsKey(productId) against the
                    // Play purchases map. Forcing those lookups true makes
                    // the purchase page render the owned state.
                    val purchaseMapGate = impl != null &&
                        instructions.size in 3..400 &&
                        (classType.contains("/billing/", ignoreCase = true) ||
                            classType.contains(".billing.", ignoreCase = true)) &&
                        (detectPurchaseMapKey(instructions) ||
                            instructions.any { ins ->
                                val r = (ins as? ReferenceInstruction)?.reference as?
                                    MethodReference
                                r != null && r.name == "containsKey" &&
                                    (r.definingClass == "Ljava/util/Map;" ||
                                        r.definingClass == "Ljava/util/HashMap;")
                            })
                    if (purchaseMapGate && evidence.size < 6) {
                        evidence.add(
                            "purchase map lookup by product id decides owned vs subscribe UI"
                        )
                    }

                    // Feature-set gate: hasFeature(String) backed by a Set/Map
                    // lookup (for example rawFeatures.contains(feature)).
                    // Forcing it true unlocks every feature checked through it.
                    // Only String feature keys, or an enum/capability value
                    // in a gate-named/context class. Widening this to every
                    // List.contains(Any) wrapper creates thousands of false
                    // candidates on large apps and bypasses the scan budget.
                    val capabilityParam =
                        firstParam in enumConstants ||
                            PARAM_CONTEXT_NAME.containsMatchIn(firstParam) ||
                            simple.contains("Capabilit", ignoreCase = true)
                    val featureGate = impl != null &&
                        isBoolRet &&
                        paramCount == 1 &&
                        firstParam.startsWith("L") &&
                        (firstParam == "Ljava/lang/String;" || capabilityParam) &&
                        setContainsCall &&
                        (firstParam == "Ljava/lang/String;" ||
                            classContext || capabilityParam ||
                            GATE_NAME_HINT.containsMatchIn(methodName)) &&
                        methodName !in LIFECYCLE_NAMES &&
                        instructions.size in 2..24

                    // Kotlin data-class componentN() destructuring getters are
                    // generated field reads, never gates: forcing one corrupts
                    // destructured model tuples built from the same fields.
                    val rootCheck = isBoolRet && impl != null &&
                        (rootStringHit || emulatorFieldHit || rootNameHit)

                    val structural = isGetter &&
                        !methodName.startsWith("component") && (
                        stringHit || classContext || billingTouch || prefTouch ||
                            remoteConfigTouch || licenseTouch
                        )

                    val fieldGate = fieldWrite != null &&
                        isPremiumFieldName(fieldWrite.fieldName, classContext) &&
                        impl != null

                    val licenseGate = licenseTouch && impl != null
                    val cryptoGate = cryptoTouch && impl != null &&
                        (strong || stringHit || classContext)
                    val coroutineNamed = coroutineTouch &&
                        (suspendMethod || flowReturn) &&
                        isCoroutineGateName(methodName)
                    val coroutineGate = coroutineTouch && impl != null &&
                        (strong || coroutineNamed ||
                            ((stringHit || classContext) && GATE_NAME_HINT.containsMatchIn(methodName)))

                    // Flow-valued premium state in a premium-context class
                    // (an obfuscated PremiumService getter returning a
                    // Flow<Boolean> mapped from StateFlow<LicenseInfo>).
                    // Obfuscated names carry no hint,
                    // so class context + a constructed Flow body is the evidence.
                    // StateFlow<License> getters are deliberately excluded:
                    // forcing Boolean into them breaks collector casts.
                    val flowGate = impl != null && flowReturn &&
                        returnTypeName == "Lkotlinx/coroutines/flow/Flow;" &&
                        effectiveContext && invokesAnything &&
                        methodName !in LIFECYCLE_NAMES &&
                        instructions.size in 3..40
                    if (flowGate && evidence.size < 6) {
                        evidence.add("premium Flow state in a premium-context class")
                    }

                    if (!strong && !structural && !taskStateGetter && !mapPremiumGate &&
                        !purchaseMapGate && !annotationGate &&
                        !fieldGate && !licenseGate && !cryptoGate && !coroutineGate &&
                        !tamperCheck && !installerSpoof && !trackerInit &&
                        !signatureHash && !delegateGate && !promotedGetter &&
                        !enumStateGate && !entitlementFlag && !featureGate &&
                        !setterForce && !prefWrite &&
                        !expiryGate && !adShowGate && !jsonDefaultFlip && !featureFlagSdk && !prefReadDefaultFlip && !prefWrapperGate && !flowGate && !tierSwitchGate && !longExpiryGate && !reactiveAccessor && !reactiveFlip && !revenueCatTouch && !adaptyTouch &&
                        !buildConfigGate && !lazyGate && !fieldGetterCandidate &&
                        !purchaseStateGate && !responseCodeGate && !entitlementGate && !rootCheck
                    ) continue

                    // Keep weak structural-only candidate sets bounded on huge APKs.
                    // Direct-evidence gates (prefs-wrapper/expiry/billing/suspend/...)
                    // must never be dropped by the cap: on multi-dex bundles they
                    // can sit in later dex files (e.g. an ads control in
                    // classes4 of a multi-dex bundle) after thousands of
                    // weak SDK candidates.
                    val directEvidence = strong || fieldGate || licenseGate ||
                        cryptoGate || coroutineGate || tamperCheck || installerSpoof ||
                        trackerInit || signatureHash || delegateGate || promotedGetter ||
                        purchaseMapGate || annotationGate || mapPremiumGate || enumStateGate || entitlementFlag || featureGate || setterForce ||
                        prefWrite || expiryGate || adShowGate || jsonDefaultFlip ||
                        featureFlagSdk || prefReadDefaultFlip || prefWrapperGate ||
                        flowGate || tierSwitchGate ||
                        longExpiryGate || reactiveAccessor || reactiveFlip ||
                        revenueCatTouch || adaptyTouch ||
                        buildConfigGate || lazyGate || fieldGetterCandidate ||
                        purchaseStateGate || responseCodeGate || entitlementGate || rootCheck
                    if (!directEvidence && candidates.size >= MAX_CANDIDATES) continue

                    // Generated protobuf messages (Proto DataStore payloads):
                    // boolean getters and fluent builder setters already flow
                    // through the strong-name / setterForce paths above; label
                    // the backend so findings read as Proto DataStore.
                    val protoGenerated =
                        classSuper[classType]?.contains("GeneratedMessage") == true
                    if (protoGenerated && storageBackend == null) {
                        storageBackend = "Proto DataStore"
                    }
                    if (protoGenerated && (isBoolRet || setterForce) && evidence.size < 6) {
                        evidence.add(
                            "protobuf generated " +
                                if (isBoolRet) "getter" else "builder setter"
                        )
                    }

                    // Body analysis is only needed for actual candidates; running
                    // it on every method (including tiny helpers) dominated scan
                    // time on large dex bundles.
                    val body = analyzeBody(instructions)
                    val paramsString = paramTypes.joinToString("") { it.toString() }
                    val signature = methodSignature
                        ?: "$classType->$methodName($paramsString)$returnTypeName"
                    if (candidates.containsKey(signature)) continue

                    sourceBySignature[signature] = sourceApk.name
                    candidates[signature] = CandidateInfo(
                        classType = classType,
                        dottedClass = dotted,
                        methodName = methodName,
                        returnType = returnTypeName,
                        params = paramsString,
                        signature = signature,
                        paramCount = paramCount,
                        nameMatch = strong,
                        classContext = classContext,
                        hasImplementation = impl != null,
                        body = body,
                        evidence = evidence.distinct().take(4),
                        billingTouch = billingTouch,
                        prefTouch = prefTouch,
                        dataStoreTouch = dataStoreTouch,
                        remoteConfigTouch = remoteConfigTouch,
                        stringHit = stringHit,
                        invokesAnything = invokesAnything,
                        writesField = writesField,
                        licenseTouch = licenseTouch,
                        cryptoTouch = cryptoTouch,
                        coroutineTouch = coroutineTouch,
                        suspendMethod = suspendMethod,
                        flowReturn = flowReturn,
                        fieldWrite = fieldWrite,
                        tamperCheck = tamperCheck,
                        installerSpoof = installerSpoof,
                        trackerInit = trackerInit,
                        signatureHash = signatureHash,
                        delegateGate = delegateGate,
                        promotedGetter = promotedGetter,
                        enumStateGate = enumStateGate,
                        enumConstant = if (enumStateGate) enumConstantName else null,
                        enumDeclaringClass = if (enumStateGate) enumDeclaringClass else null,
                        enumFieldName = if (enumStateGate) enumFieldName else null,
                        entitlementFlag = entitlementFlag,
                        featureGate = featureGate,
                        setterForce = setterForce,
                        setterIndex = setterInfo?.index ?: -1,
                        setterIsPrefs = setterInfo?.isPrefs ?: false,
                        prefWrite = prefWrite,
                        expiryGate = expiryGate,
                        adShowGate = adShowGate,
                        jsonDefaultFlip = jsonDefaultFlip,
                        featureFlagSdk = featureFlagSdk,
                        prefReadDefaultFlip = prefReadDefaultFlip,
                        prefWrapperGate = prefWrapperGate,
                        flowGate = flowGate,
                        tierSwitchGate = tierSwitchGate,
                        enumSourceGate = enumSourceGate,
                        mapPremiumGate = mapPremiumGate,
                        purchaseMapGate = purchaseMapGate,
                        longExpiryGate = longExpiryGate,
                        reactiveAccessor = reactiveAccessor,
                        reactiveFlip = reactiveFlip,
                        revenueCatTouch = revenueCatTouch,
                        adaptyTouch = adaptyTouch,
                        buildConfigGate = buildConfigGate,
                        lazyGate = lazyGate,
                        fieldGetterShape = fieldGetterShape,
                        dynamicDexLoad = dynamicDexLoad,
                        purchaseStateGate = purchaseStateGate,
                        responseCodeGate = responseCodeGate,
                        entitlementGate = entitlementGate,
                        callerGateSignature = callerGateSignature,
                        rootCheck = rootCheck,
                        getterFieldRef = getterFieldRef,
                        setterFieldName = setterInfo?.name
                            ?: prefWriteInfo?.fieldName
                            ?: buildConfigWrite?.fieldName
                            ?: (if (jsonDefaultFlip) jsonDefaultKey else null)
                            ?: (if (prefReadDefaultFlip) prefReadKey else null)
                            ?: (if (prefWrapperGate) prefWrapperKey else null)
                            ?: (if (featureFlagSdk) featureFlagKey else null),
                        riskyGetter = isSimpleGetter && strong && riskyCompanionField,
                        branchFlip = body.branchFlipIndex >= 0,
                        branchIndex = body.branchFlipIndex,
                        branchTakeTarget = body.branchTakeTarget,
                        storageBackend = storageBackend,
                        sdkName = sdkName,
                        windowedGate = windowedGate,
                        annotationGate = annotationGate
                    )
                }
            }

            // ---- Billing purchase-map gates (merged into Pass 1) ----
            // Billing UI classes decide owned-vs-subscribe with
            // Map.containsKey(productId) against the Play purchases map. These
            // large void UI callbacks can slip through the main pass's gate
            // heuristics, so scan billing-package classes directly with fresh
            // instruction lists. This runs inside Pass 1's dex iteration
            // (reusing the already-loaded dex) instead of decompressing
            // every .dex again in a separate pass; candidates the main
            // pass already found are skipped by the containsKey check.
            for (cls in dexFile.classes) {
                currentCoroutineContext().ensureActive()
                val supType = cls.type
                if (!supType.contains("/billing/", ignoreCase = true)) continue
                val supDotted = supType.replace('/', '.')
                    .removePrefix("L").removeSuffix(";")
                for (method in cls.methods) {
                    val impl = method.implementation ?: continue
                    val instructions = try {
                        impl.instructions.toList()
                    } catch (_: Exception) {
                        continue
                    }
                    if (instructions.size !in 3..400) continue
                    val detected = runCatching {
                        detectPurchaseMapKey(instructions)
                    }.getOrDefault(false)
                    if (!detected) continue
                    val paramsString =
                        method.parameterTypes.joinToString("") { it.toString() }
                    val signature =
                        "$supType->${method.name}($paramsString)${method.returnType}"
                    if (candidates.containsKey(signature)) continue
                    sourceBySignature[signature] = sourceApk.name
                    candidates[signature] = CandidateInfo(
                        classType = supType,
                        dottedClass = supDotted,
                        methodName = method.name,
                        returnType = method.returnType.toString(),
                        params = paramsString,
                        signature = signature,
                        paramCount = method.parameterTypes.size,
                        nameMatch = false,
                        classContext = true,
                        hasImplementation = true,
                        body = runCatching { analyzeBody(instructions) }
                            .getOrDefault(Body()),
                        evidence = listOf(
                            "purchase map lookup by product id decides owned vs subscribe UI"
                        ),
                        billingTouch = true,
                        prefTouch = false,
                        remoteConfigTouch = false,
                        stringHit = false,
                        invokesAnything = true,
                        writesField = false,
                        licenseTouch = false,
                        cryptoTouch = false,
                        coroutineTouch = false,
                        suspendMethod = false,
                        flowReturn = false,
                        fieldWrite = null,
                        purchaseMapGate = true
                    )
                }
            }

            // ---- Entitlement DTO default gates (Retrofit/Moshi/kotlinx) ----
            // DTOs deserialize server responses into annotated classes; a
            // premium boolean field whose constructor default is false reads
            // unentitled whenever the server omits the field. Flipping the
            // constructor's const-0 -> 1 (FIELD_TRUE) makes absent fields
            // start entitled. Runs inside Pass 1 (dex already loaded).
            for (cls in dexFile.classes) {
                currentCoroutineContext().ensureActive()
                val annTypes = try {
                    cls.annotations.map { it.type }
                } catch (_: Throwable) {
                    emptyList()
                }
                val premiumBoolFields = cls.fields.filter { f ->
                    (f.type == "Z" || f.type == "Ljava/lang/Boolean;") &&
                        PREMIUM_FIELD.containsMatchIn(f.name)
                }
                if (premiumBoolFields.isEmpty()) continue
                val dtoKind = when {
                    annTypes.any { it == "Lcom/squareup/moshi/JsonClass;" } -> "Moshi DTO"
                    annTypes.any { it == "Lkotlinx/serialization/Serializable;" } -> "kotlinx DTO"
                    cls.fields.any { f ->
                        try {
                            f.annotations.any {
                                it.type == "Lcom/google/gson/annotations/SerializedName;"
                            }
                        } catch (_: Throwable) {
                            false
                        }
                    } -> "Gson DTO"
                    else -> null
                } ?: continue
                val dtoDotted = cls.type.replace('/', '.')
                    .removePrefix("L").removeSuffix(";")
                for (method in cls.methods) {
                    if (method.name != "<init>") continue
                    val impl = method.implementation ?: continue
                    val instructions = try {
                        impl.instructions.toList()
                    } catch (_: Exception) {
                        continue
                    }
                    val write = detectBooleanFieldWrite(instructions) ?: continue
                    if (premiumBoolFields.none { it.name == write.fieldName }) continue
                    val paramsString =
                        method.parameterTypes.joinToString("") { it.toString() }
                    val signature = "${cls.type}-><init>($paramsString)V"
                    // The main pass may already have a plain <init> candidate
                    // for this constructor (via its field-write detection);
                    // upgrade it in place so DTO evidence/sdkName win.
                    if (candidates[signature]?.dtoDefaultFlip == true) continue
                    sourceBySignature[signature] = sourceApk.name
                    candidates[signature] = CandidateInfo(
                        classType = cls.type,
                        dottedClass = dtoDotted,
                        methodName = "<init>",
                        returnType = "V",
                        params = paramsString,
                        signature = signature,
                        paramCount = method.parameterTypes.size,
                        nameMatch = false,
                        classContext = true,
                        hasImplementation = true,
                        body = runCatching { analyzeBody(instructions) }
                            .getOrDefault(Body()),
                        evidence = listOf(
                            "$dtoKind constructor defaults premium field ${write.fieldName} to false"
                        ),
                        billingTouch = false,
                        prefTouch = false,
                        remoteConfigTouch = false,
                        stringHit = false,
                        invokesAnything = true,
                        writesField = true,
                        licenseTouch = false,
                        cryptoTouch = false,
                        coroutineTouch = false,
                        suspendMethod = false,
                        flowReturn = false,
                        fieldWrite = write,
                        dtoDefaultFlip = true,
                        sdkName = dtoKind
                    )
                }
            }
        }
        if (candidates.isEmpty()) return@withContext


        // Single-writer resolution: tiny field getters whose field has
        // exactly one writer site across the app-owned dex are entitlement
        // holders; promote them to direct-evidence candidates now that the
        // census is complete.
        for ((sig, c) in candidates.entries.toList()) {
            val ref = c.getterFieldRef
            // Only entitlement-looking fields promote: a premium-named
            // field or a strong gate name. Without this every model-class
            // boolean field getter (thousands in obfuscated apps) would
            // be boosted and crowd real findings out of the display cap.
            if (c.fieldGetterShape && ref != null &&
                (allFieldWriteCounts[ref] ?: 0) == 1 &&
                (c.nameMatch ||
                    PREMIUM_FIELD.containsMatchIn(ref.substringAfterLast('.')))
            ) {
                candidates[sig] = c.copy(
                    singleWriterGetter = true,
                    evidence = (c.evidence +
                        "returns a field with a single writer site").distinct().take(6)
                )
            }
        }

        // ---- App-own filtering ----
        val appCandidates = candidates.values.filter {
            includeThirdParty || isAppOwn(it.classType, appRoots)
        }
        if (appCandidates.isEmpty()) return@withContext
        val thirdPartySignatures = if (includeThirdParty) {
            appCandidates.filter { !isAppOwn(it.classType, appRoots) }
                .map { it.signature }
                .toHashSet()
        } else {
            emptySet()
        }

        val appSignatures = appCandidates.map { it.signature }.toHashSet()

        // Interface dispatch fallback: index candidates by member signature.
        val byMember = HashMap<String, MutableList<String>>()
        for (c in appCandidates) {
            byMember.getOrPut(memberKey(c.methodName, c.params, c.returnType)) { ArrayList() }
                .add(c.signature)
        }

        onProgress?.invoke("Tracing call graph…")
        // ---- Pass 2: count callers + build the app call graph ----
        val callers = HashMap<String, MutableList<String>>()
        val incoming = HashMap<String, MutableSet<String>>()
        val entryMethods = HashSet<String>()
        var graphEdges = 0
        // App-owned call sites invoking a candidate gate whose boolean
        // result is captured by the following move-result: the patch
        // targets for caller-side patching of SDK/third-party gates.
        val callerPatchSites = HashMap<String, MutableList<String>>()
        val candidateReturns = candidates.values.associate { it.signature to it.returnType }
        val candidateNames = appCandidates.mapTo(HashSet()) { it.methodName }
        val appOwnCache = HashMap<String, Boolean>()
        fun refIsAppOwn(type: String): Boolean =
            appOwnCache.getOrPut(type) { isAppOwn(type, appRoots) }

        var pass2Dex = 0
        forEachDex { _, dexFile, _ ->
            pass2Dex++
            onProgress?.invoke("Tracing callers… (dex $pass2Dex/$dexesTotal)")
            for (cls: ClassDef in dexFile.classes) {
                currentCoroutineContext().ensureActive()
                val clsAppOwn = refIsAppOwn(cls.type)
                // When the opt-in third-party scan is off, only app-owned
                // classes can be callers or graph nodes; skip library/SDK
                // methods without decoding their instructions.
                if (!includeThirdParty && !clsAppOwn) continue
                val entryClass = clsAppOwn && isEntryClass(cls.type, classSuper)
                for (method: Method in cls.methods) {
                    val impl = method.implementation ?: continue
                    if (entryClass) entryMethods.add(signatureOf(cls.type, method))

                    // Built lazily: most methods never call a candidate.
                    var callerSig: String? = null
                    var callerNode: String? = null
                    // Iterate with one-instruction lookahead instead of
                    // materializing a list per method (millions of tiny
                    // allocations on huge APKs).
                    val instrIterator = impl.instructions.iterator()
                    var instr: Instruction? =
                        if (instrIterator.hasNext()) instrIterator.next() else null
                    while (instr != null) {
                        val nextInstr: Instruction? =
                            if (instrIterator.hasNext()) instrIterator.next() else null
                        val currentInstr = instr
                        instr = nextInstr
                        if (currentInstr !is ReferenceInstruction) continue
                        val ref = currentInstr.reference as? MethodReference ?: continue

                        // Resolve ownership before building the full
                        // signature: framework/SDK invokes dominate real
                        // apps and cannot be candidates unless the opt-in
                        // third-party scan is on.
                        val refName = ref.name
                        val refAppOwn = refIsAppOwn(ref.definingClass)
                        val maybeCandidate = refName in candidateNames
                        if (!refAppOwn && !maybeCandidate) continue
                        if (!maybeCandidate && graphEdges >= MAX_GRAPH_EDGES) continue

                        val target = signatureOfRef(ref)
                        val targetIsCandidate = target in appSignatures
                        if (targetIsCandidate && clsAppOwn) {
                            val ret = candidateReturns[target]
                            val nextOpcode = nextInstr?.opcode
                            val capturesResult =
                                (ret == "Z" && nextOpcode == Opcode.MOVE_RESULT) ||
                                    (ret == BOXED_BOOLEAN && nextOpcode == Opcode.MOVE_RESULT_OBJECT)
                            if (capturesResult) {
                                val sites = callerPatchSites.getOrPut(target) { ArrayList() }
                                val callerFullSig = signatureOf(cls.type, method)
                                if (callerFullSig !in sites) sites.add(callerFullSig)
                            }
                        }
                        if (targetIsCandidate) {
                            val cs = callerSig
                                ?: "${cls.type}->${method.name}".also { callerSig = it }
                            callers.getOrPut(target) { ArrayList() }.add(cs)
                        }

                        if (refAppOwn && graphEdges < MAX_GRAPH_EDGES) {
                            val node = callerNode
                                ?: signatureOf(cls.type, method).also { callerNode = it }
                            val edges = incoming.getOrPut(target) { HashSet() }
                            if (edges.add(node)) graphEdges++
                        }

                        if (targetIsCandidate) continue
                        // Interface/abstract dispatch fallback only for app-owned,
                        // readable method names called from app code. Tiny obfuscated
                        // names like a0() collide with Room/SQLite/UI methods.
                        if (!refAppOwn || ref.definingClass !in dispatchTypes) continue
                        if (!clsAppOwn) continue
                        if (refName.length < 3) continue
                        val mk = memberKey(
                            refName,
                            ref.parameterTypes.joinToString("") { it.toString() },
                            ref.returnType
                        )
                        val sameName = byMember[mk] ?: continue
                        if (sameName.size > 3) continue
                        val cs = callerSig
                            ?: "${cls.type}->${method.name}".also { callerSig = it }
                        for (s in sameName) callers.getOrPut(s) { ArrayList() }.add(cs)
                    }
                }
            }
        }


        onProgress?.invoke("Scoring findings…")
        // ---- Score + select ----
        val cheapScored = appCandidates.mapNotNull { c ->
            val callerList = callers[c.signature].orEmpty().distinct()
            val n = callerList.size

            val boolRet = isBooleanReturn(c.returnType)
            val writtenField = c.fieldWrite
            val fieldGate = writtenField != null &&
                isPremiumFieldName(writtenField.fieldName, c.classContext)

            val strong = c.nameMatch ||
                c.billingTouch ||
                c.licenseTouch ||
                fieldGate ||
                c.tamperCheck ||
                c.installerSpoof ||
                c.signatureHash ||
                c.delegateGate ||
                c.promotedGetter ||
                c.enumStateGate ||
                c.mapPremiumGate ||
                c.purchaseMapGate ||
                c.dtoDefaultFlip ||
                c.annotationGate ||
                c.entitlementFlag ||
                c.featureGate ||
                c.setterForce ||
                c.prefWrite ||
                c.expiryGate ||
                c.adShowGate ||
                c.jsonDefaultFlip ||
                c.featureFlagSdk ||
                c.prefReadDefaultFlip ||
                c.prefWrapperGate ||
                c.flowGate ||
                c.tierSwitchGate ||
                c.longExpiryGate ||
                c.reactiveAccessor ||
                c.reactiveFlip ||
                c.buildConfigGate ||
                c.lazyGate ||
                c.singleWriterGetter ||
                ((c.revenueCatTouch || c.adaptyTouch) && boolRet) ||
                c.trackerInit ||
                (c.cryptoTouch && (c.stringHit || c.nameMatch)) ||
                (c.stringHit && (c.prefTouch || c.remoteConfigTouch)) ||
                (c.stringHit && boolRet && n >= 1)

            val coroutineNamedGate = c.coroutineTouch &&
                (c.suspendMethod || c.flowReturn) &&
                isCoroutineGateName(c.methodName) &&
                n >= 1
            val appCaller = callerList.any { isAppOwn(it.substringBefore("->"), appRoots) }
            val coroutineFlowGate = c.coroutineTouch &&
                (c.suspendMethod || c.flowReturn) &&
                (c.classContext || c.stringHit || c.nameMatch) &&
                n >= 1

            val medium = (c.classContext && boolRet && c.paramCount == 0 && n >= 1 &&
                    appCaller && !c.writesField && !c.invokesAnything && c.body.instrCount <= 24) ||
                coroutineFlowGate ||
                coroutineNamedGate ||
                (c.cryptoTouch && c.classContext && n >= 1)

            if (!strong && !medium && !fieldGate) return@mapNotNull null

            val tier = when {
                strong -> 0
                medium -> 1
                else -> 2
            }

            // Scoring transparency: every adjustment is recorded as a
            // labeled line so the UI can show exactly how the confidence
            // number was built. Amounts are unchanged from the opaque
            // arithmetic they replace.
            var score = 30
            val breakdown = ArrayList<String>()
            breakdown.add("base 30")
            fun bonus(points: Int, label: String) {
                if (points != 0) {
                    score += points
                    val sign = if (points > 0) "+" else "−"
                    breakdown.add("$sign${kotlin.math.abs(points)} · $label")
                }
            }
            if (c.nameMatch) bonus(30, "strong premium name")
            if (c.billingTouch) bonus(28, "billing/SDK touch")
            if (c.licenseTouch) bonus(24, "license SDK touch")
            if (fieldGate) bonus(32, "writes premium-named field")
            if (c.dtoDefaultFlip) bonus(24, "DTO constructor default flip")
            if (c.cryptoTouch) bonus(14, "crypto/signature API touch")
            if (c.remoteConfigTouch) bonus(20, "remote config touch")
            if (c.prefTouch && c.stringHit) bonus(22, "stored value + premium string")
            if (c.suspendMethod || c.flowReturn) bonus(10, "suspend/Flow method")
            if (c.coroutineTouch) bonus(6, "coroutines touch")
            if (c.stringHit) bonus(14, "premium string present")
            if (boolRet) bonus(12, "boolean return")
            if (c.classContext) bonus(10, "premium class/package context")
            val callerPoints = when {
                n >= 5 -> 20
                n >= 2 -> 14
                n == 1 -> 6
                c.tamperCheck -> 0
                else -> -20
            }
            bonus(
                callerPoints,
                when {
                    n >= 5 -> "$n callers"
                    n >= 2 -> "$n callers"
                    n == 1 -> "1 caller"
                    c.tamperCheck -> "tamper check (caller-neutral)"
                    else -> "no callers recorded"
                }
            )
            if (c.body.hasConstTrue || c.body.hasConstFalse) {
                bonus(6, "literal true/false in body")
            }
            if (c.body.hasNetworkCall) bonus(4, "network call in body")
            if (c.body.instrCount in 1..24) bonus(4, "small body (${c.body.instrCount} insns)")
            if (c.writesField && !fieldGate) bonus(-15, "writes a field (non-premium)")
            if (c.tamperCheck) bonus(18, "tamper/signature check")
            if (c.signatureHash) bonus(18, "signature hash comparison")
            if (c.delegateGate) bonus(18, "delegate wrapper gate")
            if (c.promotedGetter) bonus(18, "promoted-content marker")
            if (c.enumStateGate) bonus(18, "enum-state gate")
            if (c.mapPremiumGate) bonus(18, "storage-map premium key")
            if (c.purchaseMapGate) bonus(18, "purchase-map lookup")
            if (c.annotationGate) bonus(18, "annotation premium signal")
            if (c.buildConfigGate) bonus(24, "BuildConfig premium field initialized false")
            if (c.lazyGate) bonus(14, "Kotlin by-lazy delegate gate")
            if (c.singleWriterGetter) bonus(18, "single-writer entitlement field getter")
            if (c.windowedGate) bonus(18, "premium key beside storage/SDK call (windowed)")
            if (c.entitlementFlag) bonus(18, "entitlement-flag getter")
            if (c.featureGate) bonus(18, "feature-set membership gate")
            if (c.expiryGate) bonus(18, "expiry gate (forced not-expired)")
            if (c.adShowGate) bonus(18, "ad-visibility gate (forced hidden)")
            if (c.jsonDefaultFlip) bonus(18, "JSON false-default flip")
            if (c.featureFlagSdk) bonus(18, "feature-flag SDK wrapper")
            if (c.prefReadDefaultFlip) bonus(18, "storage false-default flip")
            if (c.prefWrapperGate) bonus(18, "premium prefs-wrapper load")
            if (c.flowGate) bonus(18, "premium Flow gate")
            if (c.tierSwitchGate) bonus(18, "tier-switch limits factory")
            if (c.enumSourceGate) bonus(18, "enum tier source mapper")
            if (c.longExpiryGate) bonus(18, "expiry timestamp getter")
            if (c.reactiveAccessor) bonus(14, "reactive value accessor")
            if (c.reactiveFlip) bonus(18, "reactive holder forced false")
            if (c.revenueCatTouch) bonus(20, "RevenueCat entitlement read")
            if (c.adaptyTouch) bonus(20, "Adapty access-level read")
            if (c.installerSpoof) bonus(5, "install-source check")
            if (c.trackerInit) bonus(5, "tracker/ad init call")
            breakdown.add(
                "evidence tier $tier " +
                    if (tier == 0) "(direct)" else if (tier == 1) "(medium)" else "(weak)"
            )

            // Cheap score only (no call-graph walk yet). Below 20 a
            // candidate cannot reach MIN_CONFIDENCE even with both the
            // entry-reach (+15) and field-writer (+10) bonuses.
            if (score < 20) return@mapNotNull null
            CheapScored(c, tier, score, breakdown)
        }

        // Only the strongest candidates pay for the call-graph walk. On
        // huge apps with thousands of candidates, ancestors() per
        // candidate dominated scan time (minutes); the top 240 by
        // (tier, cheap score) is far more than the 40 findings shown.
        val phaseBBase = cheapScored
            .sortedWith(
                compareBy<CheapScored> { it.tier }
                    .thenByDescending { it.score }
            )
            .take(MAX_SCORED_CANDIDATES)
        // Tier-switch setters/factories and enum-source mappers are direct
        // unlock levers with modest cheap scores; never let them be crowded
        // out of the graph walk.
        val phaseB = phaseBBase + cheapScored.filter { cs ->
            val c = cs.candidate
            (c.tierSwitchGate || c.enumSourceGate || c.mapPremiumGate ||
                c.purchaseMapGate || c.annotationGate || c.delegateGate || c.setterForce ||
                c.buildConfigGate || c.lazyGate || c.singleWriterGetter) &&
                phaseBBase.none { it.candidate.signature == c.signature }
        }
        val scored = phaseB.mapNotNull { (c, tier, cheapScore, cheapBreakdown) ->
            var score = cheapScore
            val breakdown = ArrayList(cheapBreakdown)
            val callerList = callers[c.signature].orEmpty().distinct()

            // Root-gate evidence: how many real UI entry points can reach this method.
            val reaches = GateGraph.ancestors(
                target = c.signature,
                incoming = incoming,
                isSource = { it in entryMethods },
                maxDepth = ENTRY_PATH_DEPTH
            )
            val entryReach = reaches.size
            val entryPath = reaches.minByOrNull { it.path.size }?.path
            if (entryReach > 0) {
                val reachPoints = minOf(15, 5 + entryReach * 2)
                score += reachPoints
                breakdown.add(
                    "+$reachPoints · reachable from $entryReach UI entry point(s)"
                )
            }

            // Entitlement lineage: the boolean field this gate returns is written
            // somewhere else (billing callback, prefs loader, remote config). That
            // writer is the actual state source, so surface and prefer it.
            val readField = c.body.boolFieldRead
            val fieldWriter = if (readField != null) {
                fieldWrites[readField].orEmpty()
                    .firstOrNull { isAppOwn(it.first, appRoots) }
                    ?.second
            } else {
                null
            }
            if (fieldWriter != null) {
                score += 10
                breakdown.add("+10 · entitlement field written by $fieldWriter")
            }
            val confidence = score.coerceIn(0, 99)
            breakdown.add("confidence = $confidence")
            Scored(
                c, callerList, confidence, tier, entryReach, entryPath, fieldWriter,
                breakdown
            )
        }
            .filter {
                // Direct-evidence gates are never confidence-floored out:
                // their cheap scores can dip below the floor when the call
                // graph recorded few callers, which is exactly the
                // crowding-out the guarantees below exist to prevent.
                it.confidence >= MIN_CONFIDENCE ||
                    it.candidate.tierSwitchGate || it.candidate.enumSourceGate ||
                    it.candidate.mapPremiumGate || it.candidate.purchaseMapGate ||
                    it.candidate.annotationGate || it.candidate.delegateGate || it.candidate.setterForce ||
                    it.candidate.buildConfigGate || it.candidate.lazyGate ||
                    it.candidate.singleWriterGetter
            }
            .sortedWith(
                compareBy<Scored> { it.tier }
                    .thenBy { it.candidate.signature in thirdPartySignatures }
                    .thenByDescending { it.confidence }
                    .thenByDescending { it.callers.size }
            )

        // Dedupe overloads: keep the best per class + method name.
        val seen = HashSet<String>()
        val unique = ArrayList<Scored>()
        for (s in scored) {
            val key = "${s.candidate.dottedClass}.${s.candidate.methodName}"
            if (seen.add(key)) unique.add(s)
        }

        val top = ArrayList<Scored>()
        val topSigs = HashSet<String>()
        // Tier-switch and enum-source gates always survive the display cap.
        for (s in unique) {
            if ((s.candidate.tierSwitchGate || s.candidate.enumSourceGate ||
                    s.candidate.mapPremiumGate || s.candidate.purchaseMapGate ||
                    s.candidate.annotationGate || s.candidate.delegateGate || s.candidate.setterForce ||
                    s.candidate.buildConfigGate || s.candidate.lazyGate ||
                    s.candidate.singleWriterGetter) &&
                topSigs.add(s.candidate.signature)
            ) {
                top.add(s)
            }
        }
        for (s in unique) {
            if (top.size >= MAX_RESULTS) break
            if (topSigs.add(s.candidate.signature)) top.add(s)
        }

        // Root gate: among boolean, patchable, app-owned gates, prefer the one
        // that the most UI entry points can reach (dominance in the call graph).
        val rootPool = top.filter {
            it.tier == 0 &&
                !it.candidate.tamperCheck &&
                !it.candidate.installerSpoof &&
                !it.candidate.signatureHash &&
                !it.candidate.trackerInit &&
                it.candidate.signature !in thirdPartySignatures &&
                it.candidate.hasImplementation &&
                it.candidate.fieldWrite == null &&
                isBooleanReturn(it.candidate.returnType)
        }
        val rootSig = rootPool
            .filter { it.entryReach >= 1 || it.callers.size >= ROOT_GATE_MIN_CALLERS }
            .ifEmpty { rootPool }
            .maxWithOrNull(
                compareBy<Scored> { it.entryReach }
                    .thenByDescending { it.fieldWriter != null }
                    .thenBy { it.callers.size }
                    .thenBy { it.confidence }
            )
            ?.candidate?.signature

        val originalCertSha256 = if (top.any { it.candidate.tamperCheck || it.candidate.signatureHash }) {
            CertificateReader.read(apkFiles.first())?.sha256
        } else {
            null
        }

        for (s in top) {
            onResult(
                buildResult(
                    candidate = s.candidate,
                    callers = s.callers,
                    confidence = s.confidence,
                    isRoot = s.candidate.signature == rootSig,
                    thirdParty = s.candidate.signature in thirdPartySignatures,
                    entryReach = s.entryReach,
                    entryPath = s.entryPath,
                    fieldWriter = s.fieldWriter,
                    originalCertSha256 = originalCertSha256,
                    sourceApkName = sourceBySignature[s.candidate.signature] ?: apkFiles.first().name,
                    dexEntry = entryByClassType[s.candidate.classType] ?: "",
                    callerSignatures = callerPatchSites[s.candidate.signature].orEmpty(),
                    scoreBreakdown = s.scoreBreakdown
                )
            )
        }

        // Runtime-loaded code is invisible to static patching: surface one
        // advisory finding so the user knows gates may live in dex loaded
        // via DexClassLoader/PathClassLoader/InMemoryDexClassLoader.
        val dynamicSite = candidates.values.firstOrNull { it.dynamicDexLoad }
        if (dynamicSite != null && dynamicSite.signature !in topSigs) {
            onResult(
                AnalysisResult(
                    type = AnalysisResult.Type.OBSCURED_LOGIC,
                    location = "${dynamicSite.dottedClass}.${dynamicSite.methodName}()",
                    method = dynamicSite.methodName,
                    confidence = 65,
                    description = "This app loads additional dex code at runtime " +
                        "(DexClassLoader/PathClassLoader/InMemoryDexClassLoader). " +
                        "Premium gates inside dynamically loaded code are not " +
                        "visible to this scan and cannot be patched statically.",
                    patchHint = "Use the generated Frida hooks or patch the " +
                        "runtime-dex payload directly; the loader call site " +
                        "itself is left untouched.",
                    steps = listOf(
                        "Find where the payload dex is loaded and dump it at runtime (Frida hook on DexClassLoader.loadClass / DexFile.loadDex).",
                        "Scan and patch the dumped dex, then rebuild the payload (or hook the loader to swap in the patched dex)."
                    ),
                    evidence = dynamicSite.evidence,
                    methodSignature = dynamicSite.signature + ":dynamic-dex",
                    dexEntry = entryByClassType[dynamicSite.classType] ?: ""
                )
            )
        }
    }

    // ---------------------------------------------------------------------
    // App-own detection
    // ---------------------------------------------------------------------

    internal fun detectAppRoots(apk: File, classTypes: List<String>): List<String> {
        val manifestStrings = readManifestStrings(apk)
        // The manifest `package` attribute is the app's own root, read
        // directly from the <manifest> element. Guessing it from the string
        // pool by class count is unreliable: a bundled library whose
        // components/permissions appear in the manifest (e.g. the
        // DynamicBilling vendor package, hundreds of classes) outcounts
        // the app's own package, and every readable app class
        // is then misclassified as third-party and dropped from the scan.
        val manifestRoot = readManifestPackage(apk)
            ?.split('.')
            ?.takeIf { it.size >= 2 }
            ?.take(2)
            ?.joinToString("/")
        if (manifestStrings.isNotEmpty()) {
            val best = manifestStrings
                .filter { it.length in 4..100 && MANIFEST_PACKAGE.matches(it) && !isKnownLibraryPackage(it) }
                .distinct()
                // A manifest string can be a package (the package attribute)
                // or a fully-qualified component class name. Apps whose code
                // lives in a vendor package different from the manifest
                // package (e.g. Lumii: package photo.editor... but all code
                // under com.camerasideas.*) only match via the class name's
                // package, so consider the full string, its package part,
                // and its two-segment root as candidates.
                .flatMap { s ->
                    val segments = s.split('.')
                    buildList {
                        add(s)
                        if (segments.size > 2) {
                            add(segments.dropLast(1).joinToString("."))
                            add(segments.take(2).joinToString("."))
                        }
                    }
                }
                .distinct()
                .map { pkg ->
                    val prefix = "L" + pkg.replace('.', '/') + "/"
                    pkg to classTypes.count { it.startsWith(prefix) }
                }
                .filter { it.second > 0 }
                .maxByOrNull { it.second }

            if (best != null) {
                val segments = best.first.split('.')
                val root = if (segments.size >= 2) {
                    segments.take(2).joinToString("/")
                } else {
                    best.first.replace('.', '/')
                }
                // Union: the real manifest package root always counts as
                // app-own, and the count winner stays included for apps
                // whose code lives under a vendor package (Lumii-style)
                // and for integral billing libraries (DynamicBilling
                // gates are findings in their own right).
                return listOfNotNull(manifestRoot, root).distinct()
            }
            if (manifestRoot != null) return listOf(manifestRoot)
        }

        // Fallback: dominant non-library two-segment package cluster.
        val counts = HashMap<String, Int>()
        for (type in classTypes) {
            if (LIBRARY_PREFIXES.any { type.startsWith(it) }) continue
            val parts = type.removePrefix("L").removeSuffix(";").split('/')
            if (parts.size < 2) continue
            val root = parts[0] + "/" + parts[1]
            counts[root] = (counts[root] ?: 0) + 1
        }
        return listOfNotNull(counts.maxByOrNull { it.value }?.key)
    }

    internal fun isAppOwn(classType: String, appRoots: List<String>): Boolean {
        if (LIBRARY_PREFIXES.any { classType.startsWith(it) }) return false
        if (appRoots.isEmpty()) return true
        if (appRoots.any { classType.startsWith("L$it/") }) return true
        return isObfuscatedClass(classType)
    }

    /** Obfuscated app classes look like La/a/b or Lo/release; SDKs keep readable packages. */
    private fun isObfuscatedClass(classType: String): Boolean {
        val parts = classType.removePrefix("L").removeSuffix(";").split('/')
        if (parts.isEmpty() || parts.any { it.isEmpty() }) return false
        if (parts.all { it.length <= 2 }) return true
        // Single-segment root-package classes with short lowercase/digit
        // names are R8 output too (e.g. Lumii's VipStateRepository renamed
        // Lo6a;/Lfla; per build); treating them as third-party filtered
        // the real gate out entirely. Readable default-package names like
        // "App" keep an uppercase letter and stay excluded.
        if (parts.size == 1) {
            val name = parts[0]
            return name.length <= 4 && name.none { it.isUpperCase() }
        }
        return parts.size <= 3 && parts[0].length <= 1
    }

    /**
     * True when any package segment of [dottedClass] names a premium
     * context (billing, subscribe, vip, premium, purchase, ...). Covers
     * obfuscated single-letter classes living in such packages, where the
     * class-name token check sees nothing.
     */
    internal fun hasPremiumPackageContext(dottedClass: String): Boolean =
        dottedClass.substringBeforeLast('.', "")
            .split('.')
            .filter { it.isNotEmpty() }
            .any { classHasContext(it) }

    /**
     * Class-level premium evidence pooled across all methods: any premium
     * string literal or billing-SDK touch anywhere in the class. Lets an
     * obfuscated state-holder class (single-letter name, no package context,
     * keys such as "vip_type" only referenced from its loader methods)
     * still expose its derived-state getters as candidates.
     */
    private fun classPremiumEvidence(
        cls: ClassDef,
        methods: List<Method>
    ): Pair<Boolean, Map<Int, List<Instruction>>> {
        var simpleBoolGetters = 0
        var gateNamedGetter = false
        var scannedInstructions = 0
        // Decoded instructions per method index, reused by the main pass so
        // each method's bytecode is decoded only once. Using the index avoids
        // constructing full method signatures during this prepass.
        val cache = HashMap<Int, List<Instruction>>()
        // Bound the extra scan: evidence is a hint, not worth minutes on
        // huge classes. Repository/model classes are small; cap both the
        // method count and total instructions examined.
        for ((methodIndex, method) in methods.withIndex()) {
            if (methodIndex >= 48 || scannedInstructions > 6000) break
            val impl = method.implementation ?: continue
            val instructions = try {
                impl.instructions.toList()
            } catch (_: Exception) {
                continue
            }
            cache[methodIndex] = instructions
            scannedInstructions += instructions.size
            var methodInvokes = false
            var methodFieldRead = false
            for (instr in instructions) {
                // opcode.name is already the lowercase smali spelling.
                val opName = instr.opcode.name
                if (opName.startsWith("invoke")) methodInvokes = true
                if (opName.startsWith("iget") || opName.startsWith("sget")) {
                    methodFieldRead = true
                }
                val ref = (instr as? ReferenceInstruction)?.reference ?: continue
                when (ref) {
                    is StringReference -> if (isPremiumString(ref.string)) return true to cache
                    is MethodReference -> {
                        // Paywall/billing SDK references (Stripe, RevenueCat,
                        // BillingClient, …) are deliberately NOT premium-root
                        // evidence here: the billing detectors
                        // (billingTouch / revenueCatTouch / adaptyTouch and
                        // the paywall sdkName mapping) classify those call
                        // sites as BILLING_GATE. Counting them as root
                        // evidence in this prepass would mark the class as a
                        // premium root and the type chain would report
                        // ROOT_GATE, hiding the more specific billing gate.
                    }
                    else -> {}
                }
            }
            // Entitlement-model shape: several zero-arg boolean/boxed
            // getters that only read a field (e.g. MemberAccount's many
            // getCan*/getHideAds getters), at least one gate-named.
            val ret = method.returnType.toString()
            if ((ret == "Z" || ret == BOXED_BOOLEAN) &&
                method.parameterTypes.isEmpty() &&
                instructions.size in 1..24 &&
                !methodInvokes && methodFieldRead
            ) {
                simpleBoolGetters++
                if (!gateNamedGetter && GATE_NAME_HINT.containsMatchIn(method.name)) {
                    gateNamedGetter = true
                }
                if (simpleBoolGetters >= 2 && gateNamedGetter) {
                    return true to cache
                }
            }
        }
        return (simpleBoolGetters >= 2 && gateNamedGetter) to cache
    }

    private fun classHasContext(simple: String): Boolean {
        for (match in CLASS_TOKEN_NAME.findAll(simple)) {
            val token = match.value.lowercase()
            if (token in CONTEXT_TOKENS ||
                token.startsWith("subscri") ||
                token.startsWith("purchas") ||
                token.startsWith("licen") ||
                token.startsWith("billing") ||
                token.startsWith("premium") ||
                token.startsWith("entitle")
            ) {
                return true
            }
        }
        return false
    }

    private fun isUiLikeClass(simple: String): Boolean =
        UI_CLASS_MARKERS.any { simple.contains(it) }

    private fun isKnownLibraryPackage(pkg: String): Boolean =
        NON_APP_PACKAGES.any { pkg.startsWith(it, ignoreCase = true) }

    // ---------------------------------------------------------------------
    // Binary AndroidManifest string-pool reader (no external deps)
    // ---------------------------------------------------------------------

    private fun readManifestStrings(apk: File): List<String> {
        return try {
            ZipFile(apk).use { zip ->
                val entry = zip.getEntry("AndroidManifest.xml") ?: return emptyList()
                val data = zip.getInputStream(entry).use { it.readBytes() }
                parseStringPool(data)
            }
        } catch (_: Exception) {
            emptyList()
        }
    }

    /**
     * Reads the `package` attribute of the `<manifest>` element from the
     * binary AndroidManifest, or null when it cannot be located. This is
     * the one string in the pool that unambiguously identifies the app's
     * own package; component class names and permission names of bundled
     * libraries share the pool and must not outvote it.
     */
    private fun readManifestPackage(apk: File): String? {
        return try {
            ZipFile(apk).use { zip ->
                val entry = zip.getEntry("AndroidManifest.xml") ?: return null
                val data = zip.getInputStream(entry).use { it.readBytes() }
                parseManifestPackage(data, parseStringPool(data))
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun parseManifestPackage(data: ByteArray, strings: List<String>): String? {
        fun u8(o: Int) = data[o].toInt() and 0xFF
        fun u16(o: Int) = u8(o) or (u8(o + 1) shl 8)
        fun u32(o: Int): Long = u16(o).toLong() or (u16(o + 2).toLong() shl 16)

        if (data.size < 8 || strings.isEmpty()) return null
        if (u16(0) != 0x0003) return null // must be a binary XML document

        var offset = u16(2)
        if (offset < 8) offset = 8
        while (offset + 8 <= data.size) {
            val type = u16(offset)
            val chunkSize = u32(offset + 4).toInt()
            if (chunkSize <= 0 || offset + chunkSize > data.size) break

            if (type == 0x0102) { // RES_XML_START_ELEMENT_TYPE
                // ResXMLTree_node (16 bytes), then ResXMLTree_attrExt:
                // ns(4) name(4) attributeStart(2) attributeSize(2)
                // attributeCount(2) ...
                val ext = offset + 16
                if (ext + 16 <= data.size) {
                    val nameIdx = u32(ext + 4).toInt()
                    if (strings.getOrNull(nameIdx) == "manifest") {
                        val attrStart = u16(ext + 8)
                        val attrSize = u16(ext + 10)
                        val attrCount = u16(ext + 12)
                        val attrsBase = ext + attrStart
                        if (attrSize >= 20 && attrsBase in 0 until data.size) {
                            for (i in 0 until attrCount) {
                                val a = attrsBase + i * attrSize
                                if (a + 20 > data.size) break
                                val attrNameIdx = u32(a + 4).toInt()
                                if (strings.getOrNull(attrNameIdx) != "package") continue
                                val raw = u32(a + 8)
                                if (raw != 0xFFFFFFFFL) {
                                    return strings.getOrNull(raw.toInt())
                                }
                                // Typed value: dataType 0x03 = string index.
                                if (u8(a + 15) == 0x03) {
                                    return strings.getOrNull(u32(a + 16).toInt())
                                }
                                return null
                            }
                        }
                        return null
                    }
                }
            }
            offset += chunkSize
        }
        return null
    }

    // Internal for direct regression tests of the untrusted-count guard.
    internal fun parseStringPool(data: ByteArray): List<String> {
        fun u8(o: Int) = data[o].toInt() and 0xFF
        fun u16(o: Int) = u8(o) or (u8(o + 1) shl 8)
        fun u32(o: Int): Long = u16(o).toLong() or (u16(o + 2).toLong() shl 16)

        if (data.size < 8) return emptyList()
        if (u16(0) != 0x0003) return emptyList() // must be a binary XML document

        var offset = u16(2)
        if (offset < 8) offset = 8

        while (offset + 8 <= data.size) {
            val type = u16(offset)
            val headerSize = u16(offset + 2)
            val chunkSize = u32(offset + 4).toInt()
            if (chunkSize <= 0 || offset + chunkSize > data.size) break

            if (type == 0x0001) { // RES_STRING_POOL_TYPE
                // stringCount is untrusted: never size an allocation from
                // it directly (a huge count OOMs before the loop's bounds
                // check can break). The offsets array must fit inside this
                // chunk (4 bytes per string), which bounds the count.
                val stringCountLong = u32(offset + 8)
                val maxStrings = ((chunkSize - headerSize).coerceAtLeast(0)) / 4
                if (stringCountLong > maxStrings.toLong()) return emptyList()
                val stringCount = stringCountLong.toInt()
                val flags = u32(offset + 16).toInt()
                val stringsStart = u32(offset + 20).toInt()
                val offsetsBase = offset + headerSize
                val dataBase = offset + stringsStart
                val utf8 = (flags and 0x100) != 0
                val out = ArrayList<String>(stringCount)

                for (i in 0 until stringCount) {
                    val offPos = offsetsBase + i * 4
                    if (offPos + 4 > data.size) break
                    val strOff = u32(offPos).toInt()
                    var p = dataBase + strOff
                    if (p < 0 || p >= data.size) {
                        out.add("")
                        continue
                    }

                    if (utf8) {
                        val len = u8(p)
                        p++
                        if (len and 0x80 != 0) {
                            u8(p) // second character-count byte; byteLen below is authoritative
                            p++
                        }
                        var byteLen = u8(p)
                        p++
                        if (byteLen and 0x80 != 0) {
                            byteLen = ((byteLen and 0x7F) shl 8) or u8(p)
                            p++
                        }
                        val end = minOf(data.size, p + byteLen)
                        out.add(String(data, p, end - p, Charsets.UTF_8))
                    } else {
                        var len = u16(p)
                        p += 2
                        if (len and 0x8000 != 0) {
                            len = ((len and 0x7FFF) shl 16) or u16(p)
                            p += 2
                        }
                        val end = minOf(data.size, p + len * 2)
                        out.add(String(data, p, end - p, Charsets.UTF_16LE))
                    }
                }
                return out
            }

            offset += chunkSize
        }
        return emptyList()
    }

    // ---------------------------------------------------------------------
    // Matching + analysis
    // ---------------------------------------------------------------------

    private fun isPremiumString(s: String): Boolean {
        if (s.length < 3 || s.length > 160) return false
        if (NEWSLETTER_HINT.containsMatchIn(s)) return false
        return PREMIUM_STRING.containsMatchIn(s)
    }

    private fun isBooleanReturn(type: String): Boolean =
        type == "Z" || type == BOXED_BOOLEAN

    private fun isPremiumFieldName(name: String, classContext: Boolean): Boolean {
        if (PREMIUM_FIELD.containsMatchIn(name)) return true
        return classContext && GENERIC_GATE_FIELD.matches(name)
    }

    private fun isCoroutineGateName(name: String): Boolean {
        val stem = name
            .removeSuffix("Flow")
            .removeSuffix("StateFlow")
            .removeSuffix("SharedFlow")
        if (strongNameMatch(stem, "Z")) return true
        if (!(stem.startsWith("is") || stem.startsWith("has") ||
                stem.startsWith("get") || stem.startsWith("check"))
        ) return false
        val lower = stem.lowercase()
        return lower.contains("premium") || lower.contains("vip") ||
            lower.contains("subscription") || lower.contains("subscri") ||
            lower.contains("license") || lower.contains("licence") ||
            lower.contains("purchase") || lower.contains("entitle") ||
            lower.contains("paywall") || lower.contains("unlock") ||
            lower.contains("trial")
    }

    /**
     * Finds a `const/4 vX, 0x0` immediately followed by an iput/sput-boolean
     * that writes vX, and only when that register feeds exactly one boolean
     * field write. Conservative on purpose: flipping a shared constant could
     * change unrelated fields.
     */
    /**
     * BuildConfig <clinit> premium flag: a sput-boolean of constant 0 into a
     * premium-named static boolean field of this *BuildConfig class. Unlike
     * detectBooleanFieldWrite there is no single-use register guard (AGP
     * reuses registers across fields); the const immediately preceding the
     * sput into the same register still pins the flipped site.
     */
    private fun detectBuildConfigFieldWrite(
        instructions: List<Instruction>,
        classType: String
    ): BooleanFieldWrite? {
        for (i in 1 until instructions.size) {
            val put = instructions[i]
            if (put.opcode != Opcode.SPUT_BOOLEAN &&
                put.opcode != Opcode.SPUT
            ) {
                continue
            }
            val prev = instructions[i - 1]
            val prevNarrow = prev as? NarrowLiteralInstruction ?: continue
            val prevOne = prev as? OneRegisterInstruction ?: continue
            if (prevNarrow.narrowLiteral != 0) continue
            if (prev.opcode != Opcode.CONST_4 && prev.opcode != Opcode.CONST_16) continue
            val valueRegister = (put as? OneRegisterInstruction)?.registerA ?: continue
            if (valueRegister != prevOne.registerA) continue
            val ref = (put as? ReferenceInstruction)?.reference as? FieldReference
                ?: continue
            if (ref.definingClass != classType) continue
            if (!PREMIUM_FIELD.containsMatchIn(ref.name)) continue
            val owner = ref.definingClass.removePrefix("L").removeSuffix(";")
                .replace('/', '.')
            return BooleanFieldWrite(
                constIndex = i - 1,
                register = prevOne.registerA,
                fieldName = ref.name,
                fieldRef = "$owner.${ref.name}",
                isInt = put.opcode == Opcode.SPUT
            )
        }
        return null
    }

    /**
     * Annotation strings inherited from overridden supertype methods
     * (Room-generated _Impl dispatchers carry none of their own; the @Query
     * sits on the abstract DAO / interface method). Breadth-first over the
     * supertype closure, depth <= 3, matching by exact method signature.
     */
    private fun inheritedAnnotationStrings(
        classType: String,
        method: Method,
        superTypes: Map<String, List<String>>,
        annotationBySignature: Map<String, List<String>>
    ): List<String> {
        val out = ArrayList<String>()
        val seen = HashSet<String>()
        var frontier = superTypes[classType].orEmpty()
        var depth = 0
        while (frontier.isNotEmpty() && depth < 3) {
            val next = ArrayList<String>()
            for (superType in frontier) {
                if (!seen.add(superType)) continue
                annotationBySignature[signatureOf(superType, method)]?.let { out.addAll(it) }
                next.addAll(superTypes[superType].orEmpty())
            }
            frontier = next
            depth++
        }
        return out
    }

    private fun detectBooleanFieldWrite(instructions: List<Instruction>): BooleanFieldWrite? {
        for (i in 1 until instructions.size) {
            val put = instructions[i]
            val isBoolPut = put.opcode == Opcode.IPUT_BOOLEAN ||
                put.opcode == Opcode.SPUT_BOOLEAN
            val isIntPut = put.opcode == Opcode.IPUT || put.opcode == Opcode.SPUT
            if (!isBoolPut && !isIntPut) continue
            val prev = instructions[i - 1]
            val prevOpcode = prev.opcode
            val prevNarrow = prev as? NarrowLiteralInstruction ?: continue
            val prevOne = prev as? OneRegisterInstruction ?: continue
            if (prevNarrow.narrowLiteral != 0) continue
            if (prevOpcode != Opcode.CONST_4 && prevOpcode != Opcode.CONST_16) continue

            val valueRegister = (put as? OneRegisterInstruction)?.registerA ?: continue
            if (valueRegister != prevOne.registerA) continue

            val uses = instructions.count {
                (it.opcode == Opcode.IPUT_BOOLEAN || it.opcode == Opcode.SPUT_BOOLEAN ||
                    it.opcode == Opcode.IPUT || it.opcode == Opcode.SPUT) &&
                    it is OneRegisterInstruction && it.registerA == prevOne.registerA
            }
            if (uses != 1) continue

            val ref = (put as? ReferenceInstruction)?.reference as? FieldReference ?: continue
            // Int writes only count for entitlement-state-like fields
            // (entitlementState, premiumState, ...); boolean writes keep the
            // existing behaviour. Int state 0/1 mirrors enum ordinals such as
            // FREE(0)/PREMIUM(1), so flipping the written 0 to 1 selects the
            // premium state until a refresh overwrites it from the server.
            if (isIntPut && (ref.type != "I" ||
                !PREMIUM_FIELD.containsMatchIn(ref.name))
            ) {
                continue
            }
            val owner = ref.definingClass.removePrefix("L").removeSuffix(";").replace('/', '.')
            return BooleanFieldWrite(
                constIndex = i - 1,
                register = prevOne.registerA,
                fieldName = ref.name,
                fieldRef = "$owner.${ref.name}",
                isInt = isIntPut
            )
        }
        return null
    }

    private data class SetterInfo(
        val index: Int,
        val paramRegister: Int,
        val name: String,
        val fieldRef: String,
        val isPrefs: Boolean
    )

    /**
     * String value feeding [keyRegister] at [invokeIndex], resolving the
     * shapes obfuscators and Kotlin templates produce: a direct const-string
     * (including const-string/jumbo), a move chain, a StringBuilder
     * append sequence, a String.concat, or a Base64 literal decoded by an
     * android/util/Base64 or java.util.Base64 call just before use.
     * Returns null when the register's first write is none of those.
     */

    /** Rebuilds a string produced by the invoke at [producerIndex]. */

    /**
     * Decodes a Base64 literal to text when it is well-formed and decodes
     * to printable ASCII; null otherwise. Pure Kotlin (no platform Base64)
     * so it behaves identically on device and in JVM tests. Accepts the
     * standard and URL-safe alphabets, with or without padding.
     */

    /**
     * Distinct string values near [centerIndex] (±[radius] instructions):
     * raw const-strings, their Base64 decodings, and adjacent-fragment
     * joins — the local evidence windowed detection attributes calls to.
     */

    /**
     * Literal-false SharedPreferences write under a premium-looking key:
     * `const-string vKey, "is_premium"; const/4 vVal, 0x0; putBoolean(vKey, vVal)`.
     */
    /**
     * Index of a `const/4|16 register, 0` load feeding the register used at
     * [index], scanning backwards past a conditional const-1 load (the
     * premium-true branch) to the default-false initialisation. Stops at
     * any other write to the register. -1 when the value does not provably
     * come from a literal false load within the window.
     */
    private fun findZeroConstBefore(
        instructions: List<Instruction>,
        index: Int,
        register: Int
    ): Int {
        var j = index - 1
        val floor = maxOf(0, index - 16)
        while (j >= floor) {
            val ins = instructions[j]
            val one = ins as? OneRegisterInstruction
            val narrow = ins as? NarrowLiteralInstruction
            if (one != null && narrow != null && one.registerA == register &&
                (ins.opcode == Opcode.CONST_4 || ins.opcode == Opcode.CONST_16)
            ) {
                if (narrow.narrowLiteral == 0) return j
                // Conditional true load: keep scanning for the default false.
            } else if (writesRegister(ins, register)) {
                return -1
            }
            j--
        }
        return -1
    }

    private fun writesRegister(ins: Instruction, register: Int): Boolean = when (ins) {
        is OneRegisterInstruction -> ins.registerA == register
        is TwoRegisterInstruction -> ins.registerA == register
        is ThreeRegisterInstruction -> ins.registerA == register
        else -> false
    }

    /**
     * Premium-looking storage key used with Map.containsKey/get or
     * SharedPreferences.contains, e.g. `map.containsKey("subRecord")`.
     * Returns the key on a match.
     */
    private fun detectMapPremiumKey(instructions: List<Instruction>): String? {
        for (i in instructions.indices) {
            val ins = instructions[i]
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference
                ?: continue
            val isMapLookup = (ref.definingClass == "Ljava/util/Map;" ||
                ref.definingClass == "Ljava/util/HashMap;") &&
                (ref.name == "containsKey" || ref.name == "get")
            val isPrefsContains =
                ref.definingClass == "Landroid/content/SharedPreferences;" &&
                    ref.name == "contains"
            if (!isMapLookup && !isPrefsContains) continue
            val regs = invokeArgRegisters(ins) ?: continue
            if (regs.size < 2) continue
            val key = StringResolution.stringKeyBefore(instructions, i, regs[1]) ?: continue
            if (PREMIUM_FIELD.containsMatchIn(key)) return key
        }
        return null
    }

    /**
     * Map.containsKey(productId) where the key register was loaded from a
     * billing ProductDetails string getter just before the lookup — the
     * purchase-page owned-vs-subscribe decision (DynamicBilling pattern).
     */
    private fun detectPurchaseMapKey(instructions: List<Instruction>): Boolean {
        for (i in instructions.indices) {
            val ins = instructions[i]
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference
                ?: continue
            val isContainsKey = (ref.definingClass == "Ljava/util/Map;" ||
                ref.definingClass == "Ljava/util/HashMap;") && ref.name == "containsKey"
            if (!isContainsKey) continue
            val regs = invokeArgRegisters(ins) ?: continue
            if (regs.size < 2) continue
            var j = i - 1
            val floor = maxOf(0, i - 6)
            while (j >= floor) {
                val prev = instructions[j]
                // Loose fallback: the key register was just produced by any
                // invoke's move-result (the product-id call pattern above
                // with an obfuscated/renamed billing API surface).
                val prevOne = prev as? OneRegisterInstruction
                if (prevOne != null && prevOne.registerA == regs[1] &&
                    prev.opcode.name.startsWith("move-result") &&
                    j - 1 >= floor &&
                    instructions[j - 1].opcode.name.startsWith("invoke")
                ) {
                    return true
                }
                val prevRef = (prev as? ReferenceInstruction)?.reference as? MethodReference
                if (prevRef != null &&
                    prevRef.returnType.toString() == "Ljava/lang/String;" &&
                    prevRef.definingClass.contains("billingclient", ignoreCase = true) &&
                    prev.opcode.name.startsWith("invoke")
                ) {
                    val result = instructions.getOrNull(j + 1) as? OneRegisterInstruction
                    if (result != null && result.registerA == regs[1]) {
                        return true
                    }
                }
                j--
            }
        }
        // Fallback: any Map.containsKey lookup inside a billing class is a
        // purchase-state decision (key derivation varies by library version
        // and obfuscation). The caller already restricts to /billing/ classes.
        for (ins in instructions) {
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference
                ?: continue
            if ((ref.definingClass == "Ljava/util/Map;" ||
                    ref.definingClass == "Ljava/util/HashMap;") &&
                ref.name == "containsKey"
            ) {
                return true
            }
        }
        // Last resort: string form of the reference (immune to API-shape
        // quirks in definingClass/name accessors across dexlib2 versions).
        for (ins in instructions) {
            val ref = (ins as? ReferenceInstruction)?.reference ?: continue
            if (ref.toString().contains("containsKey")) return true
        }
        return false
    }

    /**
     * Literal-false storage write under a premium key across backends:
     * `SharedPreferences.Editor.putBoolean(key, false)`,
     * `MMKV.encode(key, false)`, `Hawk.put(key, false)` and
     * `Paper.book().write(key, false)`. Returns the write to flip.
     * Register layouts follow the 35c slots: virtual writes are
     * (receiver, key, value); Hawk.put is static (key, value).
     */
    /**
     * Resolves a DataStore boolean preference key name: scans backwards for
     * a `booleanPreferencesKey("name")` invoke whose move-result-object
     * landed in [keyRegister], then resolves its string argument.
     */
    private fun dataStoreKeyNameBefore(
        instructions: List<Instruction>,
        index: Int,
        keyRegister: Int
    ): String? {
        for (j in index - 1 downTo 0) {
            val ins = instructions[j]
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference
                ?: continue
            if (ref.name != "booleanPreferencesKey") continue
            val regs = invokeArgRegisters(ins) ?: continue
            if (regs.isEmpty()) continue
            val next = instructions.getOrNull(j + 1) as? OneRegisterInstruction
            if (next == null || next.registerA != keyRegister) continue
            if (instructions[j + 1].opcode != Opcode.MOVE_RESULT_OBJECT) continue
            return StringResolution.stringKeyBefore(instructions, j, regs[0])
        }
        return null
    }

    private fun detectPrefWrite(instructions: List<Instruction>): BooleanFieldWrite? {
        for (i in instructions.indices) {
            val ins = instructions[i]
            if (ins !is ReferenceInstruction) continue
            val ref = ins.reference as? MethodReference ?: continue
            val dc = ref.definingClass
            val backend: String
            val keySlot: Int
            val valueSlot: Int
            val objectValue: Boolean
            var dataStoreKey = false
            when {
                dc == "Landroid/content/SharedPreferences\$Editor;" &&
                    ref.name == "putBoolean" -> {
                    backend = "SharedPreferences"; keySlot = 1; valueSlot = 2; objectValue = false
                }
                dc.startsWith("Lcom/tencent/mmkv/") && ref.name == "encode" &&
                    ref.parameterTypes.map { it.toString() } ==
                    listOf("Ljava/lang/String;", "Z") -> {
                    backend = "MMKV"; keySlot = 1; valueSlot = 2; objectValue = false
                }
                dc.startsWith("Lcom/tencent/mmkv/") && ref.name == "encode" &&
                    ref.parameterTypes.map { it.toString() } ==
                    listOf("Ljava/lang/String;", "Ljava/lang/Boolean;") -> {
                    backend = "MMKV"; keySlot = 1; valueSlot = 2; objectValue = true
                }
                dc.startsWith("Lcom/orhanobut/hawk/") && ref.name == "put" -> {
                    backend = "Hawk"; keySlot = 0; valueSlot = 1; objectValue = true
                }
                dc == "Lio/paperdb/Book;" && ref.name == "write" -> {
                    backend = "Paper"; keySlot = 1; valueSlot = 2; objectValue = true
                }
                // DataStore Preferences write: MutablePreferences.set/put
                // (Preferences.Key, boxed value). The key register holds a
                // Key object built by booleanPreferencesKey("..."), resolved
                // by dataStoreKeyNameBefore below.
                dc == "Landroidx/datastore/preferences/core/MutablePreferences;" &&
                    (ref.name == "set" || ref.name == "put") &&
                    ref.parameterTypes.size == 2 -> {
                    backend = "DataStore"; keySlot = 1; valueSlot = 2; objectValue = true
                    dataStoreKey = true
                }
                else -> continue
            }
            val regs = invokeArgRegisters(ins) ?: continue
            if (regs.size < valueSlot + 1) continue
            val key = if (dataStoreKey) {
                dataStoreKeyNameBefore(instructions, i, regs[keySlot]) ?: continue
            } else {
                StringResolution.stringKeyBefore(instructions, i, regs[keySlot]) ?: continue
            }
            if (!PREMIUM_FIELD.containsMatchIn(key)) continue
            if (i == 0) continue
            val valueReg = regs[valueSlot]
            val loadIndex = if (objectValue) {
                findFalseLoadBefore(instructions, i, valueReg)
            } else {
                findZeroConstBefore(instructions, i, valueReg)
            }
            if (loadIndex < 0) continue
            return BooleanFieldWrite(
                constIndex = loadIndex,
                register = valueReg,
                fieldName = key,
                fieldRef = "$backend.$key"
            )
        }
        return null
    }

    /**
     * Index of a literal-false load (const 0 or sget Boolean.FALSE) feeding
     * [register] within the preceding 16 instructions, stopping at any
     * other write. -1 when the value does not provably come from false.
     */
    private fun findFalseLoadBefore(
        instructions: List<Instruction>,
        index: Int,
        register: Int
    ): Int {
        var j = index - 1
        val floor = maxOf(0, index - 16)
        while (j >= floor) {
            val ins = instructions[j]
            val one = ins as? OneRegisterInstruction
            if (one != null && one.registerA == register) {
                if (ins.opcode == Opcode.SGET_OBJECT) {
                    val ref = (ins as? ReferenceInstruction)?.reference as? FieldReference
                    if (ref != null && ref.definingClass == BOXED_BOOLEAN &&
                        ref.name == "FALSE" && ref.type == BOXED_BOOLEAN
                    ) {
                        return j
                    }
                    return -1
                }
                val narrow = ins as? NarrowLiteralInstruction
                if (narrow != null &&
                    (ins.opcode == Opcode.CONST_4 || ins.opcode == Opcode.CONST_16)
                ) {
                    return if (narrow.narrowLiteral == 0) j else -1
                }
                return -1
            }
            j--
        }
        return -1
    }

    /**
     * Boolean setter storing its parameter into a premium field or prefs key.
     * Forcing the stored value to true survives refreshes that call the
     * setter with false (billing/server sync), unlike a one-time field flip.
     */
    private fun detectSetterForce(
        method: Method,
        classType: String,
        classContext: Boolean,
        instructions: List<Instruction>,
        impl: org.jf.dexlib2.iface.MethodImplementation?
    ): SetterInfo? {
        if (impl == null || instructions.size > 60) return null
        val ret = method.returnType.toString()
        if (ret != "V" && ret != classType) return null
        val isStatic = (method.accessFlags and 0x8) != 0
        var totalWidth = if (isStatic) 0 else 1
        for (p in method.parameterTypes) {
            val t = p.toString()
            totalWidth += if (t == "J" || t == "D") 2 else 1
        }
        var reg = impl.registerCount - totalWidth
        if (reg < 0) return null
        if (!isStatic) reg++
        var paramRegister = -1
        for (p in method.parameterTypes) {
            val t = p.toString()
            if (t == "Z") paramRegister = reg
            reg += if (t == "J" || t == "D") 2 else 1
        }
        if (paramRegister < 0) return null

        for (i in instructions.indices) {
            val ins = instructions[i]
            if ((ins.opcode == Opcode.IPUT_BOOLEAN || ins.opcode == Opcode.SPUT_BOOLEAN) &&
                ins is OneRegisterInstruction && ins.registerA == paramRegister &&
                ins is ReferenceInstruction
            ) {
                val ref = ins.reference as? FieldReference ?: continue
                if (ref.type != "Z") continue
                if (!PREMIUM_FIELD.containsMatchIn(ref.name) &&
                    !(classContext && GENERIC_GATE_FIELD.matches(ref.name)) &&
                    // Billing-model purchase flags (e.g. DynamicFeature's
                    // obfuscated boolean field): the setter's only job is
                    // recording purchase state from the billing sync.
                    !(classContext && classType.contains("/billing/", ignoreCase = true))
                ) {
                    continue
                }
                val owner = ref.definingClass.removePrefix("L").removeSuffix(";")
                    .replace('/', '.')
                return SetterInfo(i, paramRegister, ref.name, "$owner.${ref.name}", false)
            }
            if (ins is ReferenceInstruction) {
                val ref = ins.reference as? MethodReference ?: continue
                val isPrefsPut = ref.definingClass ==
                    "Landroid/content/SharedPreferences\$Editor;" && ref.name == "putBoolean"
                // MMKV.encode(key, value) has the same (receiver, key, value)
                // layout with a primitive boolean, so the same forced-true
                // insert works for setters that persist through MMKV.
                val isMmkvEncode = ref.definingClass.startsWith("Lcom/tencent/mmkv/") &&
                    ref.name == "encode" &&
                    ref.parameterTypes.map { it.toString() } ==
                    listOf("Ljava/lang/String;", "Z")
                if (!isPrefsPut && !isMmkvEncode) continue
                val regs = invokeArgRegisters(ins) ?: continue
                if (regs.size < 3 || regs[2] != paramRegister) continue
                val key = StringResolution.stringKeyBefore(instructions, i, regs[1]) ?: continue
                if (!PREMIUM_FIELD.containsMatchIn(key)) continue
                val backend = if (isMmkvEncode) "MMKV" else "SharedPreferences"
                return SetterInfo(i, paramRegister, key, "$backend.$key", true)
            }
        }
        return null
    }

    /**
     * Detects `JSONObject.optBoolean(key, false)` / `optInt(key, 0)` where
     * the default literal is false/0 and the key looks premium-related.
     * Flipping that default to true/1 makes the local JSON parse start
     * entitled even if the server field is missing.
     */
    private fun detectJsonDefaultFlip(instructions: List<Instruction>): String? {
        for (i in instructions.indices) {
            val ins = instructions[i]
            if (ins !is ReferenceInstruction) continue
            val ref = ins.reference as? MethodReference ?: continue
            if (ref.definingClass != "Lorg/json/JSONObject;" ||
                !JSON_OPT_METHOD.containsMatchIn(ref.name)
            ) {
                continue
            }
            val regs = invokeArgRegisters(ins) ?: continue
            if (regs.size < 3) continue
            val key = StringResolution.stringKeyBefore(instructions, i, regs[1]) ?: continue
            if (!PREMIUM_FIELD.containsMatchIn(key)) continue
            // The default-value register is the third invoke argument
            // (receiver, key, default), the same layout as
            // SharedPreferences.Editor.putBoolean(key, value).
            val defaultReg = regs[2]
            if (i == 0) continue
            val prev = instructions[i - 1]
            val prevOne = prev as? OneRegisterInstruction ?: continue
            val prevNarrow = prev as? NarrowLiteralInstruction ?: continue
            if (prevOne.registerA != defaultReg) continue
            if (prev.opcode != Opcode.CONST_4 && prev.opcode != Opcode.CONST_16) continue
            if (prevNarrow.narrowLiteral != 0) continue
            return key
        }
        return null
    }

    /**
     * Detects a storage read with a literal-false default under a
     * premium-looking key: `getBoolean(key, false)` on SharedPreferences /
     * EncryptedSharedPreferences, `MMKV.decodeBool(key, false)`,
     * `Hawk.get(key, false)` and `Paper.read(key, false)`. Flipping the
     * default to true makes the read start entitled when the key was
     * never written; a stored true value is unaffected either way.
     * Register layouts follow the 35c slots: virtual reads are
     * (receiver, key, default); Hawk.get is static (key, default).
     */
    private fun detectPrefReadDefaultFlip(instructions: List<Instruction>): String? {
        for (i in instructions.indices) {
            val ins = instructions[i]
            if (ins !is ReferenceInstruction) continue
            val ref = ins.reference as? MethodReference ?: continue
            val dc = ref.definingClass
            val keySlot: Int
            val defaultSlot: Int
            val objectDefault: Boolean
            when {
                (dc == "Landroid/content/SharedPreferences;" ||
                    dc.contains("EncryptedSharedPreferences")) &&
                    ref.name == "getBoolean" &&
                    ref.returnType.toString() == "Z" -> {
                    keySlot = 1; defaultSlot = 2; objectDefault = false
                }
                dc.startsWith("Lcom/tencent/mmkv/") && ref.name == "decodeBool" &&
                    ref.returnType.toString() == "Z" -> {
                    keySlot = 1; defaultSlot = 2; objectDefault = false
                }
                dc.startsWith("Lcom/orhanobut/hawk/") && ref.name == "get" -> {
                    keySlot = 0; defaultSlot = 1; objectDefault = true
                }
                dc == "Lio/paperdb/Book;" && ref.name == "read" -> {
                    keySlot = 1; defaultSlot = 2; objectDefault = true
                }
                else -> continue
            }
            val regs = invokeArgRegisters(ins) ?: continue
            if (regs.size < defaultSlot + 1) continue
            val key = StringResolution.stringKeyBefore(instructions, i, regs[keySlot]) ?: continue
            if (!PREMIUM_FIELD.containsMatchIn(key)) continue
            if (i == 0) continue
            val defaultReg = regs[defaultSlot]
            val found = if (objectDefault) {
                findFalseLoadBefore(instructions, i, defaultReg) >= 0
            } else {
                findZeroConstBefore(instructions, i, defaultReg) >= 0
            }
            if (!found) continue
            return key
        }
        return null
    }

    /**
     * Pure boolean getter delegating to a boolean preference loader under a
     * premium-looking key: `return loadSavedPreferencesBoolean(ctx, "APP_PURCHASED_STATUS")`.
     * Direct `SharedPreferences.getBoolean` detection misses this wrapper form
     * (the key literal lives in the caller, the loader in a helper class), yet
     * the wrapper method is exactly the gate callers branch on. Returns the
     * premium key when any operand register of a boolean-loader invoke was
     * loaded with a premium-looking string literal just before the call.
     */
    internal fun detectPrefWrapperGate(instructions: List<Instruction>): String? {
        for (i in instructions.indices) {
            val ins = instructions[i]
            if (ins !is ReferenceInstruction) continue
            val ref = ins.reference as? MethodReference ?: continue
            val ret = ref.returnType.toString()
            if (ret != "Z" && ret != BOXED_BOOLEAN) continue
            if (!PREF_WRAPPER_NAME.containsMatchIn(ref.name)) continue
            val regs = invokeArgRegisters(ins) ?: continue
            if (regs.isEmpty()) continue
            for (reg in regs.take(3)) {
                val key = StringResolution.stringKeyBefore(instructions, i, reg) ?: continue
                if (PREMIUM_FIELD.containsMatchIn(key)) return key
            }
        }
        return null
    }

    /** Reactive value-holder types whose getValue() exposes a boolean state. */

    /**
     * Boolean accessor delegating to a reactive holder: returns Z/boxed and
     * reads StateFlow/LiveData/Rx `getValue()`. The generic boolean
     * strategies already force such accessors true; this flag mainly ensures
     * candidacy/scoring and describes the finding accurately.
     */

    /**
     * Reactive premium holder forced false at a specific site:
     * `MutableStateFlow(false)` construction in a premium-context class,
     * `liveData.setValue/postValue(false)` on a premium-named field, or
     * `subject.onNext(Boolean.FALSE)` on a premium-named subject field.
     */



    /**
     * True when the holder constructed at [invokeIndex] (receiver register
     * [register]) is stored into a premium-named field within the next few
     * instructions. Atomic constructors in SDK internals (Firebase/Okio
     * guards) store into obfuscated fields and must never be flipped.
     */

    /**
     * True when the `mutableStateOf` result produced at [invokeIndex] is
     * moved into a register that is stored into a premium-named field
     * within the next few instructions.
     */


    /** Field name loaded into [register] by the nearest preceding iget/sget-object, if that is its first touch. */

    /**
     * Detects a String-keyed boolean wrapper over a feature-flag / remote-config SDK
     * (`getBoolean(key)`) where the key looks premium-related. Forcing it true unlocks the
     * feature behind that flag even when the server flag is off.
     */
    private fun detectFeatureFlagSdkWrapper(
        method: Method,
        instructions: List<Instruction>
    ): String? {
        val ret = method.returnType.toString()
        if (ret != "Z" && ret != BOXED_BOOLEAN) return null
        // String-keyed getters: getBoolean(key), checkGate(key),
        // boolVariation(key, default), ... — the key is the first parameter.
        if (method.parameterTypes.isEmpty() ||
            method.parameterTypes[0].toString() != "Ljava/lang/String;")
        {
            return null
        }
        for (i in instructions.indices) {
            val ins = instructions[i]
            if (ins !is ReferenceInstruction) continue
            val ref = ins.reference as? MethodReference ?: continue
            if (!FEATURE_FLAG_SDK.any { ref.definingClass.startsWith(it) }) continue
            if (ref.name !in FEATURE_FLAG_METHODS) continue
            val regs = invokeArgRegisters(ins) ?: continue
            if (regs.size < 2) continue
            // The key register is whichever of the first three argument
            // registers carries the String argument.
            var key: String? = null
            for (reg in regs.take(3)) {
                key = StringResolution.stringKeyBefore(instructions, i, reg)
                if (key != null) break
            }
            if (key == null) continue
            if (!PREMIUM_FIELD.containsMatchIn(key)) continue
            return key
        }
        return null
    }

    /**
     * Boolean methods named like UI-display predicates (`showLock`,
     * `shouldShowPaywall`, `isShowingAd`, `displayBanner`): returning true
     * means "show this UI", so force-true patching would display lock
     * screens, paywalls and ads instead of unlocking anything. They are
     * never delegate gates and never auto-selected.
     */
    /** Delegates to [StringResolution.decodeBase64TextOrNull] (kept for callers/tests). */
    internal fun decodeBase64TextOrNull(value: String): String? =
        StringResolution.decodeBase64TextOrNull(value)

    internal fun isUiShowPredicateName(name: String): Boolean {
        val lower = name.lowercase()
        // "show" anywhere (showLock, shouldShowAds, canShowLock,
        // isShowingPaywall) marks display semantics; so does a leading
        // "display" (displayBanner). Conservative by design: such a
        // boolean is at most left unchecked for manual review.
        return lower.contains("show") || lower.startsWith("display")
    }

    private fun strongNameMatch(name: String, returnType: String): Boolean {
        for (pattern in STRONG_NAMES) {
            if (name.equals(pattern, ignoreCase = true)) return true
            if (isBooleanReturn(returnType) && name.length > pattern.length &&
                name.startsWith(pattern, ignoreCase = true)
            ) {
                val next = name[pattern.length]
                if (next.isUpperCase() || next == '_' || next.isDigit()) return true
            }
        }
        return false
    }

    /**
     * Finds a boolean-test branch (if-eqz/if-nez on a field/invoke boolean)
     * where exactly one side looks paywall-ish (paywall/subscription/
     * upgrade/startActivity references). Records the instruction index and
     * whether execution should skip the branch (paywall is the target) or
     * always take it (paywall is the fallthrough). Direction is decided by
     * content, never by blind inversion.
     */
    private fun detectBranchFlip(instructions: List<Instruction>, body: Body) {
        fun blockIsPaywallish(from: Int): Boolean {
            val end = minOf(instructions.size, from + 16)
            for (j in from until end) {
                val ins = instructions[j]
                if (ins !is ReferenceInstruction) continue
                val ref = ins.reference
                val hit = when (ref) {
                    is MethodReference -> {
                        val dc = ref.definingClass
                        val name = ref.name
                        dc.contains("paywall", true) || name.contains("paywall", true) ||
                            dc.contains("subscription", true) ||
                            name.contains("subscription", true) ||
                            dc.contains("upgrade", true) ||
                            name.contains("upgrade", true) ||
                            name.contains("startactivity", true)
                    }
                    is StringReference -> ref.string.contains("paywall", true) ||
                        ref.string.contains("subscription", true) ||
                        ref.string.contains("upgrade", true) ||
                        ref.string.contains("startactivity", true)
                    else -> false
                }
                if (hit) return true
            }
            return false
        }

        var boolReg = -1
        var boolRegAt = -99
        // Instruction code offsets computed from code-unit widths (the
        // Instruction interface has no codeOffset accessor).
        val offsets = IntArray(instructions.size)
        var runningOffset = 0
        for (i in instructions.indices) {
            offsets[i] = runningOffset
            runningOffset += instructions[i].codeUnits
        }
        for ((index, instr) in instructions.withIndex()) {
            when (instr.opcode) {
                Opcode.IGET_BOOLEAN, Opcode.SGET_BOOLEAN -> {
                    boolReg = (instr as? OneRegisterInstruction)?.registerA ?: -1
                    boolRegAt = index
                }
                Opcode.MOVE_RESULT, Opcode.MOVE_RESULT_OBJECT -> {
                    val prev = instructions.getOrNull(index - 1)
                    val prevRef = (prev as? ReferenceInstruction)?.reference as? MethodReference
                    if (prev != null && prevRef != null &&
                        (prevRef.returnType == "Z" || prevRef.returnType == BOXED_BOOLEAN)
                    ) {
                        boolReg = (instr as? OneRegisterInstruction)?.registerA ?: -1
                        boolRegAt = index
                    }
                }
                else -> Unit
            }
            if ((instr.opcode == Opcode.IF_EQZ || instr.opcode == Opcode.IF_NEZ) &&
                boolReg >= 0 && index - boolRegAt in 1..4 &&
                instr is Instruction21t && instr.registerA == boolReg
            ) {
                val branchOffset = offsets[index]
                // Instruction21t carries its branch target as a code-unit
                // offset (OffsetInstruction), not a literal: casting to
                // NarrowLiteralInstruction here always yielded null, so no
                // BRANCH_FLIP candidate was ever detected.
                val delta = (instr as? OffsetInstruction)?.codeOffset ?: continue
                val targetOffset = branchOffset + delta
                val targetIndex = offsets.binarySearch(targetOffset)
                if (targetIndex < 0) continue
                val targetPaywall = blockIsPaywallish(targetIndex)
                val fallPaywall = blockIsPaywallish(index + 1)
                if (targetPaywall == fallPaywall) continue
                body.branchFlipIndex = index
                // Paywall on the taken side -> never jump (nop). Paywall in
                // fallthrough -> always jump to the target.
                body.branchTakeTarget = fallPaywall
                return
            }
        }
    }

    internal fun analyzeBody(instructions: List<Instruction>): Body {
        val body = Body(instrCount = instructions.size)

        instructions.forEachIndexed { index, instr ->
            // Opcode.name is already the lowercase smali spelling
            // ("move-exception", hyphen), not the enum constant name.
            val opcode = instr.opcode
            val code = opcode.name

            if (instr is NarrowLiteralInstruction && code.startsWith("const")) {
                when (instr.narrowLiteral) {
                    1 -> {
                        body.hasConstTrue = true
                        body.constLine = index
                        body.constRegister = (instr as? OneRegisterInstruction)?.registerA ?: -1
                    }
                    0 -> {
                        body.hasConstFalse = true
                        body.constLine = index
                        body.constRegister = (instr as? OneRegisterInstruction)?.registerA ?: -1
                    }
                }
            }

            if (code.startsWith("return")) body.hasReturn = true
            if (code.startsWith("if")) body.hasBranch = true
            if (code == "move-exception" || code.startsWith("goto")) body.hasObfuscation = true

            if (body.boolFieldRead == null &&
                (opcode == Opcode.IGET_BOOLEAN || opcode == Opcode.SGET_BOOLEAN) &&
                instr is ReferenceInstruction
            ) {
                val ref = instr.reference as? FieldReference
                if (ref != null) {
                    val owner = ref.definingClass.removePrefix("L").removeSuffix(";").replace('/', '.')
                    body.boolFieldRead = "$owner.${ref.name}"
                }
            }

            if (!body.hasNetworkCall && code.startsWith("invoke") &&
                instr is ReferenceInstruction
            ) {
                val ref = instr.reference
                val hit = if (ref is MethodReference) {
                    val dc = ref.definingClass
                    val name = ref.name
                    dc.contains("http", true) || name.contains("http", true) ||
                        dc.contains("socket", true) || name.contains("socket", true) ||
                        dc.contains("okhttp", true) || dc.contains("retrofit", true) ||
                        dc.contains("landroid/net/", true) || dc.contains("ljava/net/", true)
                } else {
                    val text = runCatching { ref.toString() }.getOrDefault("")
                    text.contains("http", true) || text.contains("socket", true) ||
                        text.contains("okhttp", true) || text.contains("retrofit", true) ||
                        text.contains("landroid/net/", true) || text.contains("ljava/net/", true)
                }
                if (hit) body.hasNetworkCall = true
            }
        }

        detectBranchFlip(instructions, body)

        if (body.hasNetworkCall) body.hasObfuscation = false
        return body
    }

    private fun buildCallerSideSteps(
        candidate: CandidateInfo,
        callerSignatures: List<String>
    ): List<String> {
        val out = ArrayList<String>()
        out.add(
            "Open ${candidate.dottedClass} in jadx/apktool: this gate lives in SDK/library " +
                "code, so patching its body is not attempted. AUTO-PATCH instead forces " +
                "the returned boolean to true at each app-owned call site below."
        )
        for (caller in callerSignatures.take(5)) {
            out.add("Call site: $caller — the result is forced to true right after the call.")
        }
        if (callerSignatures.size > 5) {
            out.add("…and ${callerSignatures.size - 5} more app-owned call site(s).")
        }
        out.add("Rebuild the APK and sign it with your own key (AUTO-PATCH does this).")
        out.add("Launch the app and verify the premium feature is unlocked.")
        return out
    }

    private fun buildBranchFlipSteps(candidate: CandidateInfo): List<String> {
        val out = ArrayList<String>()
        out.add(
            "Open ${candidate.dottedClass} in jadx/apktool and find ${candidate.methodName} " +
                "(instruction ${candidate.branchIndex}). AUTO-PATCH rewrites the premium " +
                "branch there so the paywall path is never taken and the feature path " +
                "always runs, leaving the rest of the method untouched."
        )
        out.add("Rebuild the APK and sign it with your own key (AUTO-PATCH does this).")
        out.add("Launch the app and verify the premium feature is unlocked.")
        return out
    }

    /**
     * Network-sourced entitlement with no local boolean source (prefs,
     * written field, reactive holder, JSON/flag defaults) is likely
     * re-checked server-side. Pure so it is unit-testable.
     */
    internal fun isLikelyServerEnforced(
        hasNetworkCall: Boolean,
        prefTouch: Boolean,
        setterForce: Boolean,
        jsonDefaultFlip: Boolean,
        prefReadDefaultFlip: Boolean,
        reactiveFlip: Boolean,
        hasWrittenField: Boolean
    ): Boolean = hasNetworkCall && !prefTouch && !setterForce &&
        !jsonDefaultFlip && !prefReadDefaultFlip && !reactiveFlip && !hasWrittenField

    private fun buildResult(
        candidate: CandidateInfo,
        callers: List<String>,
        confidence: Int,
        isRoot: Boolean,
        thirdParty: Boolean = false,
        entryReach: Int = 0,
        entryPath: List<String>? = null,
        fieldWriter: String? = null,
        originalCertSha256: String? = null,
        sourceApkName: String? = null,
        dexEntry: String = "",
        callerSignatures: List<String> = emptyList(),
        scoreBreakdown: List<String> = emptyList()
    ): AnalysisResult {
        val body = candidate.body
        val writtenField = candidate.fieldWrite
        val type = when {
            candidate.trackerInit -> AnalysisResult.Type.TRACKER_CALL
            candidate.installerSpoof -> AnalysisResult.Type.INSTALL_SOURCE
            candidate.signatureHash -> AnalysisResult.Type.TAMPER_CHECK
            candidate.tamperCheck || candidate.rootCheck -> AnalysisResult.Type.TAMPER_CHECK
            candidate.purchaseStateGate || candidate.responseCodeGate ||
                candidate.entitlementGate -> AnalysisResult.Type.BILLING_GATE
            // A direct paywall-SDK call is the most specific billing
            // evidence and wins over the generic root fallback: a boolean
            // app method that invokes Stripe/RevenueCat/Adapty etc. is a
            // BILLING_GATE even when it is also the dominant root
            // candidate (isRoot) — otherwise the root fallback would hide
            // the paywall diagnosis.
            candidate.billingTouch -> AnalysisResult.Type.BILLING_GATE
            candidate.revenueCatTouch -> AnalysisResult.Type.BILLING_GATE
            candidate.adaptyTouch -> AnalysisResult.Type.BILLING_GATE
            isRoot -> AnalysisResult.Type.ROOT_GATE
            candidate.delegateGate || candidate.annotationGate || candidate.lazyGate -> AnalysisResult.Type.PREMIUM_CHECK
            candidate.promotedGetter -> AnalysisResult.Type.PROMOTED_CONTENT
            candidate.enumStateGate -> AnalysisResult.Type.BILLING_GATE
            candidate.mapPremiumGate -> AnalysisResult.Type.BILLING_GATE
            candidate.purchaseMapGate -> AnalysisResult.Type.PREMIUM_CHECK
            candidate.entitlementFlag -> AnalysisResult.Type.BILLING_GATE
            candidate.featureGate -> AnalysisResult.Type.BILLING_GATE
            candidate.setterForce -> AnalysisResult.Type.FLAG_TOGGLE
            candidate.prefReadDefaultFlip -> AnalysisResult.Type.PREF_GATE
            candidate.prefWrapperGate -> AnalysisResult.Type.PREF_GATE
            candidate.prefWrite -> AnalysisResult.Type.FLAG_TOGGLE
            candidate.longExpiryGate -> AnalysisResult.Type.FLAG_TOGGLE
            candidate.expiryGate -> AnalysisResult.Type.FLAG_TOGGLE
            candidate.adShowGate -> AnalysisResult.Type.FLAG_TOGGLE
            candidate.jsonDefaultFlip -> AnalysisResult.Type.FLAG_TOGGLE
            candidate.dtoDefaultFlip -> AnalysisResult.Type.FLAG_TOGGLE
            candidate.featureFlagSdk -> AnalysisResult.Type.BILLING_GATE
            candidate.licenseTouch -> AnalysisResult.Type.LICENSE_GATE
            candidate.dataStoreTouch && candidate.stringHit -> AnalysisResult.Type.PREF_GATE
            candidate.prefTouch && candidate.stringHit -> AnalysisResult.Type.PREF_GATE
            writtenField != null &&
                isPremiumFieldName(writtenField.fieldName, candidate.classContext) ->
                AnalysisResult.Type.FLAG_TOGGLE
            candidate.cryptoTouch &&
                (candidate.stringHit || candidate.classContext || candidate.nameMatch) ->
                AnalysisResult.Type.ENCRYPTED_CONFIG
            candidate.remoteConfigTouch -> AnalysisResult.Type.NETWORK_VERIFY
            body.hasNetworkCall -> AnalysisResult.Type.NETWORK_VERIFY
            candidate.coroutineTouch && (candidate.suspendMethod || candidate.flowReturn) ->
                AnalysisResult.Type.COROUTINE_GATE
            body.hasConstFalse && body.hasReturn -> AnalysisResult.Type.FLAG_TOGGLE
            body.hasObfuscation && !body.hasConstTrue -> AnalysisResult.Type.OBSCURED_LOGIC
            body.hasBranch -> AnalysisResult.Type.BRANCH_GATE
            candidate.reactiveFlip -> AnalysisResult.Type.FLAG_TOGGLE
            candidate.reactiveAccessor -> AnalysisResult.Type.PREMIUM_CHECK
            else -> AnalysisResult.Type.PREMIUM_CHECK
        }

        val callerTrace = if (callers.isEmpty()) {
            "no direct callers found (may be reached via interface or reflection)"
        } else {
            "called from ${callers.size} site(s): " +
                callers.distinct().take(3).joinToString(", ") { it.replace('/', '.') }
        }

        val entryTrace = if (entryPath != null && entryPath.size > 1) {
            "Reachable from $entryReach UI entry point(s), e.g. ${formatEntryPath(entryPath)}. "
        } else {
            ""
        }

        val description = when (type) {
            AnalysisResult.Type.PAIRIP_NATIVE ->
                "Native PairIP library (`libpairipcore.so`). The ELF scanner inspects it separately; AUTO-PATCH rewrites inline termination syscalls and repacks with valid ZIP CRCs and 16 KB-aligned native libraries."
            AnalysisResult.Type.PAIRIP_GUARD ->
                "PairIP license-check entry point (bundled com.pairip wrapper). $callerTrace. Neutralising it stops the local license verification and retry path; native VM checks and server-side licensing are not bypassed."
            AnalysisResult.Type.TRACKER_CALL ->
                "Ad / analytics / tracking wrapper. $callerTrace. Its only non-framework calls go to an ad or analytics SDK (Firebase Analytics/Performance, ads, attribution). Neutralising it makes this method a no-op so the SDK call never runs."
            AnalysisResult.Type.INSTALL_SOURCE ->
                if (candidate.returnType == "Ljava/lang/String;") {
                    "Reads the install source (PackageManager.getInstallerPackageName / getInstallSourceInfo / PackageInfo.installerPackageName). $callerTrace. Apps often gate features or show warnings unless they think the app came from the Play Store; the patch forces the installer package to the configured target store package (Google Play by default)."
                } else {
                    "Checks the install source (PackageManager.getInstallerPackageName / getInstallSourceInfo / PackageInfo.installerPackageName). $callerTrace. Apps often gate features or show warnings unless they think the app came from the Play Store; the patch forces this check to pass."
                }
            AnalysisResult.Type.TAMPER_CHECK ->
                if (candidate.returnType == "Ljava/lang/String;") {
                    "Signature-hash helper in app code. $callerTrace. It digests the APK signing certificate and sends/compares the Base64 value, so servers can tell a re-signed build from the official Play build. Patching it restores the original certificate digest the app was shipped with."
                } else {
                    "Signature/tamper check in app code. $callerTrace. Best-effort: force it to the success value. Play Integrity and server-side checks cannot be bypassed locally and may re-lock the app."
                }
            AnalysisResult.Type.PROMOTED_CONTENT ->
                "Promoted-content marker in app code. $callerTrace. Items flagged promoted (for example a subscription promo card served inside the feed) render with a call-to-action button; returning \"0\" stops that rendering, and AUTO-PATCH also filters promoted items out of adapter lists that carry this model."
            AnalysisResult.Type.ROOT_GATE ->
                "Central gate for this app. $entryTrace$callerTrace. Patch this method first — the other findings usually route through it."
            AnalysisResult.Type.BILLING_GATE ->
                if (candidate.enumStateGate) {
                    "Entitlement-state getter in app code. $callerTrace. Call sites compare this enum state directly instead of asking a boolean helper, so forcing isPremium() alone does not unlock the feature. The patch returns the premium constant ${candidate.enumConstant} instead."
                } else if (candidate.featureGate) {
                    "Feature-set gate in app code. $callerTrace. This checks a server-provided feature set for a named feature; every feature checked through it stays locked while the set does not contain it. Force this method to return true to unlock all of them."
                } else if (candidate.entitlementFlag) {
                    "Entitlement flag getter in app code. $callerTrace. Each flag on this state object gates its own feature (plus, ads-free, tipster, ...), so forcing isPremium() alone leaves the others locked. The patch forces this flag to true."
                } else if (candidate.revenueCatTouch) {
                    "RevenueCat entitlement check in app code. $callerTrace. It reads entitlement state through the RevenueCat SDK (Purchases/CustomerInfo); forcing this boolean accessor true unlocks locally, but RevenueCat receipt validation on restore/sync may re-check server-side."
                } else if (candidate.adaptyTouch) {
                    "Adapty entitlement check in app code. $callerTrace. It reads access levels through the Adapty SDK; forcing this boolean accessor true unlocks locally, but an Adapty profile refresh may re-check server-side."
                } else if (candidate.featureFlagSdk) {
                    "Feature-flag SDK wrapper in app code. $callerTrace. It reads a String-keyed boolean flag from a remote-config/feature-flag SDK under key `${candidate.setterFieldName}`, so forcing it true unlocks the feature behind that flag even when the server flag is off."
                } else {
                    "Reads Google Play Billing state (queryPurchases / Purchase.getPurchaseState). $callerTrace. Force this check to report a purchased state."
                }
            AnalysisResult.Type.PREF_GATE ->
                if (candidate.prefWrapperGate) {
                    "Delegates to a boolean preference loader under premium key `${candidate.setterFieldName}`. $callerTrace. Force the returned value to true so the wrapper reports entitled whatever the loader (or a later billing/server sync) stored."
                } else if (candidate.prefReadDefaultFlip) {
                    "Reads a stored boolean via ${candidate.storageBackend ?: "storage"} with a false default under key `${candidate.setterFieldName}`. $callerTrace. Flip the false default to true so the read starts entitled when the key was never written."
                } else if (candidate.dataStoreTouch) {
                    "Reads a stored boolean from DataStore whose key looks premium-related. $callerTrace. Force the returned value to true so the stored preference starts entitled."
                } else {
                    "Reads a stored boolean (${candidate.storageBackend ?: "SharedPreferences"}) whose key looks premium-related. $callerTrace. Force the returned value to true."
                }
            AnalysisResult.Type.NETWORK_VERIFY ->
                "Entitlement is decided remotely (network or remote config). $callerTrace. Force local success, but the server may re-check."
            AnalysisResult.Type.OBSCURED_LOGIC ->
                "Obfuscated branch logic around a paid check. $callerTrace. Inspect nearby constants and exception handlers."
            AnalysisResult.Type.FLAG_TOGGLE ->
                if (candidate.reactiveFlip) {
                    "Reactive premium holder initialized or set to false (StateFlow, LiveData, Rx, Compose MutableState, or AtomicBoolean/AtomicReference). $callerTrace. Flip that false to true at the call site so the holder starts entitled."
                } else if (candidate.longExpiryGate) {
                    "Long expiry getter `${candidate.methodName}()`. $callerTrace. It returns the stored expiry timestamp; forcing it to a far-future date keeps `now < expiry` checks on the entitled side past the stored date."
                } else if (candidate.expiryGate) {
                    "Negative expiry gate `${candidate.methodName}()`. $callerTrace. Its boolean means \"the entitlement/trial has ended\", so forcing it to false keeps the feature unlocked past the stored expiry date."
                } else if (candidate.adShowGate) {
                    "Ad-visibility gate `${candidate.methodName}()`. $callerTrace. Its boolean means \"show an ad\", so forcing it to false hides ad slots."
                } else if (candidate.jsonDefaultFlip) {
                    "JSON default flip under key `${candidate.setterFieldName}`. $callerTrace. The app parses `JSONObject.optBoolean/optInt(key, default)` with a false/0 default, so the local parse starts unentitled when the server field is missing. Flip the default to true/1 so the parse starts entitled."
                } else if (candidate.dtoDefaultFlip) {
                    "Entitlement DTO constructor defaults `${writtenField?.fieldRef}` to false. $callerTrace. When the server response omits the field, deserialization uses this constructor default and the app reads unentitled; flip the default to true so absent fields start entitled."
                } else if (candidate.setterForce) {
                    "Boolean setter in app code. $callerTrace. It stores its argument into `${candidate.setterFieldName}`, so a billing/server refresh calling it with false re-locks the feature. The patch forces the stored value to true regardless of the argument."
                } else if (candidate.prefWrite) {
                    "Writes a premium flag to ${candidate.storageBackend ?: "SharedPreferences"} as false under key `${candidate.setterFieldName}`. $callerTrace. Flip the written false to true so the stored preference starts entitled."
                } else if (writtenField != null && writtenField.isInt) {
                    "Writes an entitlement-state int field `${writtenField.fieldRef}` as 0. $callerTrace. Flip the written 0 to 1 so the state starts as premium (1) instead of free (0)."
                } else if (writtenField != null) {
                    "Writes a premium boolean field `${writtenField.fieldRef}` as false. $callerTrace. Flip the default constant so the field starts true."
                } else {
                    "Hardcoded boolean gate. $callerTrace. Flip the false constant near instruction #${body.constLine}."
                }
            AnalysisResult.Type.BRANCH_GATE ->
                "Conditional branch controls access. $callerTrace. Patch the branch to always pass."
            AnalysisResult.Type.LICENSE_GATE ->
                "Calls the Play License Verification Library (LVL) or another license-check API. $callerTrace. Force the verification method or callback to grant access."
            AnalysisResult.Type.COROUTINE_GATE ->
                "Premium state is exposed through Kotlin coroutines or Flow (suspend function / Flow<Boolean>). $callerTrace. Force the emitted or returned value to true."
            AnalysisResult.Type.ENCRYPTED_CONFIG ->
                "Gate logic uses javax.crypto / MessageDigest, so the entitlement is likely read from an encrypted config or signed payload. $callerTrace. Force the boolean gate after decryption, or decrypt the payload offline."
            AnalysisResult.Type.PREMIUM_CHECK ->
                if (candidate.reactiveAccessor) {
                    "Boolean accessor over a reactive value holder (StateFlow/LiveData/Rx/Compose State/atomic get). $callerTrace. Force this accessor to return true; collectors of the underlying flow only see the flipped value if the holder itself is also flipped."
                } else {
                    "Likely premium gate. $callerTrace. Force the return value and verify the call sites."
                }
            AnalysisResult.Type.WEB_GATE ->
                "Web/JS gate (handled by the asset scanner). $callerTrace. Edit the JavaScript asset manually."
            AnalysisResult.Type.HERMES_GATE ->
                "Hermes JavaScript bytecode gate (reported by the asset scanner). $callerTrace. Walker-verified Hermes gates are flipped automatically; other HBC gates need manual HASM edits."
            AnalysisResult.Type.NATIVE_GATE ->
                "Native code gate (reported by the native/resource scanner). $callerTrace. Patch the native library manually in Ghidra/IDA."
            AnalysisResult.Type.RESOURCE_GATE ->
                "Resource string clue (reported by the native/resource scanner). $callerTrace. Trace the gate that controls this paywall copy."
            AnalysisResult.Type.UNITY_METADATA ->
                "Unity IL2CPP metadata clue (reported by the engine scanner). $callerTrace. Dump with Il2CppDumper and patch libil2cpp.so."
            AnalysisResult.Type.FLUTTER_SNAPSHOT ->
                "Flutter Dart kernel clue (reported by the engine scanner). $callerTrace. Recover symbols with blutter and patch libapp.so."
            AnalysisResult.Type.XAMARIN_ASSEMBLY ->
                "Xamarin/.NET managed-code clue (reported by the engine scanner). $callerTrace. Patch the DLL in dnSpy/ILSpy or unpack the assembly store with pyxamstore."
            AnalysisResult.Type.GODOT_SCRIPT ->
                "Godot PCK clue (reported by the engine scanner). $callerTrace. Recover the GDScript with GDRE Tools and patch the purchase gate."
            AnalysisResult.Type.UNREAL_PAK ->
                "Unreal Engine cooked-data clue (reported by the engine scanner). $callerTrace. Browse the pak with FModel/UnrealPak and patch the gate asset or native library."
            AnalysisResult.Type.LUA_GATE ->
                "Lua script clue (reported by the asset/engine scanner). $callerTrace. Patch the Lua boolean gate in the .lua/.luac script and re-sign."
            AnalysisResult.Type.TLS_PINNING ->
                "TLS certificate verification (OkHttp pinning, a custom TrustManager, a WebView SSL-error handler, or network_security_config pins). $callerTrace. Neutralize the check so user-installed proxy CAs are accepted."
        }

        val hint = when (type) {
            AnalysisResult.Type.TRACKER_CALL ->
                "Replace the body of ${candidate.methodName} with return-void to skip the tracker call."
            AnalysisResult.Type.INSTALL_SOURCE ->
                if (candidate.returnType == "Ljava/lang/String;") {
                    "Make ${candidate.methodName} return the configured installer target package (Google Play's com.android.vending by default)."
                } else if (candidate.returnType == "I") {
                    "Force ${candidate.methodName} to return 1 (Play Store package source)."
                } else {
                    "Force ${candidate.methodName} to return true (Play Store install-source check)."
                }
            AnalysisResult.Type.TAMPER_CHECK ->
                if (candidate.returnType == "Ljava/lang/String;") {
                    "Make ${candidate.methodName} return the original APK certificate's Base64 digest instead of the re-signed certificate's digest."
                } else {
                    "Force ${candidate.methodName} to return the success value (true for validity checks)."
                }
            AnalysisResult.Type.PROMOTED_CONTENT ->
                "Make ${candidate.methodName} return \"0\" so items are no longer rendered as promoted, and let AUTO-PATCH filter promoted items from adapter lists carrying this model."
            AnalysisResult.Type.ROOT_GATE ->
                "Force ${candidate.methodName} to return true (0x1)."
            AnalysisResult.Type.BILLING_GATE ->
                if (candidate.enumStateGate) {
                    "Make ${candidate.methodName} return ${candidate.returnType}.${candidate.enumConstant} (the premium enum constant) instead of the stored state."
                } else if (candidate.featureGate) {
                    "Force ${candidate.methodName} to return true for every feature name, instead of checking the server-provided feature set."
                } else if (candidate.entitlementFlag) {
                    "Force ${candidate.methodName} to return true (this flag gates its own feature)."
                } else if (candidate.revenueCatTouch) {
                    "Force ${candidate.methodName} to return true instead of reading RevenueCat entitlement state; also patch the cached entitlement accessor if the UI reads CustomerInfo directly."
                } else if (candidate.adaptyTouch) {
                    "Force ${candidate.methodName} to return true instead of reading Adapty access levels; also patch the cached profile accessor if the UI reads it directly."
                } else if (candidate.featureFlagSdk) {
                    "Force ${candidate.methodName} to return true for key `${candidate.setterFieldName}`, instead of asking the feature-flag SDK."
                } else {
                    "Return true when the purchase state is PURCHASED (1), or force the whole method to true."
                }
            AnalysisResult.Type.PREF_GATE ->
                if (candidate.prefReadDefaultFlip) {
                    "Flip the `false` default of `getBoolean(`${candidate.setterFieldName}`, false)` to `true`."
                } else {
                    "Force this method to return true instead of the stored preference value."
                }
            AnalysisResult.Type.FLAG_TOGGLE -> {
                val info = candidate.fieldWrite
                if (candidate.reactiveFlip) {
                    "Flip the `false` given to the reactive premium holder to `true` at this call site."
                } else if (candidate.longExpiryGate) {
                    "Force ${candidate.methodName} to return a far-future timestamp (2099-12-31) instead of the stored expiry."
                } else if (candidate.expiryGate) {
                    "Force ${candidate.methodName} to return false (the NOT-expired side) — its boolean means the entitlement/trial has ended."
                } else if (candidate.adShowGate) {
                    "Force ${candidate.methodName} to return false so no ad slot is shown."
                } else if (candidate.jsonDefaultFlip) {
                    "Change the `JSONObject.optBoolean/optInt(key, default)` default literal at instruction #${info?.constIndex ?: 0} from `0x0` to `0x1` so the `${candidate.setterFieldName}` parse starts entitled."
                } else if (candidate.dtoDefaultFlip && info != null) {
                    "Change `const/4 v${info.register}, 0x0` at instruction #${info.constIndex} to `0x1` so the DTO field `${info.fieldRef}` defaults to true when the server omits it."
                } else if (candidate.setterForce) {
                    "Insert `const/4 vX, 0x1` immediately before instruction #${candidate.setterIndex} so `${candidate.setterFieldName}` is always stored true, whatever argument the caller passes."
                } else if (candidate.prefWrite) {
                    "Change `const/4 v${info?.register ?: 0}, 0x0` at instruction #${info?.constIndex ?: 0} to `0x1` so the `${candidate.setterFieldName}` preference is written true."
                } else if (info != null) {
                    "Change `const/4 v${info.register}, 0x0` at instruction #${info.constIndex} to `0x1` so `${info.fieldRef}` is written true."
                } else {
                    val reg = if (body.constRegister >= 0) "v${body.constRegister}" else "vX"
                    "Change `const/4 $reg, 0x0` to `const/4 $reg, 0x1`."
                }
            }
            AnalysisResult.Type.BRANCH_GATE ->
                "Replace the `if-*` branch with `goto` or invert the condition."
            AnalysisResult.Type.NETWORK_VERIFY ->
                "Hook this method to return true, or patch the remote entitlement response."
            AnalysisResult.Type.LICENSE_GATE ->
                if (isBooleanReturn(candidate.returnType)) {
                    "Force ${candidate.methodName} to return true; if the check is callback-based, patch allow()/grant() to run the success path."
                } else {
                    "Bypass the license callback or force the license verification result."
                }
            AnalysisResult.Type.COROUTINE_GATE ->
                if (candidate.suspendMethod || candidate.flowReturn) {
                    "Make the Flow emit true (flowOf(true)) or resume the suspend call with true; otherwise patch the synchronous boolean gate it calls."
                } else {
                    "Force ${candidate.methodName} to return true."
                }
            AnalysisResult.Type.ENCRYPTED_CONFIG ->
                if (isBooleanReturn(candidate.returnType)) {
                    "Force this method to return true after decryption, or replace the decrypted premium flag."
                } else {
                    "Decrypt the config offline with the embedded key, then patch the parsed premium flag."
                }
            AnalysisResult.Type.OBSCURED_LOGIC ->
                "Inspect in smali and patch the final return path."
            AnalysisResult.Type.XAMARIN_ASSEMBLY ->
                "Open the managed DLL in dnSpy/ILSpy (or unpack the assembly store with pyxamstore) and force the gate method/flag to true."
            AnalysisResult.Type.GODOT_SCRIPT ->
                "Recover the project with GDRE Tools, patch the GDScript gate, repack the PCK and re-sign the APK."
            AnalysisResult.Type.UNREAL_PAK ->
                "Open the pak in FModel/UnrealPak, patch the premium logic in the cooked asset or libUE4.so, repack (watch pak signing) and re-sign the APK."
            AnalysisResult.Type.HERMES_GATE ->
                "Hermes gates with a verified shape are patched automatically (gate-function flip or jump flip). Manual fallback: disassemble the HBC bundle, force the gate branch/return in HASM, reassemble and re-sign."
            else ->
                "Force the method result to the expected success value."
        }

        val branchFlip = !thirdParty && candidate.branchFlip &&
            candidate.returnType == "V" && candidate.branchIndex >= 0
        val serverEnforced = isLikelyServerEnforced(
            hasNetworkCall = body.hasNetworkCall,
            prefTouch = candidate.prefTouch,
            setterForce = candidate.setterForce,
            jsonDefaultFlip = candidate.jsonDefaultFlip,
            prefReadDefaultFlip = candidate.prefReadDefaultFlip,
            reactiveFlip = candidate.reactiveFlip,
            hasWrittenField = writtenField != null
        )
        val callerPatchable = thirdParty && candidate.hasImplementation &&
            callerSignatures.isNotEmpty() &&
            (candidate.returnType == "Z" || candidate.returnType == BOXED_BOOLEAN)
        val baseSteps = if (callerPatchable) {
            buildCallerSideSteps(candidate, callerSignatures)
        } else if (branchFlip) {
            buildBranchFlipSteps(candidate)
        } else {
            buildSteps(candidate, type, body, callers, entryPath, fieldWriter)
        }
        val steps = if (serverEnforced) {
            baseSteps + "Note: this value appears to come from the network with no local " +
                "source, so the server may re-check entitlement and re-lock the feature. " +
                "Patching still forces the local result true (e.g. for offline UI gates)."
        } else {
            baseSteps
        }
        val fieldPatch = writtenField != null &&
            isPremiumFieldName(writtenField.fieldName, candidate.classContext)
        val patchable = callerPatchable || branchFlip || (!thirdParty && candidate.hasImplementation && (
            fieldPatch ||
                (candidate.installerSpoof && candidate.returnType == "Ljava/lang/String;") ||
                (candidate.signatureHash && candidate.returnType == "Ljava/lang/String;") ||
                (candidate.promotedGetter && candidate.returnType == "Ljava/lang/String;") ||
                (candidate.enumStateGate && candidate.enumConstant != null) ||
                (candidate.trackerInit && candidate.returnType == "V") ||
                candidate.expiryGate ||
                candidate.jsonDefaultFlip ||
                candidate.featureFlagSdk ||
                candidate.prefReadDefaultFlip ||
                candidate.purchaseMapGate ||
                candidate.purchaseStateGate || candidate.responseCodeGate ||
                candidate.entitlementGate || candidate.rootCheck ||
                (candidate.annotationGate &&
                    (isBooleanReturn(candidate.returnType) || candidate.flowReturn ||
                        candidate.returnType == "Landroidx/lifecycle/LiveData;" ||
                        candidate.returnType == "Landroidx/lifecycle/MutableLiveData;")) ||
                candidate.setterForce ||
                candidate.longExpiryGate ||
                candidate.reactiveAccessor ||
                candidate.reactiveFlip ||
                (candidate.suspendMethod && candidate.returnType == "Ljava/lang/Object;") ||
                candidate.flowReturn ||
                candidate.returnType == "Landroidx/lifecycle/LiveData;" ||
                candidate.returnType == "Landroidx/lifecycle/MutableLiveData;" ||
                ((candidate.revenueCatTouch || candidate.adaptyTouch) && isBooleanReturn(candidate.returnType)) ||
                candidate.returnType == "Z" ||
                candidate.returnType == "I" ||
                candidate.returnType == BOXED_BOOLEAN
            ))
        // Recommended default selection: only direct entitlement evidence is
        // pre-checked. Structural/entitlement-flag/tracker/crypto-only and
        // install-source collateral stays unchecked (the user can still tick
        // it, use a preset, or Select-all). Risky and server-enforced findings
        // are never auto-selected.
        val autoSelect = patchable && !candidate.riskyGetter && !serverEnforced &&
            // Force-true on a "should show" predicate displays the UI it
            // names (lock/paywall/ad) instead of unlocking; never default it.
            !(isBooleanReturn(candidate.returnType) &&
                isUiShowPredicateName(candidate.methodName)) &&
            (!thirdParty || callerPatchable) &&
            (callerPatchable || branchFlip || fieldPatch ||
                candidate.expiryGate || candidate.adShowGate || candidate.jsonDefaultFlip ||
                candidate.prefReadDefaultFlip || candidate.prefWrapperGate ||
                candidate.longExpiryGate || candidate.reactiveFlip ||
                candidate.reactiveAccessor || candidate.featureFlagSdk ||
                candidate.setterForce || candidate.prefWrite || candidate.signatureHash ||
                candidate.tamperCheck || candidate.delegateGate || candidate.promotedGetter ||
                candidate.enumStateGate || candidate.mapPremiumGate ||
                candidate.purchaseMapGate ||
                (candidate.annotationGate &&
                    (isBooleanReturn(candidate.returnType) || candidate.flowReturn ||
                        candidate.returnType == "Landroidx/lifecycle/LiveData;" ||
                        candidate.returnType == "Landroidx/lifecycle/MutableLiveData;")) ||
                candidate.buildConfigGate ||
                (candidate.lazyGate && isBooleanReturn(candidate.returnType)) ||
                (candidate.singleWriterGetter && isBooleanReturn(candidate.returnType)) ||
                (candidate.windowedGate && isBooleanReturn(candidate.returnType)) ||
                (candidate.suspendMethod && candidate.returnType == "Ljava/lang/Object;") ||
                candidate.flowGate || candidate.tierSwitchGate ||
                (candidate.flowReturn &&
                    candidate.returnType == "Lkotlinx/coroutines/flow/Flow;") ||
                candidate.returnType == "Landroidx/lifecycle/LiveData;" ||
                candidate.returnType == "Landroidx/lifecycle/MutableLiveData;" ||
                (candidate.nameMatch && isBooleanReturn(candidate.returnType)) ||
                (candidate.billingTouch && isBooleanReturn(candidate.returnType)) ||
                (candidate.licenseTouch && isBooleanReturn(candidate.returnType)) ||
                ((candidate.revenueCatTouch || candidate.adaptyTouch) &&
                    isBooleanReturn(candidate.returnType)))
        val scopeNote = if (callerPatchable) {
            "Third-party library/SDK class, but app-owned call sites invoke it — " +
                "patching forces the result true at those call sites instead. "
        } else if (thirdParty) {
            "Third-party library/SDK class (manual-only; not app-owned). "
        } else {
            ""
        }
        val riskNote = if (candidate.riskyGetter) {
            "Risky model getter: forcing its success value can make the app dereference missing companion expiry/token data and crash. It is excluded by default; if you enable it, ApkPatcher also returns a far-future date from the same model's expiry getter so expiry checks do not read a null date. "
        } else {
            ""
        }
        val evidence = ArrayList<String>(candidate.evidence)
        if (entryReach > 0) evidence.add("reachable from $entryReach UI entry point(s)")
        if (type == AnalysisResult.Type.TAMPER_CHECK && originalCertSha256 != null) {
            evidence.add("current APK certificate SHA-256: $originalCertSha256")
        }
        if (fieldWriter != null && body.boolFieldRead != null) {
            evidence.add("entitlement field ${body.boolFieldRead} written by ${fieldWriter.replace('/', '.')}")
        }
        if (thirdParty) evidence.add("scope: third-party library class (analysis only)")
        if (serverEnforced) evidence.add("likely server-enforced (network value source)")
        candidate.storageBackend?.let { evidence.add("storage backend: $it") }
        candidate.sdkName?.let { evidence.add("entitlement SDK: $it") }
        if (candidate.windowedGate) {
            evidence.add("windowed evidence: premium key beside call site (±12 insns)")
        }

        return AnalysisResult(
            type = type,
            location = "${candidate.dottedClass}.${candidate.methodName}(${candidate.params})",
            method = candidate.methodName,
            line = writtenField?.constIndex
                ?: body.constLine.takeIf { body.hasConstTrue || body.hasConstFalse },
            confidence = confidence,
            description = scopeNote + riskNote + description + if (serverEnforced) { " Likely server-enforced: the value comes from a network call with no local source, so the server may re-check." } else { "" },
            patchHint = when {
                callerPatchable -> "Caller-side patch: $hint"
                thirdParty -> "Manual-only SDK finding: $hint"
                else -> hint
            },
            className = candidate.dottedClass,
            classType = candidate.classType,
            methodSignature = candidate.signature,
            returnType = candidate.returnType,
            steps = steps,
            patchable = patchable,
            callerPatchable = callerPatchable,
            purchaseStateGate = candidate.purchaseStateGate,
            responseCodeGate = candidate.responseCodeGate,
            entitlementGate = candidate.entitlementGate,
            callerGateSignature = candidate.callerGateSignature,
            rootCheck = candidate.rootCheck,
            callerSignatures = callerSignatures,
            serverEnforced = serverEnforced,
            branchFlip = branchFlip,
            branchIndex = candidate.branchIndex,
            branchTakeTarget = candidate.branchTakeTarget,
            callerCount = callers.size,
            evidence = evidence,
            thirdParty = thirdParty,
            risky = candidate.riskyGetter,
            autoSelect = autoSelect,
            enumConstant = candidate.enumConstant,
            enumDeclaringClass = candidate.enumDeclaringClass,
            enumFieldName = candidate.enumFieldName,
            setterForce = candidate.setterForce,
            setterIndex = candidate.setterIndex,
            setterIsPrefs = candidate.setterIsPrefs,
            setterFieldName = candidate.setterFieldName,
            prefWrite = candidate.prefWrite,
            expiryGate = candidate.expiryGate,
            adShowGate = candidate.adShowGate,
            jsonDefaultFlip = candidate.jsonDefaultFlip,
            featureFlagSdk = candidate.featureFlagSdk,
            prefReadDefaultFlip = candidate.prefReadDefaultFlip,
            purchaseMapGate = candidate.purchaseMapGate,
            annotationGate = candidate.annotationGate,
            buildConfigGate = candidate.buildConfigGate,
            longExpiryGate = candidate.longExpiryGate,
            reactiveAccessor = candidate.reactiveAccessor,
            reactiveFlip = candidate.reactiveFlip,
            revenueCatTouch = candidate.revenueCatTouch,
            adaptyTouch = candidate.adaptyTouch,
            sourceApkName = sourceApkName,
            dexEntry = dexEntry,
            scoreBreakdown = scoreBreakdown,
            storageBackend = candidate.storageBackend,
            sdkName = candidate.sdkName,
            windowedGate = candidate.windowedGate
        )
    }

    private fun buildSteps(
        candidate: CandidateInfo,
        type: AnalysisResult.Type,
        body: Body,
        callers: List<String>,
        entryPath: List<String>? = null,
        fieldWriter: String? = null
    ): List<String> {
        val steps = mutableListOf<String>()

        steps += "Open ${candidate.dottedClass} in jadx (Java view) or apktool (smali view)."
        steps += "Find method ${candidate.methodName}(${candidate.params}) — it returns ${candidate.returnType}."
        if (entryPath != null && entryPath.size > 1) {
            steps += "UI call path: ${formatEntryPath(entryPath)}. Patch the gate at the end of this path first."
        }
        val readField = candidate.body.boolFieldRead
        if (fieldWriter != null && readField != null) {
            steps += "This result mirrors the boolean field `$readField`, which is written in " +
                "${fieldWriter.replace('/', '.')}. If forcing the getter is not enough, patch that " +
                "writer instead (change its `const/4 vX, 0x0` to `0x1`)."
        }

        when (type) {
            AnalysisResult.Type.PAIRIP_NATIVE -> {
                steps += "This is the native PairIP library (`libpairipcore.so`), not app dex. AUTO-PATCH rewrites inline exit/kill syscall numbers to getpid and re-aligns the repacked library."
                steps += "When `com.pairip.application.Application` extends an app-owned Application class, AUTO-PATCH also redirects the manifest application class to that real class."
                steps += "The native PairIP VM payload stays in place; if the app still exits, inspect the library in Ghidra/IDA on a copy you own."
            }
            AnalysisResult.Type.PAIRIP_GUARD -> {
                steps += "This method is part of the bundled PairIP license wrapper (`com.pairip.*`), not your app's own code."
                if (candidate.returnType == "V") {
                    steps += "AUTO-PATCH replaces the body with `return-void`; the license request and its callback never run."
                } else {
                    steps += "AUTO-PATCH redirects every boolean return to true."
                }
                steps += "Native `libpairipcore.so` VM/integrity checks and server-side licensing are not bypassed by this dex patch."
            }
            AnalysisResult.Type.TRACKER_CALL -> {
                steps += "This app-owned method calls an ad/analytics SDK and nothing else outside the framework, so skipping it is safe."
                steps += "AUTO-PATCH replaces the method body with a single return-void; the SDK call and its side effects never run."
                steps += "Event tracking and ad requests from this call site stop. The rest of the app is untouched."
            }
            AnalysisResult.Type.INSTALL_SOURCE -> {
                steps += "This method checks the install source through PackageManager.getInstallerPackageName, PackageManager.getInstallSourceInfo, InstallSourceInfo getters or PackageInfo.installerPackageName."
                if (candidate.returnType == "Ljava/lang/String;") {
                    steps += "Force every String return to the configured installer target package: const-string vX, that package name followed by return-object vX; AUTO-PATCH performs this rewrite."
                } else if (candidate.returnType == "I") {
                    steps += "Force the install-source check to return 1 (the Play Store package source); AUTO-PATCH performs this rewrite."
                } else {
                    steps += "Force the install-source check to return true (Boolean.TRUE for a boxed boolean); AUTO-PATCH performs this rewrite."
                }
                steps += "Only what the app sees changes; the system installer record is untouched. Server-side checks and PairIP's own wrapper may still block the app; also apply the PairIP Guard/Native findings."
            }
            AnalysisResult.Type.TAMPER_CHECK -> {
                if (candidate.returnType == "Ljava/lang/String;") {
                    steps += "This method digests the installed APK signing certificate (PackageManager / Signature / PackageInfo.signatures) and Base64-encodes it, so servers see a different value after re-signing."
                    steps += "AUTO-PATCH redirects every return to the original certificate's Base64 digest, preserving the exact encoding the method used (wrapped / unwrapped / trimmed)."
                    steps += "This restores the app's request identity; it does not forge Play Integrity verdicts or bypass server-side checks that use something other than this value."
                } else {
                    steps += "This method compares the installed APK signature (PackageManager / Signature / PackageInfo.signatures) or integrity state, so it fails after re-signing."
                    steps += "Force the boolean success value: `const/4 v0, 0x1` followed by `return v0`, or redirect every return to Boolean.TRUE; AUTO-PATCH performs this rewrite."
                    steps += "Play Integrity verdicts and server-side checks are not bypassed by this local patch; the app may re-lock later."
                }
            }
            AnalysisResult.Type.PROMOTED_CONTENT -> {
                steps += "This getter marks feed/list items as promoted (for example \"1\" for a subscription promo card)."
                steps += "AUTO-PATCH makes it return \"0\" and additionally removes promoted items from adapter lists that store this model type, so the promo card leaves the feed instead of merely losing its button."
                steps += "Only promoted-flagged items are removed; ordinary articles are untouched. Server-driven items that are not flagged promoted can still appear."
            }
            AnalysisResult.Type.FLAG_TOGGLE -> {
                val info = candidate.fieldWrite
                if (candidate.reactiveFlip) {
                    steps += "This method initializes or sets a reactive premium holder to `false`."
                    steps += "AUTO-PATCH flips that literal to `true` at the call site (same-size rewrite). Later server-driven sets can still overwrite the holder."
                } else if (candidate.longExpiryGate) {
                    steps += "This getter returns the stored expiry timestamp as a long."
                    steps += "AUTO-PATCH forces every `return-wide` to the far-future timestamp for 2099-12-31, so entitlement checks against the current time stay on the valid side. A stored value that is formatted as a calendar date by callers still reads as that far-future date."
                } else if (candidate.expiryGate) {
                    steps += "This is a negative expiry gate (`isExpired`/`isTrialExpired`). Force it to return `false` (the NOT-expired side)."
                    steps += "Replace the body with `const/4 v0, 0x0` followed by `return v0` (or `return Boolean.FALSE` for boxed booleans)."
                } else if (candidate.adShowGate) {
                    steps += "This boolean decides whether an ad is shown. Force it to return `false` so the ad slot stays hidden."
                    steps += "Replace the body with `const/4 v0, 0x0` followed by `return v0` (or `return Boolean.FALSE` for boxed booleans); AUTO-PATCH performs this rewrite."
                } else if (candidate.jsonDefaultFlip) {
                    steps += "Locate `const/4 v${info?.register ?: 0}, 0x0` (instruction #${info?.constIndex ?: 0}) immediately before the `JSONObject.optBoolean/optInt(key, default)` call."
                    steps += "Change the literal `0x0` to `0x1` so the `${candidate.setterFieldName}` parse starts entitled; AUTO-PATCH performs this same-size rewrite."
                } else if (candidate.dtoDefaultFlip && info != null) {
                    steps += "Locate `const/4 v${info.register}, 0x0` (instruction #${info.constIndex}) immediately before the constructor write to `${info.fieldRef}`."
                    steps += "Change the literal `0x0` to `0x1` so the DTO field defaults to true when the server response omits it; AUTO-PATCH performs this same-size rewrite."
                } else if (candidate.setterForce) {
                    steps += "Locate the store at instruction #${candidate.setterIndex} (`${candidate.setterFieldName}`)."
                    steps += "AUTO-PATCH inserts `const/4 vX, 0x1` immediately before it, overwriting the passed boolean register, so the stored value is always true even when a refresh passes false."
                } else if (candidate.prefWrite) {
                    steps += "Locate `const/4 v${info?.register ?: 0}, 0x0` (instruction #${info?.constIndex ?: 0}) immediately before the putBoolean call."
                    steps += "Change the literal `0x0` to `0x1` so the `${candidate.setterFieldName}` preference is written true; AUTO-PATCH performs this same-size rewrite."
                } else if (info != null) {
                    steps += "Locate `const/4 v${info.register}, 0x0` (instruction #${info.constIndex}) immediately before the write to `${info.fieldRef}`."
                    steps += if (info.isInt) {
                        "Change the literal `0x0` to `0x1` so the entitlement-state field starts as premium (1); AUTO-PATCH performs this same-size rewrite."
                    } else {
                        "Change the literal `0x0` to `0x1` so the field is initialized to true; AUTO-PATCH performs this same-size rewrite."
                    }
                } else {
                    val reg = if (body.constRegister >= 0) "v${body.constRegister}" else "vX"
                    steps += "Locate `const/4 $reg, 0x0` (instruction #${body.constLine})."
                    steps += "Change the literal `0x0` to `0x1` so the boolean returns true."
                }
            }
            AnalysisResult.Type.BRANCH_GATE ->
                steps += "Find the `if-*` branch that guards the premium path and replace it with `goto` (or invert `if-eqz`/`if-nez`)."
            AnalysisResult.Type.BILLING_GATE -> {
                if (candidate.featureGate) {
                    steps += "This method answers from a feature set delivered by the server (contains/containsKey on a Set or Map field)."
                    steps += "AUTO-PATCH forces it to return true for every feature name, so features checked through it unlock without the server list containing them."
                    steps += "Features the server enforces again on its side may still stay locked."
                } else if (candidate.entitlementFlag) {
                    steps += "This getter returns one entitlement flag stored on the state object; each flag gates a different feature, which is why forcing isPremium() alone is not enough."
                    steps += "AUTO-PATCH forces this getter to return true. Patch every entitlement flag getter on the class (plus, ads-free, tipster, ...) plus isPremium() for the full unlock."
                } else if (candidate.revenueCatTouch) {
                    steps += "This method checks entitlement through the RevenueCat SDK (Purchases/CustomerInfo entitlements)."
                    steps += "AUTO-PATCH forces this boolean accessor to return true. If the UI reads CustomerInfo entitlements directly, patch that accessor too; a later RevenueCat restore/profile sync may still re-lock server-side."
                } else if (candidate.adaptyTouch) {
                    steps += "This method checks access through the Adapty SDK (access levels/profile)."
                    steps += "AUTO-PATCH forces this boolean accessor to return true. If the UI reads the Adapty profile directly, patch that accessor too; a later profile refresh may still re-lock server-side."
                } else if (candidate.featureFlagSdk) {
                    steps += "This getter reads a String-keyed boolean flag from a feature-flag / remote-config SDK under key `${candidate.setterFieldName}`."
                    steps += "AUTO-PATCH forces it to return true for that key, unlocking the feature behind the flag even when the server flag is off."
                } else if (candidate.enumStateGate) {
                    steps += "This getter returns the stored entitlement enum. Call sites compare it directly (`state == PREMIUM`), bypassing boolean helpers, which is why forcing isPremium() alone does not unlock this feature."
                    steps += "AUTO-PATCH redirects every return to the premium enum constant `${candidate.enumConstant}` (sget-object + return-object), regardless of the stored field."
                    steps += "If a later billing refresh writes the real state back, this getter still reports premium; server-side receipt validation may still re-lock features after a sync."
                } else {
                    steps += "This method consumes Play Billing state. Find the `getPurchaseState()` comparison and force the PURCHASED (1) path."
                    steps += "If the check is `state == 1`, replace the comparison with `const/4 vX, 0x1` before the branch, or patch the method to `return true`."
                    steps += "Apps with server-side receipt validation may re-lock the feature after a sync."
                }
            }
            AnalysisResult.Type.PREF_GATE -> {
                if (candidate.prefReadDefaultFlip) {
                    steps += "This call reads `getBoolean(`${candidate.setterFieldName}`, false)`; the false default is what locks the feature when the key was never written."
                    steps += "AUTO-PATCH flips that default literal to `true` (same-size const rewrite). A preference actually stored by the app keeps its stored value."
                } else {
                    steps += "The gate reads a SharedPreferences boolean. Force this method to `return true`, or write the preference before the read."
                    steps += "Patching the method is safer: it works even if the preference is never written."
                }
            }
            AnalysisResult.Type.NETWORK_VERIFY ->
                steps += "This method decides entitlement from a network/remote-config response. Force it to return true locally; the server may overwrite the state later."
            AnalysisResult.Type.LICENSE_GATE -> {
                steps += "This method uses the Play License Verification Library (or another license-check API)."
                steps += "Force the boolean result to true, or patch the license callback (`allow()` / grant path) so verification always succeeds."
                steps += "Server-managed licensing policies may re-check the license on a later launch."
            }
            AnalysisResult.Type.COROUTINE_GATE -> {
                if (candidate.suspendMethod || candidate.flowReturn) {
                    steps += "This gate is exposed as a suspend function or Flow. Make the Flow emit true (for example `flowOf(true)`) or resume the continuation with true."
                    steps += "If the Flow is hard to patch, find the synchronous boolean gate it calls in the same class and force that method to return true."
                } else {
                    steps += "This gate is used from coroutine code but returns a plain boolean. Force the return value to true."
                }
            }
            AnalysisResult.Type.ENCRYPTED_CONFIG -> {
                steps += "This method uses javax.crypto / MessageDigest. Identify the key, IV and cipher mode (often visible as dex string constants) and decrypt the config or license payload offline."
                steps += "If the decrypted payload drives a boolean flag, force that flag to true (AUTO-PATCH can force this method when it returns boolean)."
                steps += "If the app verifies a signature or checksum over the config, update or bypass that verification too."
            }
            AnalysisResult.Type.ROOT_GATE, AnalysisResult.Type.PREMIUM_CHECK,
            AnalysisResult.Type.OBSCURED_LOGIC, AnalysisResult.Type.WEB_GATE -> {
                if (candidate.reactiveAccessor) {
                    steps += "This accessor reads its boolean from a reactive holder (`getValue()` on StateFlow/LiveData/Rx subject)."
                    steps += "AUTO-PATCH forces the accessor itself to return `true`. If the UI collects the underlying flow directly instead of calling this accessor, flip the holder's initial/set value as well (see the reactive-holder findings)."
                } else if (isBooleanReturn(candidate.returnType)) {
                    steps += "Replace the body with `const/4 v0, 0x1` followed by `return v0` (or return Boolean.TRUE for boxed booleans) to force success."
                } else {
                    steps += "Trace the returned value and force the success branch."
                }
                if (callers.isNotEmpty()) {
                    steps += "Verify the call sites still behave: " +
                        callers.distinct().take(2).joinToString(", ") { it.replace('/', '.') }
                }
            }
            AnalysisResult.Type.NATIVE_GATE ->
                steps += "This gate lives in native code, not dex. Open the library in Ghidra/IDA, locate the referenced function and patch its branch, then re-sign."
            AnalysisResult.Type.RESOURCE_GATE ->
                steps += "This is paywall copy from resources.arsc. Decode with apktool/jadx and trace the gate method that controls this screen."
            AnalysisResult.Type.UNITY_METADATA ->
                steps += "Run Il2CppDumper on libil2cpp.so + global-metadata.dat, find the premium method in dump.cs, then patch libil2cpp.so."
            AnalysisResult.Type.FLUTTER_SNAPSHOT ->
                steps += "Use blutter against lib/arm64-v8a/libapp.so to locate the Dart gate, then patch libapp.so and re-sign."
            AnalysisResult.Type.XAMARIN_ASSEMBLY ->
                steps += "Extract the assemblies, open them in dnSpy/ILSpy (unpack assemblies.blob with pyxamstore when needed), patch the gate method to return true, then repack the store/APK and re-sign."
            AnalysisResult.Type.GODOT_SCRIPT ->
                steps += "Recover the project with GDRE Tools, patch the purchase gate in the recovered GDScript, repack the PCK and re-sign the APK."
            AnalysisResult.Type.UNREAL_PAK ->
                steps += "Extract the pak, list it with UnrealPak -List (or open it in FModel), patch the premium gate in the Blueprint/uasset or libUE4.so/libUnreal.so, repack the pak (rebuild or disable pak signing if enabled), replace it at the same APK path and re-sign."
            AnalysisResult.Type.LUA_GATE ->
                steps += "Plain .lua gates are rewritten in place by AUTO-PATCH. For compiled .luac bytecode, decompile with unluac/luadec, force the boolean guard to true, recompile (or drop the .luac to let the engine load the .lua), replace the script at the same APK path and re-sign."
            AnalysisResult.Type.HERMES_GATE ->
                steps += "AUTO-PATCH flips walker-verified Hermes gates in place (single/multi-getter replacement or conditional-jump flip). Manual fallback: disassemble the HBC bundle with hermes-dec/hbctool/hermes-decomp, force the gate branch or return true in HASM, reassemble, replace the bundle and re-sign. Asset-scanner findings include the exact HBC version and string id."
            AnalysisResult.Type.TLS_PINNING ->
                steps += "AUTO-PATCH neutralizes the TLS check (return-void for CertificatePinner/custom TrustManager, handler.proceed() for WebView SSL errors, or a rewritten network_security_config.xml)."
        }

        steps += "Rebuild the APK and sign it with your own key (or use the AUTO-PATCH button in this app)."
        steps += "Uninstall the original app first (signatures differ), then install the patched APK."
        steps += "Launch the app and verify the premium/VIP/Pro feature is unlocked."
        return steps
    }

    /** True when the class (or an ancestor) looks like an Android entry point. */
    private fun isEntryClass(classType: String, supers: Map<String, String?>): Boolean {
        var current: String? = classType
        var depth = 0
        while (current != null && depth < 30) {
            val simple = current.substringAfterLast('/').removeSuffix(";")
            if (ENTRY_CLASS_MARKERS.any { simple.contains(it) }) return true
            current = supers[current]
            depth++
        }
        return false
    }

    /** "Entry -> Manager -> isPremium" with long paths elided in the middle. */
    private fun formatEntryPath(path: List<String>): String {
        val shown = if (path.size > 5) path.take(3) + "..." + path.last() else path
        return shown.joinToString(" -> ") { it.replace('/', '.') }
    }

    private fun memberKey(name: String, params: String, returnType: String) =
        "$name($params)$returnType"

    private fun signatureOf(classType: String, method: Method): String {
        val params = method.parameterTypes.joinToString("") { it.toString() }
        return "$classType->${method.name}($params)${method.returnType}"
    }

    private fun signatureOfRef(ref: MethodReference): String {
        val params = ref.parameterTypes.joinToString("") { it.toString() }
        return "${ref.definingClass}->${ref.name}($params)${ref.returnType}"
    }
}

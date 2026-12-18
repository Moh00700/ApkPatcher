package com.apkpatcher.analyzer

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.jf.dexlib2.DexFileFactory
import org.jf.dexlib2.Opcodes
import org.jf.dexlib2.iface.ClassDef
import org.jf.dexlib2.iface.Method
import org.jf.dexlib2.iface.instruction.Instruction
import org.jf.dexlib2.iface.instruction.NarrowLiteralInstruction
import org.jf.dexlib2.iface.instruction.OneRegisterInstruction
import org.jf.dexlib2.iface.instruction.ReferenceInstruction
import org.jf.dexlib2.iface.reference.MethodReference
import org.jf.dexlib2.iface.reference.StringReference
import java.io.File
import java.util.zip.ZipFile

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
    val callerCount: Int = 0,
    val evidence: List<String> = emptyList(),
    /** Set for findings inside a plain JS asset (React Native / Cordova / Ionic). */
    val assetPath: String? = null,
    val assetToken: String? = null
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
        WEB_GATE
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
    private const val MAX_RESULTS = 40
    private const val MAX_WEAK_RESULTS = 6
    private const val MAX_CANDIDATES = 4000
    private const val MIN_CONFIDENCE = 45
    private const val ROOT_GATE_MIN_CALLERS = 2

    private val STRONG_NAMES = listOf(
        "isPremium", "isVip", "isPro", "isSubscribed", "isPurchased", "isPaid",
        "hasSubscription", "hasPremium", "hasPro", "hasUnlocked", "hasEntitlement",
        "checkLicense", "verifyPurchase", "verifyLicense", "checkBilling",
        "getSubscriptionStatus", "isTrialExpired", "isFeatureEnabled",
        "isPremiumUser", "isProUser", "isVipUser", "isPremiumMember", "isProMember",
        "getIsPremium", "getIsPro", "getIsVip", "userIsPremium", "userIsPro"
    )

    private val CONTEXT_WORDS = listOf(
        "premium", "vip", "subscription", "license", "licence", "billing",
        "purchase", "entitlement", "paywall", "iap", "store", "unlock", "pro"
    )

    /** Literals in the dex that are strong evidence of a paid gate. */
    private val PREMIUM_STRING = Regex(
        "(premium|\\bvip\\b|subscri|licen[cs]|purchase|entitlement|paywall|unlock|in-?app|\\btrial\\b|upgrade|billing|\\bsku\\b)",
        RegexOption.IGNORE_CASE
    )

    /** Third-party SDKs that must never be reported as app gates. */
    private val LIBRARY_PREFIXES = listOf(
        "Landroid/", "Landroidx/", "Lkotlin/", "Lkotlinx/", "Ljava/", "Ljavax/",
        "Ldalvik/", "Lsun/", "Lorg/json/", "Lorg/apache/", "Lorg/slf4j/",
        "Lorg/jetbrains/", "Lokhttp3/", "Lokio/", "Lretrofit2/",
        "Lcom/google/", "Lcom/squareup/", "Lcom/android/", "Lcom/facebook/",
        "Lcom/mbridge/", "Lcom/unity3d/", "Lcom/unity/", "Lcom/epicgames/",
        "Lcom/cocos2dx/", "Lcom/libgdx/", "Lcom/badlogic/", "Lcom/applovin/",
        "Lcom/ironsource/", "Lcom/vungle/", "Lcom/chartboost/", "Lcom/inmobi/",
        "Lcom/tapjoy/", "Lcom/adcolony/", "Lcom/mopub/", "Lcom/fyber/",
        "Lcom/startapp/", "Lcom/smaato/", "Lcom/mintegral/", "Lcom/bytedance/",
        "Lcom/pangle/", "Lcom/tencent/", "Lcom/adjust/", "Lcom/appsflyer/",
        "Lcom/onesignal/", "Lcom/amplitude/", "Lcom/mixpanel/", "Lcom/segment/",
        "Lcom/braze/", "Lcom/clevertap/", "Lcom/sentry/", "Lio/sentry/",
        "Lcom/bugsnag/", "Lcom/crashlytics/", "Lcom/flurry/", "Lcom/huawei/",
        "Lcom/bumptech/", "Lcom/airbnb/", "Lcom/jakewharton/", "Lcom/github/",
        "Ldagger/", "Lio/reactivex/", "Lorg/reactivestreams/", "Lorg/greenrobot/"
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
        val remoteConfigTouch: Boolean,
        val stringHit: Boolean,
        val invokesAnything: Boolean,
        val writesField: Boolean
    )

    private data class Body(
        var hasConstTrue: Boolean = false,
        var hasConstFalse: Boolean = false,
        var hasReturn: Boolean = false,
        var hasNetworkCall: Boolean = false,
        var hasBranch: Boolean = false,
        var hasObfuscation: Boolean = false,
        var constLine: Int = 0,
        var constRegister: Int = -1,
        var instrCount: Int = 0
    )

    private data class Scored(
        val candidate: CandidateInfo,
        val callers: List<String>,
        val confidence: Int,
        val tier: Int
    )

    suspend fun scan(apkFile: File, onResult: (AnalysisResult) -> Unit) = withContext(Dispatchers.IO) {
        val container = try {
            DexFileFactory.loadDexContainer(apkFile, Opcodes.getDefault())
        } catch (_: Exception) {
            return@withContext
        }

        val entryNames = try {
            container.dexEntryNames
        } catch (_: Exception) {
            listOf("classes.dex")
        }

        // ---- Pass 1: class list + evidence-bearing candidates ----
        val allClassTypes = ArrayList<String>()
        val candidates = LinkedHashMap<String, CandidateInfo>()

        for (entryName in entryNames) {
            val dexFile = try {
                container.getEntry(entryName)?.dexFile
            } catch (_: Exception) {
                null
            } ?: continue

            for (cls: ClassDef in dexFile.classes) {
                val classType = cls.type
                allClassTypes.add(classType)

                val dotted = classType.replace('/', '.').removePrefix("L").removeSuffix(";")
                val simple = dotted.substringAfterLast('.')
                val classContext = CONTEXT_WORDS.any { simple.contains(it, ignoreCase = true) }
                val obfuscatedClass = isObfuscatedClass(classType)

                for (method: Method in cls.methods) {
                    if (method.name.startsWith("access$")) continue

                    val strong = strongNameMatch(method.name, method.returnType)
                    val weakName = classContext && method.returnType == "Z"

                    val impl = method.implementation
                    val instructions: List<Instruction> = try {
                        impl?.instructions?.toList().orEmpty()
                    } catch (_: Exception) {
                        emptyList()
                    }

                    var billingTouch = false
                    var prefTouch = false
                    var remoteConfigTouch = false
                    var invokesAnything = false
                    var writesField = false
                    var stringHit = false
                    val evidence = ArrayList<String>()

                    for (instr in instructions) {
                        val op = instr.opcode.name
                        if (op.startsWith("IPUT") || op.startsWith("SPUT")) writesField = true
                        if (instr !is ReferenceInstruction) continue

                        when (val ref = instr.reference) {
                            is StringReference -> {
                                val s = ref.string
                                if (isPremiumString(s)) {
                                    stringHit = true
                                    if (evidence.size < 6) {
                                        evidence.add("string \"${s.take(60)}\"")
                                    }
                                }
                            }
                            is MethodReference -> {
                                if (op.startsWith("INVOKE")) invokesAnything = true
                                val dc = ref.definingClass
                                if (dc.startsWith("Lcom/android/billingclient/")) {
                                    billingTouch = true
                                    if (evidence.size < 6) evidence.add("billing ${ref.name}")
                                }
                                if (dc == "Landroid/content/SharedPreferences;" && ref.name == "getBoolean") {
                                    prefTouch = true
                                    if (evidence.size < 6) evidence.add("prefs getBoolean")
                                }
                                if (dc.startsWith("Lcom/google/firebase/remoteconfig/") && ref.name == "getBoolean") {
                                    remoteConfigTouch = true
                                    if (evidence.size < 6) evidence.add("remote config getBoolean")
                                }
                            }
                            else -> {}
                        }
                    }

                    val body = analyzeBody(instructions)

                    val isGetter = method.returnType == "Z" &&
                        method.parameterTypes.isEmpty() &&
                        impl != null &&
                        instructions.size in 1..40 &&
                        !invokesAnything &&
                        !writesField

                    val structural = isGetter && (
                        stringHit || classContext || billingTouch || prefTouch ||
                            remoteConfigTouch || obfuscatedClass
                        )

                    if (!strong && !weakName && !structural) continue

                    // Keep the candidate set bounded on huge APKs.
                    if (!strong && !weakName && candidates.size >= MAX_CANDIDATES) continue

                    val signature = signatureOf(classType, method)
                    if (candidates.containsKey(signature)) continue

                    candidates[signature] = CandidateInfo(
                        classType = classType,
                        dottedClass = dotted,
                        methodName = method.name,
                        returnType = method.returnType,
                        params = method.parameterTypes.joinToString("") { it.toString() },
                        signature = signature,
                        paramCount = method.parameterTypes.size,
                        nameMatch = strong,
                        classContext = classContext,
                        hasImplementation = impl != null,
                        body = body,
                        evidence = evidence.distinct().take(4),
                        billingTouch = billingTouch,
                        prefTouch = prefTouch,
                        remoteConfigTouch = remoteConfigTouch,
                        stringHit = stringHit,
                        invokesAnything = invokesAnything,
                        writesField = writesField
                    )
                }
            }
        }

        if (candidates.isEmpty()) return@withContext

        // ---- App-own filtering ----
        val appRoots = detectAppRoots(apkFile, allClassTypes)
        val appCandidates = candidates.values.filter { isAppOwn(it.classType, appRoots) }
        if (appCandidates.isEmpty()) return@withContext

        val appSignatures = appCandidates.map { it.signature }.toHashSet()

        // Interface dispatch fallback: index candidates by member signature.
        val byMember = HashMap<String, MutableList<String>>()
        for (c in appCandidates) {
            byMember.getOrPut(memberKey(c.methodName, c.params, c.returnType)) { ArrayList() }
                .add(c.signature)
        }

        // ---- Pass 2: count callers ----
        val callers = HashMap<String, MutableList<String>>()

        for (entryName in entryNames) {
            val dexFile = try {
                container.getEntry(entryName)?.dexFile
            } catch (_: Exception) {
                null
            } ?: continue

            for (cls: ClassDef in dexFile.classes) {
                for (method: Method in cls.methods) {
                    val impl = method.implementation ?: continue
                    val callerSig = "${cls.type}->${method.name}"

                    for (instr in impl.instructions) {
                        if (instr !is ReferenceInstruction) continue
                        val ref = instr.reference as? MethodReference ?: continue

                        val target = signatureOfRef(ref)
                        if (target in appSignatures) {
                            callers.getOrPut(target) { ArrayList() }.add(callerSig)
                            continue
                        }

                        if (!isAppOwn(ref.definingClass, appRoots)) continue
                        val mk = memberKey(
                            ref.name,
                            ref.parameterTypes.joinToString("") { it.toString() },
                            ref.returnType
                        )
                        val sameName = byMember[mk] ?: continue
                        if (sameName.size > 3) continue
                        for (s in sameName) callers.getOrPut(s) { ArrayList() }.add(callerSig)
                    }
                }
            }
        }

        // ---- Score + select ----
        val scored = appCandidates.mapNotNull { c ->
            val callerList = callers[c.signature].orEmpty().distinct()
            val n = callerList.size

            val strong = c.nameMatch ||
                c.billingTouch ||
                (c.stringHit && (c.prefTouch || c.remoteConfigTouch)) ||
                (c.stringHit && c.returnType == "Z" && n >= 1)

            val medium = c.classContext && c.returnType == "Z" && n >= 2 && !c.writesField

            val weak = c.returnType == "Z" &&
                n >= 4 &&
                isObfuscatedClass(c.classType) &&
                !c.invokesAnything &&
                !c.writesField &&
                c.body.instrCount <= 24

            if (!strong && !medium && !weak) return@mapNotNull null

            val tier = when {
                strong -> 0
                medium -> 1
                else -> 2
            }

            var score = 30
            if (c.nameMatch) score += 30
            if (c.billingTouch) score += 28
            if (c.remoteConfigTouch) score += 20
            if (c.prefTouch && c.stringHit) score += 22
            if (c.stringHit) score += 14
            if (c.returnType == "Z") score += 12
            if (c.classContext) score += 10
            score += when {
                n >= 5 -> 20
                n >= 2 -> 14
                n == 1 -> 6
                else -> -20
            }
            if (c.body.hasConstTrue || c.body.hasConstFalse) score += 6
            if (c.body.hasNetworkCall) score += 4
            if (c.body.instrCount in 1..24) score += 4
            if (c.writesField) score -= 15

            Scored(c, callerList, score.coerceIn(0, 99), tier)
        }
            .filter { it.confidence >= MIN_CONFIDENCE }
            .sortedWith(
                compareBy<Scored> { it.tier }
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
        var weakCount = 0
        for (s in unique) {
            if (s.tier == 2) {
                if (weakCount >= MAX_WEAK_RESULTS) continue
                weakCount++
            }
            top.add(s)
            if (top.size >= MAX_RESULTS) break
        }

        val rootSig = top.firstOrNull {
            it.tier == 0 &&
                it.callers.size >= ROOT_GATE_MIN_CALLERS &&
                it.candidate.hasImplementation
        }?.candidate?.signature
            ?: top.firstOrNull {
                it.tier == 0 && it.candidate.hasImplementation
            }?.candidate?.signature

        for (s in top) {
            onResult(
                buildResult(
                    candidate = s.candidate,
                    callers = s.callers,
                    confidence = s.confidence,
                    isRoot = s.candidate.signature == rootSig
                )
            )
        }
    }

    // ---------------------------------------------------------------------
    // App-own detection
    // ---------------------------------------------------------------------

    internal fun detectAppRoots(apk: File, classTypes: List<String>): List<String> {
        val manifestStrings = readManifestStrings(apk)
        if (manifestStrings.isNotEmpty()) {
            val pkgRegex = Regex("^[a-zA-Z][a-zA-Z0-9_]*(\\.[a-zA-Z][a-zA-Z0-9_]*)+$")
            val best = manifestStrings
                .filter { it.length in 4..100 && pkgRegex.matches(it) && !isKnownLibraryPackage(it) }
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
                return listOf(root)
            }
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

    /** Obfuscated app classes look like La/a/b; while SDKs keep readable packages. */
    private fun isObfuscatedClass(classType: String): Boolean {
        val parts = classType.removePrefix("L").removeSuffix(";").split('/')
        if (parts.isEmpty() || parts.any { it.isEmpty() }) return false
        return parts.all { it.length <= 2 }
    }

    private fun isKnownLibraryPackage(pkg: String): Boolean {
        val prefixes = listOf(
            "android.", "androidx.", "com.android.", "com.google.", "kotlin.", "kotlinx.",
            "java.", "javax.", "dalvik.", "sun.", "org.json.", "org.apache.", "org.jetbrains.",
            "org.slf4j.", "okhttp3.", "okio.", "retrofit2.", "com.squareup.", "com.facebook.",
            "com.mbridge.", "com.unity3d.", "com.unity.", "com.epicgames.", "com.cocos2dx.",
            "com.libgdx.", "com.badlogic.", "com.applovin.", "com.ironsource.", "com.vungle.",
            "com.chartboost.", "com.inmobi.", "com.tapjoy.", "com.adcolony.", "com.mopub.",
            "com.fyber.", "com.startapp.", "com.smaato.", "com.mintegral.", "com.bytedance.",
            "com.pangle.", "com.tencent.", "com.adjust.", "com.appsflyer.", "com.onesignal.",
            "com.amplitude.", "com.mixpanel.", "com.segment.", "com.braze.", "com.clevertap.",
            "com.sentry.", "io.sentry.", "com.bugsnag.", "com.crashlytics.", "com.flurry.",
            "com.huawei.", "com.bumptech.", "com.airbnb.", "com.jakewharton.", "com.github.",
            "dagger.", "io.reactivex.", "org.reactivestreams.", "org.greenrobot."
        )
        return prefixes.any { pkg.startsWith(it, ignoreCase = true) }
    }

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

    private fun parseStringPool(data: ByteArray): List<String> {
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
                val stringCount = u32(offset + 8).toInt()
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
                        var len = u8(p)
                        p++
                        if (len and 0x80 != 0) {
                            len = ((len and 0x7F) shl 8) or u8(p)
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
        return PREMIUM_STRING.containsMatchIn(s)
    }

    private fun strongNameMatch(name: String, returnType: String): Boolean {
        for (pattern in STRONG_NAMES) {
            if (name.equals(pattern, ignoreCase = true)) return true
            if (returnType == "Z" && name.length > pattern.length && name.startsWith(pattern, ignoreCase = true)) {
                val next = name[pattern.length]
                if (next.isUpperCase() || next == '_' || next.isDigit()) return true
            }
        }
        return false
    }

    private fun analyzeBody(instructions: List<Instruction>): Body {
        val body = Body(instrCount = instructions.size)

        instructions.forEachIndexed { index, instr ->
            val code = instr.opcode.name.lowercase()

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
            if (code == "move_exception" || code.startsWith("goto")) body.hasObfuscation = true

            if (instr is ReferenceInstruction && code.startsWith("invoke")) {
                val ref = runCatching { instr.reference.toString().lowercase() }.getOrDefault("")
                if (ref.contains("http") || ref.contains("socket") ||
                    ref.contains("okhttp") || ref.contains("retrofit") ||
                    ref.contains("landroid/net/") || ref.contains("ljava/net/")
                ) {
                    body.hasNetworkCall = true
                }
            }
        }

        if (body.hasNetworkCall) body.hasObfuscation = false
        return body
    }

    private fun buildResult(
        candidate: CandidateInfo,
        callers: List<String>,
        confidence: Int,
        isRoot: Boolean
    ): AnalysisResult {
        val body = candidate.body
        val type = when {
            isRoot -> AnalysisResult.Type.ROOT_GATE
            candidate.billingTouch -> AnalysisResult.Type.BILLING_GATE
            candidate.prefTouch && candidate.stringHit -> AnalysisResult.Type.PREF_GATE
            candidate.remoteConfigTouch -> AnalysisResult.Type.NETWORK_VERIFY
            body.hasNetworkCall -> AnalysisResult.Type.NETWORK_VERIFY
            body.hasConstFalse && body.hasReturn -> AnalysisResult.Type.FLAG_TOGGLE
            body.hasObfuscation && !body.hasConstTrue -> AnalysisResult.Type.OBSCURED_LOGIC
            body.hasBranch -> AnalysisResult.Type.BRANCH_GATE
            else -> AnalysisResult.Type.PREMIUM_CHECK
        }

        val callerTrace = if (callers.isEmpty()) {
            "no direct callers found (may be reached via interface or reflection)"
        } else {
            "called from ${callers.size} site(s): " +
                callers.distinct().take(3).joinToString(", ") { it.replace('/', '.') }
        }

        val description = when (type) {
            AnalysisResult.Type.ROOT_GATE ->
                "Central gate for this app. $callerTrace. Patch this method first — the other findings usually route through it."
            AnalysisResult.Type.BILLING_GATE ->
                "Reads Google Play Billing state (queryPurchases / Purchase.getPurchaseState). $callerTrace. Force this check to report a purchased state."
            AnalysisResult.Type.PREF_GATE ->
                "Reads a stored boolean (SharedPreferences) whose key looks premium-related. $callerTrace. Force the returned value to true."
            AnalysisResult.Type.NETWORK_VERIFY ->
                "Entitlement is decided remotely (network or remote config). $callerTrace. Force local success, but the server may re-check."
            AnalysisResult.Type.OBSCURED_LOGIC ->
                "Obfuscated branch logic around a paid check. $callerTrace. Inspect nearby constants and exception handlers."
            AnalysisResult.Type.FLAG_TOGGLE ->
                "Hardcoded boolean gate. $callerTrace. Flip the false constant near instruction #${body.constLine}."
            AnalysisResult.Type.BRANCH_GATE ->
                "Conditional branch controls access. $callerTrace. Patch the branch to always pass."
            AnalysisResult.Type.PREMIUM_CHECK ->
                "Likely premium gate. $callerTrace. Force the return value and verify the call sites."
            AnalysisResult.Type.WEB_GATE ->
                "Web/JS gate (handled by the asset scanner). $callerTrace. Edit the JavaScript asset manually."
        }

        val hint = when (type) {
            AnalysisResult.Type.ROOT_GATE ->
                "Force ${candidate.methodName} to return true (0x1)."
            AnalysisResult.Type.BILLING_GATE ->
                "Return true when the purchase state is PURCHASED (1), or force the whole method to true."
            AnalysisResult.Type.PREF_GATE ->
                "Force this method to return true instead of the stored preference value."
            AnalysisResult.Type.FLAG_TOGGLE -> {
                val reg = if (body.constRegister >= 0) "v${body.constRegister}" else "vX"
                "Change `const/4 $reg, 0x0` to `const/4 $reg, 0x1`."
            }
            AnalysisResult.Type.BRANCH_GATE ->
                "Replace the `if-*` branch with `goto` or invert the condition."
            AnalysisResult.Type.NETWORK_VERIFY ->
                "Hook this method to return true, or patch the remote entitlement response."
            AnalysisResult.Type.OBSCURED_LOGIC ->
                "Inspect in smali and patch the final return path."
            else ->
                "Force the method result to the expected success value."
        }

        val steps = buildSteps(candidate, type, body, callers)
        val patchable = (candidate.returnType == "Z" || candidate.returnType == "I") &&
            candidate.hasImplementation

        return AnalysisResult(
            type = type,
            location = "${candidate.dottedClass}.${candidate.methodName}(${candidate.params})",
            method = candidate.methodName,
            line = body.constLine.takeIf { body.hasConstTrue || body.hasConstFalse },
            confidence = confidence,
            description = description,
            patchHint = hint,
            className = candidate.dottedClass,
            classType = candidate.classType,
            methodSignature = candidate.signature,
            returnType = candidate.returnType,
            steps = steps,
            patchable = patchable,
            callerCount = callers.size,
            evidence = candidate.evidence
        )
    }

    private fun buildSteps(
        candidate: CandidateInfo,
        type: AnalysisResult.Type,
        body: Body,
        callers: List<String>
    ): List<String> {
        val steps = mutableListOf<String>()

        steps += "Open ${candidate.dottedClass} in jadx (Java view) or apktool (smali view)."
        steps += "Find method ${candidate.methodName}(${candidate.params}) — it returns ${candidate.returnType}."

        when (type) {
            AnalysisResult.Type.FLAG_TOGGLE -> {
                val reg = if (body.constRegister >= 0) "v${body.constRegister}" else "vX"
                steps += "Locate `const/4 $reg, 0x0` (instruction #${body.constLine})."
                steps += "Change the literal `0x0` to `0x1` so the boolean returns true."
            }
            AnalysisResult.Type.BRANCH_GATE ->
                steps += "Find the `if-*` branch that guards the premium path and replace it with `goto` (or invert `if-eqz`/`if-nez`)."
            AnalysisResult.Type.BILLING_GATE -> {
                steps += "This method consumes Play Billing state. Find the `getPurchaseState()` comparison and force the PURCHASED (1) path."
                steps += "If the check is `state == 1`, replace the comparison with `const/4 vX, 0x1` before the branch, or patch the method to `return true`."
                steps += "Apps with server-side receipt validation may re-lock the feature after a sync."
            }
            AnalysisResult.Type.PREF_GATE -> {
                steps += "The gate reads a SharedPreferences boolean. Force this method to `return true`, or write the preference before the read."
                steps += "Patching the method is safer: it works even if the preference is never written."
            }
            AnalysisResult.Type.NETWORK_VERIFY ->
                steps += "This method decides entitlement from a network/remote-config response. Force it to return true locally; the server may overwrite the state later."
            AnalysisResult.Type.ROOT_GATE, AnalysisResult.Type.PREMIUM_CHECK,
            AnalysisResult.Type.OBSCURED_LOGIC, AnalysisResult.Type.WEB_GATE -> {
                if (candidate.returnType == "Z") {
                    steps += "Replace the body with `const/4 v0, 0x1` followed by `return v0` (force success)."
                } else {
                    steps += "Trace the returned value and force the success branch."
                }
                if (callers.isNotEmpty()) {
                    steps += "Verify the call sites still behave: " +
                        callers.distinct().take(2).joinToString(", ") { it.replace('/', '.') }
                }
            }
        }

        steps += "Rebuild the APK and sign it with your own key (or use the AUTO-PATCH button in this app)."
        steps += "Uninstall the original app first (signatures differ), then install the patched APK."
        steps += "Launch the app and verify the premium/VIP/Pro feature is unlocked."
        return steps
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

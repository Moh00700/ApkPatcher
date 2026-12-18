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
    // --- new: patching + explanation metadata ---
    val className: String = "",
    val classType: String = "",
    val methodSignature: String = "",
    val returnType: String = "",
    val steps: List<String> = emptyList(),
    val patchable: Boolean = false,
    val callerCount: Int = 0
) {
    enum class Type { ROOT_GATE, PREMIUM_CHECK, NETWORK_VERIFY, OBSCURED_LOGIC, BRANCH_GATE, FLAG_TOGGLE }
}

/**
 * Traces premium/VIP/Pro gates through the dex call graph and keeps only app-own code.
 *
 * 1. Reads the APK manifest string pool to find the app package (falls back to the
 *    dominant non-library package cluster).
 * 2. Collects strong premium candidates (exact/prefixed method names, boolean methods
 *    in premium-ish classes) that belong to the app itself.
 * 3. Builds a call graph and scores candidates by name strength, boolean return,
 *    caller count, constant returns and body shape.
 * 4. Dedupes overloads, caps the list and marks the top concrete gate as ROOT_GATE.
 * 5. Emits step-by-step patch instructions and patch metadata per finding.
 */
object ApkAnalyzer {
    private const val MAX_RESULTS = 40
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
        "premium", "vip", "subscription", "license", "billing", "purchase", "entitlement"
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
        val nameMatch: Boolean,
        val hasImplementation: Boolean,
        val body: Body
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
        val confidence: Int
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

        // ---- Pass 1: class list + raw candidates (before app-own filtering) ----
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

                for (method: Method in cls.methods) {
                    if (method.name.startsWith("access$")) continue

                    val strong = strongNameMatch(method.name, method.returnType)
                    val weak = classContext && method.returnType == "Z"
                    if (!strong && !weak) continue

                    val impl = method.implementation
                    val signature = signatureOf(classType, method)
                    if (candidates.containsKey(signature)) continue

                    val instructions: List<Instruction> = try {
                        impl?.instructions?.toList().orEmpty()
                    } catch (_: Exception) {
                        emptyList()
                    }

                    candidates[signature] = CandidateInfo(
                        classType = classType,
                        dottedClass = dotted,
                        methodName = method.name,
                        returnType = method.returnType,
                        params = method.parameterTypes.joinToString("") { it.toString() },
                        signature = signature,
                        nameMatch = strong,
                        hasImplementation = impl != null,
                        body = analyzeBody(instructions)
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

        // ---- Pass 2: count real callers of app-own candidates ----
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
                        val ref = instr.reference
                        if (ref !is MethodReference) continue

                        val target = signatureOfRef(ref)
                        if (target in appSignatures) {
                            callers.getOrPut(target) { ArrayList() }.add(callerSig)
                        }
                    }
                }
            }
        }

        // ---- Score ----
        val scored = appCandidates.map { c ->
            val callerList = callers[c.signature] ?: emptyList()
            val body = c.body

            var score = 35
            if (c.nameMatch) score += 30
            if (c.returnType == "Z") score += 15
            score += when {
                callerList.size >= 5 -> 20
                callerList.size >= 2 -> 15
                callerList.isNotEmpty() -> 8
                else -> if (c.nameMatch) 0 else -25
            }
            if (body.hasConstTrue || body.hasConstFalse) score += 10
            if (body.hasNetworkCall) score += 5
            if (body.hasBranch) score += 5
            if (body.instrCount in 1..24) score += 5

            Scored(c, callerList, score.coerceIn(0, 99))
        }
            .filter { it.confidence >= MIN_CONFIDENCE }
            .sortedWith(
                compareByDescending<Scored> { it.confidence }
                    .thenByDescending { it.callers.size }
            )

        // Dedupe overloads: keep the best per class + method name.
        val seen = HashSet<String>()
        val unique = ArrayList<Scored>()
        for (s in scored) {
            val key = "${s.candidate.dottedClass}.${s.candidate.methodName}"
            if (seen.add(key)) unique.add(s)
        }

        val top = unique.take(MAX_RESULTS)

        val rootSig = top.firstOrNull {
            it.candidate.nameMatch && it.callers.size >= ROOT_GATE_MIN_CALLERS && it.candidate.hasImplementation
        }?.candidate?.signature
            ?: top.firstOrNull {
                it.candidate.nameMatch && it.callers.size >= ROOT_GATE_MIN_CALLERS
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

    private fun detectAppRoots(apk: File, classTypes: List<String>): List<String> {
        val manifestStrings = readManifestStrings(apk)
        if (manifestStrings.isNotEmpty()) {
            val pkgRegex = Regex("^[a-zA-Z][a-zA-Z0-9_]*(\\.[a-zA-Z][a-zA-Z0-9_]*)+$")
            val candidates = manifestStrings
                .filter { it.length in 4..100 && pkgRegex.matches(it) && !isKnownLibraryPackage(it) }
                .distinct()

            val best = candidates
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

    private fun isAppOwn(classType: String, appRoots: List<String>): Boolean {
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
            body.hasNetworkCall -> AnalysisResult.Type.NETWORK_VERIFY
            body.hasConstFalse && body.hasReturn -> AnalysisResult.Type.FLAG_TOGGLE
            body.hasObfuscation && !body.hasConstTrue -> AnalysisResult.Type.OBSCURED_LOGIC
            body.hasBranch -> AnalysisResult.Type.BRANCH_GATE
            else -> AnalysisResult.Type.PREMIUM_CHECK
        }

        val callerTrace = if (callers.isEmpty()) {
            "no direct callers found (may be reached via interface/reflection)"
        } else {
            "called from ${callers.size} site(s): " +
                callers.distinct().take(3).joinToString(", ") { it.replace('/', '.') }
        }

        val description = when (type) {
            AnalysisResult.Type.ROOT_GATE ->
                "Central premium/VIP gate. $callerTrace. Patch this method first — the other matches likely route through it."
            AnalysisResult.Type.NETWORK_VERIFY ->
                "Server-side entitlement check. $callerTrace. Force this method to return success or patch the remote response."
            AnalysisResult.Type.OBSCURED_LOGIC ->
                "Obfuscated branch logic around a premium check. $callerTrace. Inspect nearby constants and exception handlers."
            AnalysisResult.Type.FLAG_TOGGLE ->
                "Hardcoded boolean gate. $callerTrace. Flip the false constant near instruction #${body.constLine}."
            AnalysisResult.Type.BRANCH_GATE ->
                "Conditional branch controls access. $callerTrace. Patch the branch to always pass."
            else ->
                "Possible premium/license check. $callerTrace. Trace callers and force the return value."
        }

        val hint = when (type) {
            AnalysisResult.Type.ROOT_GATE ->
                "Force ${candidate.methodName} to return true (0x1)."
            AnalysisResult.Type.FLAG_TOGGLE -> {
                val reg = if (body.constRegister >= 0) "v${body.constRegister}" else "vX"
                "Change `const/4 $reg, 0x0` to `const/4 $reg, 0x1`."
            }
            AnalysisResult.Type.BRANCH_GATE ->
                "Replace the `if-*` branch with `goto` or invert the condition."
            AnalysisResult.Type.NETWORK_VERIFY ->
                "Hook this method to return true, or intercept/patch the remote entitlement response."
            AnalysisResult.Type.OBSCURED_LOGIC ->
                "Inspect in smali/bytecode and patch the final return path."
            else ->
                "Force the method result to the expected success value."
        }

        val steps = buildSteps(candidate, type, body, callers)
        val patchable = candidate.returnType == "Z" && candidate.hasImplementation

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
            callerCount = callers.size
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
            AnalysisResult.Type.NETWORK_VERIFY ->
                steps += "This method performs a network/server entitlement check. Force it to return true locally, or patch the response handling; a UI-only change may be overwritten by the server."
            AnalysisResult.Type.ROOT_GATE, AnalysisResult.Type.PREMIUM_CHECK, AnalysisResult.Type.OBSCURED_LOGIC -> {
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

    private fun signatureOf(classType: String, method: Method): String {
        val params = method.parameterTypes.joinToString("") { it.toString() }
        return "$classType->${method.name}($params)${method.returnType}"
    }

    private fun signatureOfRef(ref: MethodReference): String {
        val params = ref.parameterTypes.joinToString("") { it.toString() }
        return "${ref.definingClass}->${ref.name}($params)${ref.returnType}"
    }
}

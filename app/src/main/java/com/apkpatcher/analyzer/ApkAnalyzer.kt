package com.apkpatcher.analyzer

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.jf.dexlib2.DexFileFactory
import org.jf.dexlib2.Opcodes
import org.jf.dexlib2.iface.ClassDef
import org.jf.dexlib2.iface.Method
import org.jf.dexlib2.iface.instruction.Instruction
import org.jf.dexlib2.iface.instruction.NarrowLiteralInstruction
import org.jf.dexlib2.iface.instruction.ReferenceInstruction
import org.jf.dexlib2.iface.reference.MethodReference
import java.io.File

data class AnalysisResult(
    val type: Type,
    val location: String,
    val method: String,
    val line: Int? = null,
    val confidence: Int,
    val description: String,
    val patchHint: String
) {
    enum class Type { ROOT_GATE, PREMIUM_CHECK, NETWORK_VERIFY, OBSCURED_LOGIC, BRANCH_GATE, FLAG_TOGGLE }
}

/**
 * Traces premium/VIP/Pro gates through the dex call graph.
 *
 * Instead of reporting every method whose name looks premium-ish, this:
 *  1. collects strong candidates (exact/prefixed premium method names, or boolean
 *     methods inside premium/license/billing classes),
 *  2. builds a call graph of which methods actually invoke each candidate,
 *  3. scores candidates by name strength, boolean return, caller count, constant
 *     returns and body size,
 *  4. dedupes overloads, keeps only the top ranked gates and marks the highest
 *     ranked, most-called one as the ROOT_GATE.
 */
object ApkAnalyzer {
    private const val MAX_RESULTS = 40
    private const val MIN_CONFIDENCE = 45
    private const val ROOT_GATE_MIN_CALLERS = 2

    /** Method names that almost always represent a premium/entitlement gate. */
    private val STRONG_NAMES = listOf(
        "isPremium", "isVip", "isPro", "isSubscribed", "isPurchased", "isPaid",
        "hasSubscription", "hasPremium", "hasPro", "hasUnlocked", "hasEntitlement",
        "checkLicense", "verifyPurchase", "verifyLicense", "checkBilling",
        "getSubscriptionStatus", "isTrialExpired", "isFeatureEnabled",
        "isPremiumUser", "isProUser", "isVipUser", "isPremiumMember", "isProMember",
        "getIsPremium", "getIsPro", "getIsVip", "userIsPremium", "userIsPro"
    )

    /** Context words for boolean methods living in a premium-ish class. */
    private val CONTEXT_WORDS = listOf(
        "premium", "vip", "subscription", "license", "billing", "purchase", "entitlement"
    )

    /** Third-party namespaces that produce false positives (billing SDKs, UI kits, ...). */
    private val LIBRARY_PREFIXES = listOf(
        "Landroid/", "Landroidx/", "Lkotlin/", "Lkotlinx/", "Ljava/", "Ljavax/",
        "Lokhttp3/", "Lretrofit2/", "Lcom/google/", "Lcom/squareup/",
        "Lorg/jetbrains/", "Lcom/android/", "Lcom/facebook/", "Lcom/crashlytics/"
    )

    private data class Candidate(
        val classType: String,
        val dottedClass: String,
        val method: Method,
        val signature: String,
        val nameMatch: Boolean
    )

    private data class Body(
        var hasConstTrue: Boolean = false,
        var hasConstFalse: Boolean = false,
        var hasReturn: Boolean = false,
        var hasNetworkCall: Boolean = false,
        var hasBranch: Boolean = false,
        var hasObfuscation: Boolean = false,
        var constLine: Int = 0,
        var instrCount: Int = 0
    )

    private data class Scored(
        val candidate: Candidate,
        val body: Body,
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

        // ---- Pass 1: collect candidate gate methods ----
        val candidates = LinkedHashMap<String, Candidate>()

        for (entryName in entryNames) {
            val dexFile = try {
                container.getEntry(entryName)?.dexFile
            } catch (_: Exception) {
                null
            } ?: continue

            for (cls: ClassDef in dexFile.classes) {
                val classType = cls.type
                val dotted = classType.replace('/', '.').removePrefix("L").removeSuffix(";")
                val simple = dotted.substringAfterLast('.')
                val isLibrary = LIBRARY_PREFIXES.any { classType.startsWith(it) }
                val classContext = CONTEXT_WORDS.any { simple.contains(it, ignoreCase = true) }

                for (method: Method in cls.methods) {
                    if (method.name.startsWith("access$")) continue

                    val strong = strongNameMatch(method.name, method.returnType)
                    val weak = classContext && method.returnType == "Z"

                    if (!strong && !weak) continue
                    if (isLibrary && !strong) continue

                    val signature = signatureOf(classType, method)
                    if (!candidates.containsKey(signature)) {
                        candidates[signature] = Candidate(classType, dotted, method, signature, strong)
                    }
                }
            }
        }

        if (candidates.isEmpty()) return@withContext

        // ---- Pass 2: count real callers of each candidate ----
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
                        if (candidates.containsKey(target)) {
                            callers.getOrPut(target) { ArrayList() }.add(callerSig)
                        }
                    }
                }
            }
        }

        // ---- Score candidates ----
        val scored = candidates.values.map { c ->
            val instructions: List<Instruction> = try {
                c.method.implementation?.instructions?.toList().orEmpty()
            } catch (_: Exception) {
                emptyList()
            }

            val body = analyzeBody(instructions)
            val callerList = callers[c.signature] ?: emptyList()

            var score = 35
            if (c.nameMatch) score += 30
            if (c.method.returnType == "Z") score += 15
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

            Scored(c, body, callerList, score.coerceIn(0, 99))
        }
            .filter { it.confidence >= MIN_CONFIDENCE }
            .sortedWith(
                compareByDescending<Scored> { it.confidence }
                    .thenByDescending { it.callers.size }
            )

        // Dedupe overloads: keep the best-ranked entry per class + method name.
        val seen = HashSet<String>()
        val unique = ArrayList<Scored>()
        for (s in scored) {
            val key = "${s.candidate.dottedClass}.${s.candidate.method.name}"
            if (seen.add(key)) unique.add(s)
        }

        val top = unique.take(MAX_RESULTS)

        // The root gate: strongest, most-called, concrete (non-abstract) match.
        val rootSig = top.firstOrNull {
            it.candidate.nameMatch &&
                it.callers.size >= ROOT_GATE_MIN_CALLERS &&
                it.candidate.method.implementation != null
        }?.candidate?.signature
            ?: top.firstOrNull {
                it.candidate.nameMatch && it.callers.size >= ROOT_GATE_MIN_CALLERS
            }?.candidate?.signature

        for (s in top) {
            onResult(
                buildResult(
                    candidate = s.candidate,
                    body = s.body,
                    callers = s.callers,
                    confidence = s.confidence,
                    isRoot = s.candidate.signature == rootSig
                )
            )
        }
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
                    }
                    0 -> {
                        body.hasConstFalse = true
                        body.constLine = index
                    }
                }
            }

            if (code.startsWith("return")) body.hasReturn = true
            if (code.startsWith("if")) body.hasBranch = true

            if (code == "move_exception" || code.startsWith("goto")) {
                body.hasObfuscation = true
            }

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
        candidate: Candidate,
        body: Body,
        callers: List<String>,
        confidence: Int,
        isRoot: Boolean
    ): AnalysisResult {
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
                "Central premium/VIP gate. $callerTrace. Patch this method first — the other matches most likely route through it."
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
                "Patch ${candidate.dottedClass}.${candidate.method.name} to return true (0x1). This is the highest-ranked gate."
            AnalysisResult.Type.FLAG_TOGGLE ->
                "Smali: change `const/4 vX, 0x0` to `const/4 vX, 0x1` near the reported index."
            AnalysisResult.Type.BRANCH_GATE ->
                "Smali: replace the `if-*` branch with `goto` or invert the condition."
            AnalysisResult.Type.NETWORK_VERIFY ->
                "Hook this method to return true, or intercept/patch the remote entitlement response."
            AnalysisResult.Type.OBSCURED_LOGIC ->
                "Inspect in smali/bytecode and patch the final return path after confirming the logic."
            else ->
                "Force the method result to the expected success value."
        }

        val params = candidate.method.parameterTypes.joinToString("") { it.toString() }
        val location = "${candidate.dottedClass}.${candidate.method.name}($params)"

        return AnalysisResult(
            type = type,
            location = location,
            method = candidate.method.name,
            line = body.constLine.takeIf { body.hasConstTrue || body.hasConstFalse },
            confidence = confidence,
            description = description,
            patchHint = hint
        )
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

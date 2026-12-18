package com.apkpatcher.analyzer

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.jf.dexlib2.DexFileFactory
import org.jf.dexlib2.Opcodes
import org.jf.dexlib2.iface.ClassDef
import org.jf.dexlib2.iface.Method
import org.jf.dexlib2.iface.instruction.NarrowLiteralInstruction
import org.jf.dexlib2.iface.instruction.ReferenceInstruction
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
    enum class Type { PREMIUM_CHECK, NETWORK_VERIFY, OBSCURED_LOGIC, BRANCH_GATE, FLAG_TOGGLE }
}

object ApkAnalyzer {
    private val PREMIUM_SIGNATURES = listOf(
        "isPremium", "isVip", "isPro", "hasSubscription", "isPurchased",
        "checkLicense", "verifyPurchase", "getSubscriptionStatus",
        "isTrialExpired", "hasUnlocked", "isFeatureEnabled", "checkBilling"
    )

    private val TRIGGER_STRINGS = listOf(
        "premium", "vip", "pro", "subscription", "unlock", "paid", "billing",
        "license", "entitlement", "feature_flag", "gate", "restrict"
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

        for (entryName in entryNames) {
            val entry = try {
                container.getEntry(entryName)
            } catch (_: Exception) {
                null
            } ?: continue

            val dexFile = try {
                entry.dexFile
            } catch (_: Exception) {
                null
            } ?: continue

            for (cls: ClassDef in dexFile.classes) {
                val className = cls.type.replace('/', '.').removePrefix("L").removeSuffix(";")

                for (method: Method in cls.methods) {
                    val methodName = method.name
                    val methodSignature = "$className.$methodName"

                    val matchesSig = PREMIUM_SIGNATURES.any { methodName.contains(it, ignoreCase = true) }
                    val matchesPackage = TRIGGER_STRINGS.any { className.contains(it, ignoreCase = true) }

                    if (matchesSig || matchesPackage) {
                        analyzeMethod(method, methodSignature, onResult)
                    }
                }
            }
        }
    }

    private fun analyzeMethod(method: Method, methodSignature: String, onResult: (AnalysisResult) -> Unit) {
        val implementation = method.implementation ?: return
        val instructions = implementation.instructions.toList()
        if (instructions.isEmpty()) return

        var hasConstTrue = false
        var hasConstFalse = false
        var hasReturn = false
        var hasNetworkCall = false
        var hasObfuscation = false
        var constLine = 0

        instructions.forEachIndexed { index, instr ->
            val code = instr.opcode.name

            if (instr is NarrowLiteralInstruction && code.startsWith("const")) {
                when (instr.narrowLiteral) {
                    1 -> {
                        hasConstTrue = true
                        constLine = index
                    }
                    0 -> {
                        hasConstFalse = true
                        constLine = index
                    }
                }
            }

            if (code.startsWith("return")) {
                hasReturn = true
            }

            if (instr is ReferenceInstruction && code.startsWith("invoke")) {
                val ref = runCatching { instr.reference.toString().lowercase() }.getOrDefault("")
                if (ref.contains("http") || ref.contains("socket") || ref.contains("okhttp") || ref.contains("retrofit")) {
                    hasNetworkCall = true
                }
            }

            if (code == "move-exception" || code.startsWith("goto") || code.startsWith("if-")) {
                if (!hasNetworkCall) hasObfuscation = true
            }
        }

        val confidence = buildConfidence(hasConstTrue, hasConstFalse, hasNetworkCall, hasObfuscation, instructions.size)
        val type = when {
            hasNetworkCall -> AnalysisResult.Type.NETWORK_VERIFY
            hasObfuscation && !hasConstTrue -> AnalysisResult.Type.OBSCURED_LOGIC
            hasConstFalse && hasReturn -> AnalysisResult.Type.FLAG_TOGGLE
            instructions.any { it.opcode.name.startsWith("if-") } -> AnalysisResult.Type.BRANCH_GATE
            else -> AnalysisResult.Type.PREMIUM_CHECK
        }

        val description = when (type) {
            AnalysisResult.Type.NETWORK_VERIFY -> "Server-side entitlement check. Patches require hooking network responses or stubbing the client."
            AnalysisResult.Type.OBSCURED_LOGIC -> "Obfuscated or branch-heavy logic. Inspect nearby constants, reflection, or exception handlers."
            AnalysisResult.Type.FLAG_TOGGLE -> "Hardcoded boolean gate. Change the false constant near line $constLine to 0x1 (true)."
            AnalysisResult.Type.BRANCH_GATE -> "Conditional branch controls access. Patch the branch condition to always pass or bypass the gate."
            else -> "Possible premium/license check. Trace return value and callers to confirm patch point."
        }

        val hint = when (type) {
            AnalysisResult.Type.FLAG_TOGGLE -> "Smali: change `const/4 vX, 0x0` to `const/4 vX, 0x1` near the reported line."
            AnalysisResult.Type.BRANCH_GATE -> "Smali: replace the `if-*` branch with `goto` or invert the condition."
            AnalysisResult.Type.NETWORK_VERIFY -> "Hook this method to return true, or intercept/patch the remote entitlement response."
            AnalysisResult.Type.OBSCURED_LOGIC -> "Inspect the method in smali/bytecode and patch the final return path after confirming logic."
            else -> "Trace callers and force the method result to the expected success value."
        }

        onResult(
            AnalysisResult(
                type = type,
                location = methodSignature,
                method = method.name,
                line = constLine.takeIf { hasConstTrue || hasConstFalse },
                confidence = confidence,
                description = description,
                patchHint = hint
            )
        )
    }

    private fun buildConfidence(
        hasTrue: Boolean,
        hasFalse: Boolean,
        hasNetwork: Boolean,
        hasObfuscated: Boolean,
        instrCount: Int
    ): Int {
        var score = 50
        if (hasTrue || hasFalse) score += 20
        if (hasNetwork) score += 15
        if (hasObfuscated) score += 10
        if (instrCount < 10) score -= 10
        return score.coerceIn(0, 100)
    }
}

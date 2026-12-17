package com.apkpatcher.analyzer

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.jf.dexlib2.DexFileFactory
import org.jf.dexlib2.iface.ClassDef
import org.jf.dexlib2.iface.Instruction
import org.jf.dexlib2.iface.Method
import org.jf.dexlib2.util.MethodUtil
import java.io.File
import java.util.concurrent.atomic.AtomicBoolean

data class AnalysisResult(
    val type: Type,
    val location: String,
    val method: String,
    val line: Int? = null,
    val confidence: Int, // 0-100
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
        val dexFiles = DexFileFactory.loadDexFilesFromApk(apkFile, null, null)
        val processed = AtomicBoolean(false)

        for (dexFile in dexFiles) {
            for (cls: ClassDef in dexFile.classes) {
                val className = cls.type.replace('/', '.')

                for (method: Method in cls.methods) {
                    val methodName = method.name
                    val methodSignature = "$className.$methodName"
                    val isBooleanReturn = method.returnType == "Z"
                    val isVoidReturn = method.returnType == "V"

                    // 1. Direct signature match
                    val matchesSig = PREMIUM_SIGNATURES.any { methodName.contains(it, ignoreCase = true) }
                    val matchesPackage = className.any { TRIGGER_STRINGS.contains(it.lowercase()) }

                    if (matchesSig || matchesPackage) {
                        analyzeMethod(method, methodSignature, onResult, cls)
                    }
                }
            }
        }
    }

    private fun analyzeMethod(method: Method, methodSignature: String, onResult: (AnalysisResult) -> Unit, cls: ClassDef) {
        val instructions = method.instructions ?: return
        var hasConstTrue = false
        var hasConstFalse = false
        var hasReturn = false
        var hasNetworkCall = false
        var hasObfuscation = false
        var constLine = 0
        var returnLine = 0

        instructions.forEachIndexed { index, instr ->
            val code = instr.opcode.name.lowercase()
            val line = try { method.sourceFile?.let { instr.lineNumber } } catch (e: Exception) { index }

            if (code.contains("const") && code.contains("/z")) {
                val value = instr.tryGetConstant()?.toString()?.lowercase()
                if (value == "true") { hasConstTrue = true; constLine = line ?: index }
                if (value == "false") { hasConstFalse = true; constLine = line ?: index }
            }
            if (code.contains("return")) { hasReturn = true; returnLine = line ?: index }
            if (code.contains("invoke") && instr.tryGetReference()?.toString()?.lowercase().contains("http") == true) {
                hasNetworkCall = true
            }
            if (code.contains("move-exception") || code.contains("goto") || code.contains("if-")) {
                // Complex control flow detected
                if (!hasNetworkCall) hasObfuscation = true
            }
        }

        val confidence = buildConfidence(hasConstTrue, hasConstFalse, hasNetworkCall, hasObfuscation, instructions.size)
        val type = when {
            hasNetworkCall -> AnalysisResult.Type.NETWORK_VERIFY
            hasObfuscation && !hasConstTrue -> AnalysisResult.Type.OBSCURED_LOGIC
            hasConstFalse && hasReturn -> AnalysisResult.Type.FLAG_TOGGLE
            instructions.any { it.opcode.name.contains("if-") } -> AnalysisResult.Type.BRANCH_GATE
            else -> AnalysisResult.Type.PREMIUM_CHECK
        }

        val description = when (type) {
            AnalysisResult.Type.NETWORK_VERIFY -> "Server-side entitlement check. Patches require hooking network responses or stubbing the client."
            AnalysisResult.Type.OBSCURED_LOGIC -> "Obfuscated or XOR/byte-level check. Look for constant arrays or reflection stubs nearby."
            AnalysisResult.Type.FLAG_TOGGLE -> "Hardcoded boolean gate. Change constant at index $constLine to 0x1 (true)."
            AnalysisResult.Type.BRANCH_GATE -> "Conditional branch controls access. Patch branch condition to always pass or bypass gate."
            else -> "Standard license flag. Trace return value to calling methods."
        }

        val hint = when (type) {
            AnalysisResult.Type.FLAG_TOGGLE -> "Smali: Change `const/4 v0, 0x0` to `const/4 v0, 0x1`"
            AnalysisResult.Type.BRANCH_GATE -> "Smali: Replace `if-eqz v0, :cond` with `goto` or invert condition"
            AnalysisResult.Type.NETWORK_VERIFY -> "Frida: Override method to return true. Intercept TLS if validation is remote."
            AnalysisResult.Type.OBSCURED_LOGIC -> "IDA/Bytecode: Dump method, find XOR keys or reflection calls, patch return."
            else -> "Trace callers: `invoke-static {v0}, Lcom/pkg/Class;->method()Z`"
        }

        onResult(AnalysisResult(type, methodSignature, "Line ~$constLine", confidence, description, hint))
    }

    private fun buildConfidence(hasTrue: Boolean, hasFalse: Boolean, hasNetwork: Boolean, hasObfuscated: Boolean, instrCount: Int): Int {
        var score = 50
        if (hasTrue || hasFalse) score += 20
        if (hasNetwork) score += 15
        if (hasObfuscated) score += 10
        if (instrCount < 10) score -= 10 // Too simple, likely stub
        return score.coerceIn(0, 100)
    }
}

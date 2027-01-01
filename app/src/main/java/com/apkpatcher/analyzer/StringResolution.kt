package com.apkpatcher.analyzer

import org.jf.dexlib2.Opcode
import org.jf.dexlib2.iface.Method
import org.jf.dexlib2.iface.instruction.Instruction
import org.jf.dexlib2.iface.instruction.NarrowLiteralInstruction
import org.jf.dexlib2.iface.instruction.OneRegisterInstruction
import org.jf.dexlib2.iface.instruction.ReferenceInstruction
import org.jf.dexlib2.iface.instruction.TwoRegisterInstruction
import org.jf.dexlib2.iface.reference.MethodReference
import org.jf.dexlib2.iface.reference.StringReference
import org.jf.dexlib2.iface.value.AnnotationEncodedValue
import org.jf.dexlib2.iface.value.ArrayEncodedValue
import org.jf.dexlib2.iface.value.EncodedValue
import org.jf.dexlib2.iface.value.StringEncodedValue

/**
 * String resolution for obfuscated keys: direct const-strings, move
 * chains, StringBuilder/concat reconstruction and Base64 literals,
 * plus the ±window collector used by windowed detection. Extracted
 * from ApkAnalyzer (god-file split); behavior is unchanged.
 */
internal object StringResolution {

    /**
     * All string values carried by a method's annotations (annotation
     * type names included), recursing into nested annotations/arrays.
     * This surfaces Room `@Query("SELECT is_premium …")`, Retrofit
     * `@GET("premium/status")` and similar declaration-site signals
     * that never appear as instructions in the method body.
     */
    internal fun annotationStrings(method: Method): List<String> {
        val out = ArrayList<String>()
        for (annotation in method.annotations) {
            out.add(annotation.type)
            for (element in annotation.elements) {
                collectAnnotationStrings(element.value, out, depth = 0)
            }
        }
        return out
    }

    private fun collectAnnotationStrings(value: EncodedValue?, out: MutableList<String>, depth: Int) {
        if (value == null || depth > 3) return
        when (value) {
            is StringEncodedValue -> out.add(value.value)
            is AnnotationEncodedValue -> {
                out.add(value.type)
                for (element in value.elements) {
                    collectAnnotationStrings(element.value, out, depth + 1)
                }
            }
            is ArrayEncodedValue -> {
                for (item in value.value) collectAnnotationStrings(item, out, depth + 1)
            }
            else -> Unit
        }
    }

    /** True when the method carries an `@JavascriptInterface` annotation. */
    internal fun hasJavascriptInterfaceAnnotation(method: Method): Boolean =
        method.annotations.any { it.type.contains("JavascriptInterface") }

/** Last const-int literal loaded into [reg] within a small backwards window. */
internal fun intConstBefore(
    instructions: List<Instruction>,
    invokeIndex: Int,
    reg: Int
): Int? {
    var j = invokeIndex - 1
    val floor = maxOf(0, invokeIndex - 28)
    while (j >= floor) {
        val ins = instructions[j]
        if (ins is OneRegisterInstruction && ins.registerA == reg) {
            return when (ins.opcode) {
                Opcode.CONST_4, Opcode.CONST_8, Opcode.CONST_16 ->
                    (ins as? NarrowLiteralInstruction)?.narrowLiteral
                else -> null
            }
        }
        j--
    }
    return null
}

internal fun stringKeyBefore(
    instructions: List<Instruction>,
    invokeIndex: Int,
    keyRegister: Int
): String? = resolvedStringBefore(instructions, invokeIndex, keyRegister, 0)

internal fun resolvedStringBefore(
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
                        return reconstructStringFromProducer(instructions, j - 1, depth)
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

internal fun reconstructStringFromProducer(
    instructions: List<Instruction>,
    producerIndex: Int,
    depth: Int
): String? {
    val ins = instructions.getOrNull(producerIndex) ?: return null
    val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference
        ?: return null
    val regs = invokeArgRegisters(ins) ?: return null
    return when {
        ref.definingClass == "Ljava/lang/StringBuilder;" && ref.name == "toString" -> {
            val builderReg = regs.firstOrNull() ?: return null
            val parts = ArrayList<String>()
            var k = producerIndex - 1
            val floor = maxOf(0, producerIndex - 40)
            while (k >= floor) {
                val surr = (instructions[k] as? ReferenceInstruction)?.reference
                    as? MethodReference
                val sregs = invokeArgRegisters(instructions[k])
                if (surr != null && sregs != null && sregs.firstOrNull() == builderReg) {
                    val firstParam = surr.parameterTypes.firstOrNull()?.toString()
                    if (surr.name == "append" &&
                        (firstParam == "Ljava/lang/String;" ||
                            firstParam == "Ljava/lang/CharSequence;")
                    ) {
                        val frag = sregs.getOrNull(1)
                            ?.let { resolvedStringBefore(instructions, k, it, depth + 1) }
                        if (frag != null) parts.add(frag)
                    } else if (surr.name == "<init>" && firstParam == "Ljava/lang/String;") {
                        val frag = sregs.getOrNull(1)
                            ?.let { resolvedStringBefore(instructions, k, it, depth + 1) }
                        if (frag != null) parts.add(frag)
                        break
                    }
                }
                k--
            }
            parts.asReversed().joinToString("").takeIf { it.isNotEmpty() }
        }
        ref.definingClass == "Ljava/lang/String;" && ref.name == "concat" -> {
            val recv = regs.getOrNull(0)
                ?.let { resolvedStringBefore(instructions, producerIndex, it, depth + 1) }
            val arg = regs.getOrNull(1)
                ?.let { resolvedStringBefore(instructions, producerIndex, it, depth + 1) }
            if (recv == null || arg == null) null else recv + arg
        }
        ref.name == "decode" && ref.definingClass.contains("Base64") -> {
            // android.util.Base64.decode(String, int) is static: the
            // encoded text is the first argument register (C).
            val encoded = regs.firstOrNull()
                ?.let { resolvedStringBefore(instructions, producerIndex, it, depth + 1) }
            encoded?.let { decodeBase64TextOrNull(it) }
        }
        else -> null
    }
}

internal fun decodeBase64TextOrNull(value: String): String? {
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

internal fun windowPremiumStrings(
    instructions: List<Instruction>,
    centerIndex: Int,
    radius: Int
): List<String> {
    val from = maxOf(0, centerIndex - radius)
    val to = minOf(instructions.lastIndex, centerIndex + radius)
    val consts = ArrayList<String>()
    for (j in from..to) {
        val ins = instructions[j]
        if (ins.opcode != Opcode.CONST_STRING && ins.opcode != Opcode.CONST_STRING_JUMBO) {
            continue
        }
        val ref = (ins as? ReferenceInstruction)?.reference as? StringReference
            ?: continue
        consts.add(ref.string)
    }
    val out = LinkedHashSet<String>()
    for (s in consts) {
        out.add(s)
        decodeBase64TextOrNull(s)?.let { out.add(it) }
    }
    for (i in 0 until consts.lastIndex) {
        val joined = consts[i] + consts[i + 1]
        if (joined.length <= 160) out.add(joined)
    }
    return out.toList()
}
}

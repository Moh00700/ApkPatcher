package com.apkpatcher.patcher

import org.jf.dexlib2.Opcode
import org.jf.dexlib2.builder.MutableMethodImplementation
import org.jf.dexlib2.builder.instruction.BuilderInstruction11n
import org.jf.dexlib2.builder.instruction.BuilderInstruction21c
import org.jf.dexlib2.builder.instruction.BuilderInstruction21s
import org.jf.dexlib2.iface.MethodImplementation
import org.jf.dexlib2.iface.instruction.FiveRegisterInstruction
import org.jf.dexlib2.iface.instruction.Instruction
import org.jf.dexlib2.iface.instruction.NarrowLiteralInstruction
import org.jf.dexlib2.iface.instruction.OneRegisterInstruction
import org.jf.dexlib2.iface.instruction.ReferenceInstruction
import org.jf.dexlib2.iface.instruction.RegisterRangeInstruction
import org.jf.dexlib2.iface.reference.FieldReference
import org.jf.dexlib2.iface.reference.MethodReference
import org.jf.dexlib2.immutable.reference.ImmutableFieldReference

/**
 * Storage-backend flip strategies (SharedPreferences, encrypted prefs,
 * MMKV, Hawk, Paper) extracted from ApkPatcher (god-file split).
 * Shared helpers (string-key resolution, register writes, const-one
 * checks) stay in ApkPatcher and are referenced through it.
 */
internal object StorageStrategies {
    internal const val BOXED_BOOLEAN = "Ljava/lang/Boolean;"

internal data class StorageCallLayout(
    val keySlot: Int,
    val valueSlot: Int,
    val objectValue: Boolean,
    /** Key register holds a DataStore Preferences.Key built by booleanPreferencesKey. */
    val dataStoreKey: Boolean = false
)

internal fun isPutBooleanInvoke(ins: Instruction): MethodReference? {
    if (ins !is ReferenceInstruction) return null
    val ref = ins.reference as? MethodReference ?: return null
    val isPrefsPut = ref.definingClass ==
        "Landroid/content/SharedPreferences\$Editor;" && ref.name == "putBoolean"
    val isMmkvEncode = ref.definingClass.startsWith("Lcom/tencent/mmkv/") &&
        ref.name == "encode" &&
        ref.parameterTypes.map { it.toString() } ==
        listOf("Ljava/lang/String;", "Z")
    if (!isPrefsPut && !isMmkvEncode) return null
    return ref
}

internal fun storageWriteLayout(ref: MethodReference): StorageCallLayout? {
    val dc = ref.definingClass
    val params = ref.parameterTypes.map { it.toString() }
    return when {
        dc == "Landroid/content/SharedPreferences\$Editor;" &&
            ref.name == "putBoolean" -> StorageCallLayout(1, 2, false)
        dc.startsWith("Lcom/tencent/mmkv/") && ref.name == "encode" &&
            params == listOf("Ljava/lang/String;", "Z") ->
            StorageCallLayout(1, 2, false)
        dc.startsWith("Lcom/tencent/mmkv/") && ref.name == "encode" &&
            params == listOf("Ljava/lang/String;", "Ljava/lang/Boolean;") ->
            StorageCallLayout(1, 2, true)
        dc.startsWith("Lcom/orhanobut/hawk/") && ref.name == "put" ->
            StorageCallLayout(0, 1, true)
        dc == "Lio/paperdb/Book;" && ref.name == "write" ->
            StorageCallLayout(1, 2, true)
        // DataStore Preferences write (MutablePreferences.set/put with a
        // Preferences.Key + boxed value): flip the literal false load.
        dc == "Landroidx/datastore/preferences/core/MutablePreferences;" &&
            (ref.name == "set" || ref.name == "put") &&
            params.size == 2 -> StorageCallLayout(1, 2, true, dataStoreKey = true)
        else -> null
    }
}

/** Resolves the storage key name feeding [keyRegister] at invoke [index]. */
internal fun resolveStorageKeyBefore(
    instructions: List<Instruction>,
    index: Int,
    keyRegister: Int,
    layout: StorageCallLayout
): String? = if (layout.dataStoreKey) {
    dataStoreKeyNameBeforePatcher(instructions, index, keyRegister)
} else {
    ApkPatcher.stringKeyBeforePatcher(instructions, index, keyRegister)
}

/**
 * DataStore key resolution: scan backwards for a
 * `booleanPreferencesKey("name")` invoke whose move-result-object landed
 * in [keyRegister], then resolve its string argument register.
 */
internal fun dataStoreKeyNameBeforePatcher(
    instructions: List<Instruction>,
    index: Int,
    keyRegister: Int
): String? {
    for (j in index - 1 downTo 0) {
        val ins = instructions[j]
        val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference
            ?: continue
        if (ref.name != "booleanPreferencesKey") continue
        val five = ins as? FiveRegisterInstruction ?: continue
        if (five.registerCount < 1) continue
        val next = instructions.getOrNull(j + 1) as? OneRegisterInstruction
        if (next == null || next.registerA != keyRegister) continue
        if (instructions[j + 1].opcode != Opcode.MOVE_RESULT_OBJECT) continue
        return ApkPatcher.stringKeyBeforePatcher(instructions, j, five.registerC)
    }
    return null
}

internal fun storageReadLayout(ref: MethodReference): StorageCallLayout? {
    val dc = ref.definingClass
    return when {
        (dc == "Landroid/content/SharedPreferences;" ||
            dc.contains("EncryptedSharedPreferences")) &&
            ref.name == "getBoolean" -> StorageCallLayout(1, 2, false)
        dc.startsWith("Lcom/tencent/mmkv/") && ref.name == "decodeBool" ->
            StorageCallLayout(1, 2, false)
        dc.startsWith("Lcom/orhanobut/hawk/") && ref.name == "get" ->
            StorageCallLayout(0, 1, true)
        dc == "Lio/paperdb/Book;" && ref.name == "read" ->
            StorageCallLayout(1, 2, true)
        else -> null
    }
}

internal fun fiveRegisterAt(five: FiveRegisterInstruction, slot: Int): Int = when (slot) {
    0 -> five.registerC
    1 -> five.registerD
    else -> five.registerE
}

internal fun findBooleanLoadBeforePatcher(
    instructions: List<Instruction>,
    index: Int,
    register: Int,
    trueValue: Boolean
): Int {
    var j = index - 1
    val floor = maxOf(0, index - 16)
    while (j >= floor) {
        val ins = instructions[j]
        val one = ins as? OneRegisterInstruction
        if (one != null && one.registerA == register) {
            if (ins.opcode == Opcode.SGET_OBJECT) {
                val ref = (ins as? ReferenceInstruction)?.reference as? FieldReference
                val wanted = if (trueValue) "TRUE" else "FALSE"
                return if (ref != null && ref.definingClass == BOXED_BOOLEAN &&
                    ref.name == wanted && ref.type == BOXED_BOOLEAN
                ) {
                    j
                } else {
                    -1
                }
            }
            val narrow = ins as? NarrowLiteralInstruction
            if (narrow != null &&
                (ins.opcode == Opcode.CONST_4 || ins.opcode == Opcode.CONST_16)
            ) {
                val wantedLit = if (trueValue) 1 else 0
                return if (narrow.narrowLiteral == wantedLit) j else -1
            }
            return -1
        }
        j--
    }
    return -1
}

internal fun findZeroConstBefore(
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
        } else if (ApkPatcher.writesRegister(ins, register)) {
            return -1
        }
        j--
    }
    return -1
}

internal fun invokeUsesRegister(ins: Instruction, register: Int): Boolean {
    val five = ins as? FiveRegisterInstruction
    if (five != null && five.registerCount > 0) {
        val regs = intArrayOf(
            five.registerC, five.registerD, five.registerE,
            five.registerF, five.registerG
        )
        if (regs.take(five.registerCount).contains(register)) return true
    }
    val range = ins as? RegisterRangeInstruction
    return range != null && register >= range.startRegister &&
        register < range.startRegister + range.registerCount
}

internal fun registerConsumedByInvoke(
    instructions: List<Instruction>,
    from: Int,
    to: Int,
    register: Int
): Boolean {
    for (j in from until to) {
        if (invokeUsesRegister(instructions[j], register)) return true
    }
    return false
}

internal fun consumedBeforeRewrite(
    instructions: List<Instruction>,
    from: Int,
    register: Int
): Boolean {
    var j = from
    val limit = minOf(instructions.size, from + 32)
    while (j < limit) {
        val ins = instructions[j]
        if (invokeUsesRegister(ins, register)) return true
        if (ApkPatcher.writesRegister(ins, register)) return false
        j++
    }
    return false
}

internal fun flipPrefWriteTrue(
    impl: MethodImplementation,
    key: String?
): MethodImplementation? {
    val mutable = MutableMethodImplementation(impl)
    val instructions = mutable.instructions.toList()
    data class Action(
        val index: Int,
        val register: Int,
        val opcode: Opcode,
        val insert: Boolean,
        val literal: Int = 1,
        val sget: Boolean = false
    )
    val actions = ArrayList<Action>()
    for (i in instructions.indices) {
        val ref = (instructions[i] as? ReferenceInstruction)?.reference
            as? MethodReference ?: continue
        val layout = storageWriteLayout(ref) ?: continue
        val five = instructions[i] as? FiveRegisterInstruction ?: continue
        if (five.registerCount < layout.valueSlot + 1) continue
        val keyReg = fiveRegisterAt(five, layout.keySlot)
        val valueReg = fiveRegisterAt(five, layout.valueSlot)
        if (key != null &&
            resolveStorageKeyBefore(instructions, i, keyReg, layout) != key
        ) {
            continue
        }
        if (i == 0) continue
        val loadIndex = if (layout.objectValue) {
            findBooleanLoadBeforePatcher(instructions, i, valueReg, trueValue = false)
        } else {
            findZeroConstBefore(instructions, i, valueReg)
        }
        if (loadIndex < 0) continue
        val consumed = registerConsumedByInvoke(
            instructions, loadIndex + 1, i, valueReg
        )
        actions += if (consumed) {
            // The false load fed an earlier invoke (e.g. prefs mode):
            // flipping it would break that call. Insert a fresh true
            // load immediately before the storage write instead.
            Action(
                i, valueReg,
                if (layout.objectValue) Opcode.SGET_OBJECT else Opcode.CONST_4,
                insert = true, sget = layout.objectValue
            )
        } else {
            Action(
                loadIndex, valueReg, instructions[loadIndex].opcode,
                insert = false, sget = layout.objectValue
            )
        }
        // If the register is reused later (typically as the next
        // getSharedPreferences mode), restore its zero right after this
        // call's result has been captured.
        val moveResultIndex = i + 1
        val moveResult = instructions.getOrNull(moveResultIndex)
        val destReg = (moveResult as? OneRegisterInstruction)?.registerA
        if (moveResult != null && moveResult.opcode.name.startsWith("move-result") &&
            destReg != null && destReg != valueReg &&
            consumedBeforeRewrite(instructions, moveResultIndex + 1, valueReg)
        ) {
            actions += Action(
                moveResultIndex + 1, valueReg,
                if (layout.objectValue) Opcode.SGET_OBJECT else Opcode.CONST_4,
                insert = true, literal = 0, sget = layout.objectValue
            )
        }
    }
    if (actions.isEmpty()) return null
    // Apply right-to-left so insertions do not shift pending indices.
    for (action in actions.sortedByDescending { it.index }) {
        if (action.sget) {
            val fieldRef = ImmutableFieldReference(
                BOXED_BOOLEAN,
                if (action.literal == 1) "TRUE" else "FALSE",
                BOXED_BOOLEAN
            )
            val instr = BuilderInstruction21c(Opcode.SGET_OBJECT, action.register, fieldRef)
            if (action.insert) {
                mutable.addInstruction(action.index, instr)
            } else {
                mutable.replaceInstruction(action.index, instr)
            }
        } else if (action.insert) {
            mutable.addInstruction(
                action.index,
                BuilderInstruction11n(Opcode.CONST_4, action.register, action.literal)
            )
        } else if (action.opcode == Opcode.CONST_4) {
            mutable.replaceInstruction(
                action.index,
                BuilderInstruction11n(Opcode.CONST_4, action.register, action.literal)
            )
        } else {
            mutable.replaceInstruction(
                action.index,
                BuilderInstruction21s(Opcode.CONST_16, action.register, action.literal)
            )
        }
    }
    return mutable
}

internal fun flipPrefReadDefaultTrue(
    impl: MethodImplementation,
    key: String?
): MethodImplementation? {
    val mutable = MutableMethodImplementation(impl)
    val instructions = mutable.instructions.toList()
    data class Action(
        val index: Int,
        val register: Int,
        val opcode: Opcode,
        val insert: Boolean,
        val literal: Int = 1,
        val sget: Boolean = false
    )
    val actions = ArrayList<Action>()
    for (i in instructions.indices) {
        val ins = instructions[i]
        if (ins !is ReferenceInstruction) continue
        val ref = ins.reference as? MethodReference ?: continue
        val layout = storageReadLayout(ref) ?: continue
        val five = ins as? FiveRegisterInstruction ?: continue
        if (five.registerCount < layout.valueSlot + 1) continue
        val keyReg = fiveRegisterAt(five, layout.keySlot)
        val defaultReg = fiveRegisterAt(five, layout.valueSlot)
        if (key != null &&
            ApkPatcher.stringKeyBeforePatcher(instructions, i, keyReg) != key
        ) {
            continue
        }
        if (i == 0) continue
        val loadIndex = if (layout.objectValue) {
            findBooleanLoadBeforePatcher(instructions, i, defaultReg, trueValue = false)
        } else {
            findZeroConstBefore(instructions, i, defaultReg)
        }
        if (loadIndex < 0) continue
        val consumed = registerConsumedByInvoke(
            instructions, loadIndex + 1, i, defaultReg
        )
        actions += if (consumed) {
            // The false load fed an earlier invoke (the prefs mode
            // argument, reused as the default register): flipping it
            // would break that call. Insert a fresh true load
            // immediately before the read instead.
            Action(
                i, defaultReg,
                if (layout.objectValue) Opcode.SGET_OBJECT else Opcode.CONST_4,
                insert = true, sget = layout.objectValue
            )
        } else {
            Action(
                loadIndex, defaultReg, instructions[loadIndex].opcode,
                insert = false, sget = layout.objectValue
            )
        }
        // If the register is reused later (typically as the next
        // getSharedPreferences mode), restore its zero right after this
        // call's result has been captured.
        val moveResultIndex = i + 1
        val moveResult = instructions.getOrNull(moveResultIndex)
        val destReg = (moveResult as? OneRegisterInstruction)?.registerA
        if (moveResult != null && moveResult.opcode.name.startsWith("move-result") &&
            destReg != null && destReg != defaultReg &&
            consumedBeforeRewrite(instructions, moveResultIndex + 1, defaultReg)
        ) {
            actions += Action(
                moveResultIndex + 1, defaultReg,
                if (layout.objectValue) Opcode.SGET_OBJECT else Opcode.CONST_4,
                insert = true, literal = 0, sget = layout.objectValue
            )
        }
    }
    if (actions.isEmpty()) return null
    // Apply right-to-left so insertions do not shift pending indices.
    for (action in actions.sortedByDescending { it.index }) {
        if (action.sget) {
            val fieldRef = ImmutableFieldReference(
                BOXED_BOOLEAN,
                if (action.literal == 1) "TRUE" else "FALSE",
                BOXED_BOOLEAN
            )
            val instr = BuilderInstruction21c(Opcode.SGET_OBJECT, action.register, fieldRef)
            if (action.insert) {
                mutable.addInstruction(action.index, instr)
            } else {
                mutable.replaceInstruction(action.index, instr)
            }
        } else if (action.insert) {
            mutable.addInstruction(
                action.index,
                BuilderInstruction11n(Opcode.CONST_4, action.register, action.literal)
            )
        } else if (action.opcode == Opcode.CONST_4) {
            mutable.replaceInstruction(
                action.index,
                BuilderInstruction11n(Opcode.CONST_4, action.register, action.literal)
            )
        } else {
            mutable.replaceInstruction(
                action.index,
                BuilderInstruction21s(Opcode.CONST_16, action.register, action.literal)
            )
        }
    }
    return mutable
}

internal fun verifiedPrefWrite(impl: MethodImplementation, key: String): Boolean {
    val instructions = try {
        impl.instructions.toList()
    } catch (_: Throwable) {
        return false
    }
    for (i in instructions.indices) {
        val ref = (instructions[i] as? ReferenceInstruction)?.reference
            as? MethodReference ?: continue
        val layout = storageWriteLayout(ref) ?: continue
        val five = instructions[i] as? FiveRegisterInstruction ?: continue
        if (five.registerCount < layout.valueSlot + 1) continue
        val keyReg = fiveRegisterAt(five, layout.keySlot)
        val valueReg = fiveRegisterAt(five, layout.valueSlot)
        if (resolveStorageKeyBefore(instructions, i, keyReg, layout) != key) continue
        val verified = if (layout.objectValue) {
            findBooleanLoadBeforePatcher(instructions, i, valueReg, trueValue = true) >= 0
        } else {
            ApkPatcher.constOneBefore(instructions, i, valueReg)
        }
        if (verified) return true
    }
    return false
}

internal fun verifiedPrefReadDefault(impl: MethodImplementation, key: String): Boolean {
    val instructions = try {
        impl.instructions.toList()
    } catch (_: Throwable) {
        return false
    }
    for (i in instructions.indices) {
        val ins = instructions[i]
        if (ins !is ReferenceInstruction) continue
        val ref = ins.reference as? MethodReference ?: continue
        val layout = storageReadLayout(ref) ?: continue
        val five = ins as? FiveRegisterInstruction ?: continue
        if (five.registerCount < layout.valueSlot + 1) continue
        val keyReg = fiveRegisterAt(five, layout.keySlot)
        val defaultReg = fiveRegisterAt(five, layout.valueSlot)
        if (ApkPatcher.stringKeyBeforePatcher(instructions, i, keyReg) != key) continue
        if (i == 0) continue
        val verified = if (layout.objectValue) {
            findBooleanLoadBeforePatcher(instructions, i, defaultReg, trueValue = true) >= 0
        } else {
            ApkPatcher.constOneBefore(instructions, i, defaultReg)
        }
        if (verified) return true
    }
    return false
}
}

package com.apkpatcher.patcher

import com.apkpatcher.analyzer.ApkAnalyzer
import org.jf.dexlib2.Opcode
import org.jf.dexlib2.builder.BuilderInstruction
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
import org.jf.dexlib2.iface.reference.FieldReference
import org.jf.dexlib2.iface.reference.MethodReference
import org.jf.dexlib2.immutable.reference.ImmutableFieldReference

/**
 * Reactive-holder flip strategies (StateFlow, LiveData, Rx subjects,
 * atomics, Compose MutableState/mutableStateOf) extracted from
 * ApkPatcher (god-file split). Behavior is unchanged.
 */
internal object ReactiveStrategies {
    internal const val BOXED_BOOLEAN = "Ljava/lang/Boolean;"

internal data class ReactiveFlipSite(
    val targetIndex: Int,
    val register: Int,
    /** 0 = const literal, 1 = sget-object Boolean */
    val kind: Int
)

internal fun reactiveFlipSites(instructions: List<Instruction>, flipped: Boolean): List<ReactiveFlipSite> {
    val constWanted = if (flipped) 1 else 0
    val sgetWanted = if (flipped) "TRUE" else "FALSE"
    val sites = ArrayList<ReactiveFlipSite>()
    for (i in instructions.indices) {
        val ins = instructions[i]
        if (ins !is ReferenceInstruction) continue
        val ref = ins.reference as? MethodReference ?: continue
        val five = ins as? FiveRegisterInstruction ?: continue
        if (five.registerCount < 2) continue
        val params = ref.parameterTypes.map { it.toString() }
        // Erased generics: StateFlow<Boolean>/LiveData<Boolean> take the
        // boxed Boolean as Object (sget FALSE), primitive forms a const 0.
        val isStateFlowInit = ref.name == "<init>" &&
            ref.definingClass.contains("StateFlow") &&
            (params == listOf("Z") || params == listOf("Ljava/lang/Object;"))
        if (isStateFlowInit) {
            if (params == listOf("Z") &&
                prevConstNarrowInto(instructions, i, five.registerD, constWanted)
            ) {
                sites.add(ReactiveFlipSite(i - 1, five.registerD, 0))
                continue
            }
            if (params == listOf("Ljava/lang/Object;") &&
                prevSgetBooleanInto(instructions, i, five.registerD, sgetWanted)
            ) {
                sites.add(ReactiveFlipSite(i - 1, five.registerD, 1))
                continue
            }
        }
        val isLiveDataSet = (ref.definingClass == "Landroidx/lifecycle/LiveData;" || ref.definingClass == "Landroidx/lifecycle/MutableLiveData;") &&
            (ref.name == "setValue" || ref.name == "postValue") &&
            (params == listOf("Z") || params == listOf("Ljava/lang/Object;"))
        if (isLiveDataSet && receiverFieldIsPremiumPatcher(instructions, i, five.registerC)) {
            if (params == listOf("Z") &&
                prevConstNarrowInto(instructions, i, five.registerD, constWanted)
            ) {
                sites.add(ReactiveFlipSite(i - 1, five.registerD, 0))
                continue
            }
            if (params == listOf("Ljava/lang/Object;") &&
                prevSgetBooleanInto(instructions, i, five.registerD, sgetWanted)
            ) {
                sites.add(ReactiveFlipSite(i - 1, five.registerD, 1))
                continue
            }
        }
        val isRxOnNext = ref.name == "onNext" &&
            (ref.definingClass.contains("subjects/BehaviorSubject") ||
                ref.definingClass.contains("subjects/ReplaySubject"))
        if (isRxOnNext && prevSgetBooleanInto(instructions, i, five.registerD, sgetWanted) &&
            receiverFieldIsPremiumPatcher(instructions, i, five.registerC)
        ) {
            sites.add(ReactiveFlipSite(i - 1, five.registerD, 1))
            continue
        }
        // AtomicBoolean / AtomicReference<Boolean> holder constructors.
        val atomicConstructor = ref.name == "<init>" && (
            (ref.definingClass == "Ljava/util/concurrent/atomic/AtomicBoolean;" &&
                params == listOf("Z")) ||
                (ref.definingClass.startsWith("Ljava/util/concurrent/atomic/AtomicReference;") &&
                    params == listOf("Ljava/lang/Object;"))
            )
        if (atomicConstructor &&
            storedIntoPremiumFieldPatcher(instructions, i, five.registerC)
        ) {
            if (params == listOf("Z") &&
                prevConstNarrowInto(instructions, i, five.registerD, constWanted)
            ) {
                sites.add(ReactiveFlipSite(i - 1, five.registerD, 0))
                continue
            }
            if (params == listOf("Ljava/lang/Object;") &&
                prevSgetBooleanInto(instructions, i, five.registerD, sgetWanted)
            ) {
                sites.add(ReactiveFlipSite(i - 1, five.registerD, 1))
                continue
            }
        }
        val atomicSet = (ref.name == "set" || ref.name == "lazySet") && (
            (ref.definingClass == "Ljava/util/concurrent/atomic/AtomicBoolean;" &&
                params == listOf("Z")) ||
                (ref.definingClass.startsWith("Ljava/util/concurrent/atomic/AtomicReference;") &&
                    params == listOf("Ljava/lang/Object;"))
            )
        if (atomicSet && receiverFieldIsPremiumPatcher(instructions, i, five.registerC)) {
            if (params == listOf("Z") &&
                prevConstNarrowInto(instructions, i, five.registerD, constWanted)
            ) {
                sites.add(ReactiveFlipSite(i - 1, five.registerD, 0))
                continue
            }
            if (params == listOf("Ljava/lang/Object;") &&
                prevSgetBooleanInto(instructions, i, five.registerD, sgetWanted)
            ) {
                sites.add(ReactiveFlipSite(i - 1, five.registerD, 1))
                continue
            }
        }
        // Jetpack Compose mutableStateOf(false) stored into a premium
        // field: static factory, Boolean.FALSE argument register (C).
        val isMutableStateOf = ref.name == "mutableStateOf" &&
            ref.definingClass.contains("compose/runtime") &&
            params == listOf("Ljava/lang/Object;")
        if (isMutableStateOf &&
            prevSgetBooleanInto(instructions, i, five.registerC, sgetWanted) &&
            mutableStateOfStoredPremiumPatcher(instructions, i)
        ) {
            sites.add(ReactiveFlipSite(i - 1, five.registerC, 1))
            continue
        }
        // Jetpack Compose MutableState.value = false on a premium field.
        if (ref.definingClass == "Landroidx/compose/runtime/MutableState;" &&
            ref.name == "setValue" && params == listOf("Ljava/lang/Object;") &&
            receiverFieldIsPremiumPatcher(instructions, i, five.registerC) &&
            prevSgetBooleanInto(instructions, i, five.registerD, sgetWanted)
        ) {
            sites.add(ReactiveFlipSite(i - 1, five.registerD, 1))
        }
    }
    return sites
}

internal fun prevConstNarrowInto(instructions: List<Instruction>, index: Int, register: Int, wanted: Int): Boolean {
    if (index <= 0) return false
    val prev = instructions[index - 1]
    val one = prev as? OneRegisterInstruction ?: return false
    if (one.registerA != register) return false
    if (prev.opcode != Opcode.CONST_4 && prev.opcode != Opcode.CONST_16) return false
    val narrow = prev as? NarrowLiteralInstruction ?: return false
    return narrow.narrowLiteral == wanted
}

internal fun prevSgetBooleanInto(instructions: List<Instruction>, index: Int, register: Int, fieldName: String): Boolean {
    if (index <= 0) return false
    val prev = instructions[index - 1]
    val one = prev as? OneRegisterInstruction ?: return false
    if (one.registerA != register || prev.opcode != Opcode.SGET_OBJECT) return false
    val ref = (prev as? ReferenceInstruction)?.reference as? FieldReference ?: return false
    return ref.definingClass == BOXED_BOOLEAN && ref.name == fieldName && ref.type == BOXED_BOOLEAN
}

internal fun storedIntoPremiumFieldPatcher(
    instructions: List<Instruction>,
    invokeIndex: Int,
    register: Int
): Boolean {
    for (j in (invokeIndex + 1)..minOf(instructions.lastIndex, invokeIndex + 6)) {
        val ins = instructions[j]
        if (ins.opcode != Opcode.IPUT_OBJECT && ins.opcode != Opcode.SPUT_OBJECT) continue
        val one = ins as? OneRegisterInstruction ?: continue
        if (one.registerA != register) continue
        val ref = (ins as? ReferenceInstruction)?.reference as? FieldReference ?: continue
        if (ApkAnalyzer.PREMIUM_FIELD.containsMatchIn(ref.name)) return true
    }
    return false
}

internal fun mutableStateOfStoredPremiumPatcher(
    instructions: List<Instruction>,
    invokeIndex: Int
): Boolean {
    var holderReg = -1
    for (j in (invokeIndex + 1)..minOf(instructions.lastIndex, invokeIndex + 4)) {
        val ins = instructions[j]
        if (holderReg < 0) {
            if (ins.opcode.name.startsWith("move-result-object") &&
                ins is OneRegisterInstruction
            ) {
                holderReg = ins.registerA
            }
            continue
        }
        if (ins.opcode != Opcode.IPUT_OBJECT && ins.opcode != Opcode.SPUT_OBJECT) continue
        val one = ins as? OneRegisterInstruction ?: continue
        if (one.registerA != holderReg) continue
        val ref = (ins as? ReferenceInstruction)?.reference as? FieldReference
            ?: continue
        if (ApkAnalyzer.PREMIUM_FIELD.containsMatchIn(ref.name)) return true
    }
    return false
}

internal fun receiverFieldIsPremiumPatcher(instructions: List<Instruction>, invokeIndex: Int, register: Int): Boolean {
    val name = receiverFieldNameBeforePatcher(instructions, invokeIndex, register) ?: return false
    return ApkAnalyzer.PREMIUM_FIELD.containsMatchIn(name)
}

internal fun receiverFieldNameBeforePatcher(instructions: List<Instruction>, invokeIndex: Int, register: Int): String? {
    for (j in invokeIndex - 1 downTo maxOf(0, invokeIndex - 8)) {
        val ins = instructions[j]
        if (ins !is OneRegisterInstruction || ins.registerA != register) continue
        if (ins.opcode != Opcode.IGET_OBJECT && ins.opcode != Opcode.SGET_OBJECT) return null
        val ref = (ins as? ReferenceInstruction)?.reference as? FieldReference ?: return null
        return ref.name
    }
    return null
}

internal fun flipReactiveTrue(impl: MethodImplementation): MethodImplementation? {
    val mutable = MutableMethodImplementation(impl)
    val instructions = mutable.instructions.toList()
    val sites = reactiveFlipSites(instructions, flipped = false)
    if (sites.isEmpty()) return null
    var changed = false
    for (site in sites.sortedByDescending { it.targetIndex }) {
        val prev = instructions.getOrNull(site.targetIndex) ?: continue
        val replacement: BuilderInstruction = if (site.kind == 1) {
            BuilderInstruction21c(
                Opcode.SGET_OBJECT,
                site.register,
                ImmutableFieldReference(BOXED_BOOLEAN, "TRUE", BOXED_BOOLEAN)
            )
        } else if (prev.opcode == Opcode.CONST_4) {
            BuilderInstruction11n(Opcode.CONST_4, site.register, 1)
        } else {
            BuilderInstruction21s(Opcode.CONST_16, site.register, 1)
        }
        mutable.replaceInstruction(site.targetIndex, replacement)
        changed = true
    }
    return if (changed) mutable else null
}

internal fun verifiedReactiveFlip(impl: MethodImplementation): Boolean {
    val instructions = try {
        impl.instructions.toList()
    } catch (_: Throwable) {
        return false
    }
    val sites = reactiveFlipSites(instructions, flipped = true)
    if (sites.isEmpty()) return false
    return sites.all { site ->
        val prev = instructions.getOrNull(site.targetIndex) ?: return@all false
        val one = prev as? OneRegisterInstruction ?: return@all false
        if (one.registerA != site.register) {
            false
        } else if (site.kind == 1) {
            prev.opcode == Opcode.SGET_OBJECT &&
                (prev as? ReferenceInstruction)?.let { instr ->
                    (instr.reference as? FieldReference)?.let { ref ->
                        ref.definingClass == BOXED_BOOLEAN && ref.name == "TRUE" && ref.type == BOXED_BOOLEAN
                    } == true
                } == true
        } else {
            (prev.opcode == Opcode.CONST_4 || prev.opcode == Opcode.CONST_16) &&
                (prev as? NarrowLiteralInstruction)?.narrowLiteral == 1
        }
    }
}
}

package com.apkpatcher.analyzer

import org.jf.dexlib2.Opcode
import org.jf.dexlib2.iface.Method
import org.jf.dexlib2.iface.instruction.FiveRegisterInstruction
import org.jf.dexlib2.iface.instruction.Instruction
import org.jf.dexlib2.iface.instruction.NarrowLiteralInstruction
import org.jf.dexlib2.iface.instruction.OneRegisterInstruction
import org.jf.dexlib2.iface.instruction.ReferenceInstruction
import org.jf.dexlib2.iface.reference.FieldReference
import org.jf.dexlib2.iface.reference.MethodReference

/**
 * Reactive-holder detectors (StateFlow/LiveData/Rx/Compose state and
 * atomic holders) extracted from ApkAnalyzer (god-file split).
 * Behavior is unchanged; ApkAnalyzer delegates to these.
 */
internal object ReactiveDetectors {
    internal const val BOXED_BOOLEAN = "Ljava/lang/Boolean;"


internal val REACTIVE_VALUE_TYPES = listOf(
    "Lkotlinx/coroutines/flow/StateFlow",
    "Lkotlinx/coroutines/flow/MutableStateFlow",
    "Landroidx/lifecycle/LiveData",
    "Landroidx/lifecycle/MutableLiveData",
    "Lio/reactivex/subjects/BehaviorSubject",
    "Lio/reactivex/subjects/ReplaySubject",
    "Lio/reactivex/rxjava3/subjects/BehaviorSubject",
    "Lio/reactivex/rxjava3/subjects/ReplaySubject",
    // Jetpack Compose state holders: State<Boolean>/MutableState<Boolean>.
    "Landroidx/compose/runtime/State",
    "Landroidx/compose/runtime/MutableState"
)

internal fun detectReactiveBooleanAccessor(
    method: Method,
    instructions: List<Instruction>,
    strong: Boolean,
    classContext: Boolean,
    classPremium: Boolean = false
): Boolean {
    val ret = method.returnType.toString()
    if (ret != "Z" && ret != BOXED_BOOLEAN) return false
    if (!strong && !classContext && !classPremium) return false
    var getValues = 0
    var booleanUnbox = false
    for (ins in instructions) {
        if (ins.opcode == Opcode.CHECK_CAST && ins is ReferenceInstruction &&
            (ins.reference as? org.jf.dexlib2.iface.reference.TypeReference)
                ?.type == BOXED_BOOLEAN
        ) {
            booleanUnbox = true
        }
        val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
        if (ref.name == "getValue" &&
            (REACTIVE_VALUE_TYPES.any { ref.definingClass.startsWith(it) } ||
                // Obfuscated flow implementations (e.g. a renamed
                // MutableStateFlowImpl): generic getValue() returning
                // Object, gated by class premium context/evidence.
                ((classPremium || classContext) &&
                    ref.returnType.toString() == "Ljava/lang/Object;"))
        ) {
            getValues++
        }
        if (ref.name == "get" &&
            ((ref.definingClass == "Ljava/util/concurrent/atomic/AtomicBoolean;" &&
                ref.returnType.toString() == "Z") ||
                (ref.definingClass.startsWith("Ljava/util/concurrent/atomic/AtomicReference;") &&
                    ref.returnType.toString() == "Ljava/lang/Object;"))
        ) {
            getValues++
        }
        if (ref.name == "booleanValue" && ref.definingClass == BOXED_BOOLEAN) {
            booleanUnbox = true
        }
    }
    if (getValues == 0) return false
    // With only pooled class evidence (no strong name / class context),
    // require the classic delegate shape: a Boolean unbox of the holder
    // value, or a derived gate combining several holders
    // (e.g. `vipType != 0 || isTempPro`).
    if (!strong && !classContext) {
        return booleanUnbox || getValues >= 2
    }
    return true
}

internal fun detectReactiveFlip(
    instructions: List<Instruction>,
    classContext: Boolean,
    stringHit: Boolean = false
): Boolean {
    for (i in instructions.indices) {
        val ins = instructions[i]
        if (ins !is ReferenceInstruction) continue
        val ref = ins.reference as? MethodReference ?: continue
        val five = ins as? FiveRegisterInstruction ?: continue
        if (five.registerCount < 2) continue
        val params = ref.parameterTypes.map { it.toString() }
        // Erased generics: StateFlow<Boolean>/LiveData<Boolean> take the
        // boxed Boolean as Object (sget FALSE), primitive Z forms take a
        // const 0. Both shapes are gated false sites.
        val isStateFlowInit = ref.name == "<init>" &&
            ref.definingClass.contains("StateFlow") &&
            (params == listOf("Z") || params == listOf("Ljava/lang/Object;"))
        // A premium string literal in the same method (SKU, prefs key,
        // log tag) is context enough for obfuscated holder classes.
        if (isStateFlowInit && (classContext || stringHit)) {
            if (params == listOf("Z") && prevConstZeroInto(instructions, i, five.registerD)) {
                return true
            }
            if (params == listOf("Ljava/lang/Object;") &&
                prevSgetFalseInto(instructions, i, five.registerD)
            ) {
                return true
            }
        }
        val isLiveDataSet = (ref.definingClass == "Landroidx/lifecycle/LiveData;" ||
            ref.definingClass == "Landroidx/lifecycle/MutableLiveData;") &&
            (ref.name == "setValue" || ref.name == "postValue") &&
            (params == listOf("Z") || params == listOf("Ljava/lang/Object;"))
        if (isLiveDataSet && receiverFieldIsPremium(instructions, i, five.registerC)) {
            if (params == listOf("Z") && prevConstZeroInto(instructions, i, five.registerD)) {
                return true
            }
            if (params == listOf("Ljava/lang/Object;") &&
                prevSgetFalseInto(instructions, i, five.registerD)
            ) {
                return true
            }
        }
        val isRxOnNext = ref.name == "onNext" &&
            (ref.definingClass.contains("subjects/BehaviorSubject") ||
                ref.definingClass.contains("subjects/ReplaySubject"))
        if (isRxOnNext && prevSgetFalseInto(instructions, i, five.registerD) &&
            receiverFieldIsPremium(instructions, i, five.registerC)
        ) {
            return true
        }
        // Thread-safe holders: AtomicBoolean(false) / AtomicReference<Boolean>(false)
        // and set(false) / lazySet(false) on a premium-named field.
        val isAtomicInit = ref.name == "<init>" && (
            (ref.definingClass == "Ljava/util/concurrent/atomic/AtomicBoolean;" &&
                params == listOf("Z")) ||
                (ref.definingClass.startsWith("Ljava/util/concurrent/atomic/AtomicReference;") &&
                    params == listOf("Ljava/lang/Object;"))
            )
        if (isAtomicInit && storedIntoPremiumField(instructions, i, five.registerC)) {
            if (params == listOf("Z") && prevConstZeroInto(instructions, i, five.registerD)) {
                return true
            }
            if (params == listOf("Ljava/lang/Object;") &&
                prevSgetFalseInto(instructions, i, five.registerD)
            ) {
                return true
            }
        }
        val isAtomicSet = (ref.name == "set" || ref.name == "lazySet") && (
            (ref.definingClass == "Ljava/util/concurrent/atomic/AtomicBoolean;" &&
                params == listOf("Z")) ||
                (ref.definingClass.startsWith("Ljava/util/concurrent/atomic/AtomicReference;") &&
                    params == listOf("Ljava/lang/Object;"))
            )
        if (isAtomicSet && receiverFieldIsPremium(instructions, i, five.registerC)) {
            if (params == listOf("Z") && prevConstZeroInto(instructions, i, five.registerD)) {
                return true
            }
            if (params == listOf("Ljava/lang/Object;") &&
                prevSgetFalseInto(instructions, i, five.registerD)
            ) {
                return true
            }
        }
        // Jetpack Compose mutableStateOf(false) stored into a
        // premium-named field (`var isPremium by mutableStateOf(false)`
        // and ViewModel state holders): static factory, Boolean.FALSE
        // is the single argument register (C), the result lands in a
        // field via move-result-object + iput-object.
        val isMutableStateOf = ref.name == "mutableStateOf" &&
            ref.definingClass.contains("compose/runtime") &&
            params == listOf("Ljava/lang/Object;")
        if (isMutableStateOf && prevSgetFalseInto(instructions, i, five.registerC) &&
            mutableStateOfStoredPremium(instructions, i)
        ) {
            return true
        }
        // Jetpack Compose MutableState.value = false on a premium-named field.
        val isComposeSet = ref.definingClass == "Landroidx/compose/runtime/MutableState;" &&
            ref.name == "setValue" && params == listOf("Ljava/lang/Object;")
        if (isComposeSet && receiverFieldIsPremium(instructions, i, five.registerC) &&
            prevSgetFalseInto(instructions, i, five.registerD)
        ) {
            return true
        }
    }
    return false
}

internal fun prevConstZeroInto(instructions: List<Instruction>, index: Int, register: Int): Boolean {
    if (index <= 0) return false
    val prev = instructions[index - 1]
    val one = prev as? OneRegisterInstruction ?: return false
    val narrow = prev as? NarrowLiteralInstruction ?: return false
    return one.registerA == register &&
        (prev.opcode == Opcode.CONST_4 || prev.opcode == Opcode.CONST_16) &&
        narrow.narrowLiteral == 0
}

internal fun prevSgetFalseInto(instructions: List<Instruction>, index: Int, register: Int): Boolean {
    if (index <= 0) return false
    val prev = instructions[index - 1]
    val one = prev as? OneRegisterInstruction ?: return false
    if (one.registerA != register || prev.opcode != Opcode.SGET_OBJECT) return false
    val ref = (prev as? ReferenceInstruction)?.reference as? FieldReference ?: return false
    return ref.definingClass == BOXED_BOOLEAN && ref.name == "FALSE" && ref.type == BOXED_BOOLEAN
}

internal fun storedIntoPremiumField(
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

internal fun mutableStateOfStoredPremium(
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

internal fun receiverFieldIsPremium(instructions: List<Instruction>, invokeIndex: Int, register: Int): Boolean {
    val name = receiverFieldNameBefore(instructions, invokeIndex, register) ?: return false
    return ApkAnalyzer.PREMIUM_FIELD.containsMatchIn(name)
}

internal fun receiverFieldNameBefore(instructions: List<Instruction>, invokeIndex: Int, register: Int): String? {
    for (j in invokeIndex - 1 downTo maxOf(0, invokeIndex - 8)) {
        val ins = instructions[j]
        if (ins !is OneRegisterInstruction || ins.registerA != register) continue
        if (ins.opcode != Opcode.IGET_OBJECT && ins.opcode != Opcode.SGET_OBJECT) return null
        val ref = (ins as? ReferenceInstruction)?.reference as? FieldReference ?: return null
        return ref.name
    }
    return null
}
}

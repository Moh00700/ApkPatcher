package com.apkpatcher.analyzer

import org.jf.dexlib2.Opcode
import org.jf.dexlib2.builder.instruction.BuilderInstruction10x
import org.jf.dexlib2.builder.instruction.BuilderInstruction11n
import org.jf.dexlib2.builder.instruction.BuilderInstruction21c
import org.jf.dexlib2.builder.instruction.BuilderInstruction22c
import org.jf.dexlib2.builder.instruction.BuilderInstruction35c
import org.jf.dexlib2.builder.instruction.BuilderInstruction3rc
import org.jf.dexlib2.iface.instruction.Instruction
import org.jf.dexlib2.immutable.reference.ImmutableFieldReference
import org.jf.dexlib2.immutable.reference.ImmutableMethodReference
import org.jf.dexlib2.immutable.reference.ImmutableStringReference
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * invoke-range (3rc) forms carry argument registers as a consecutive
 * range and must be handled everywhere the 35c (five-register) form is.
 * Detectors that cast only to FiveRegisterInstruction silently miss them.
 */
class InvokeRegistersTest {

    private val dummyRef = ImmutableMethodReference("Ltest/Foo;", "bar", emptyList(), "V")

    @Test
    fun fiveRegisterFormYieldsSlotRegisters() {
        val five = BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 4, 5, 6, 0, 0, dummyRef)
        assertEquals(listOf(4, 5, 6), invokeArgRegisters(five))
    }

    @Test
    fun rangeFormYieldsConsecutiveRegisters() {
        // BuilderInstruction3rc(opcode, startRegister, registerCount, ref)
        val range = BuilderInstruction3rc(Opcode.INVOKE_VIRTUAL_RANGE, 10, 3, dummyRef)
        assertEquals(listOf(10, 11, 12), invokeArgRegisters(range))
        val big = BuilderInstruction3rc(Opcode.INVOKE_STATIC_RANGE, 30, 20, dummyRef)
        val regs = invokeArgRegisters(big)
        assertEquals(20, regs!!.size)
        assertEquals(30, regs.first())
        assertEquals(49, regs.last())
    }

    @Test
    fun stringReconstructionFollowsRangeInvokes() {
        val appendInstructions: List<Instruction> = listOf(
            BuilderInstruction21c(
                Opcode.CONST_STRING, 6, ImmutableStringReference("APP_PURCHASED")
            ),
            BuilderInstruction3rc(
                Opcode.INVOKE_VIRTUAL_RANGE, 5, 2,
                ImmutableMethodReference(
                    "Ljava/lang/StringBuilder;", "append",
                    listOf("Ljava/lang/String;"), "Ljava/lang/StringBuilder;"
                )
            ),
            BuilderInstruction3rc(
                Opcode.INVOKE_VIRTUAL_RANGE, 5, 1,
                ImmutableMethodReference(
                    "Ljava/lang/StringBuilder;", "toString", emptyList(), "Ljava/lang/String;"
                )
            )
        )
        assertEquals(
            "APP_PURCHASED",
            StringResolution.reconstructStringFromProducer(appendInstructions, 2, 0)
        )

        val concatInstructions: List<Instruction> = listOf(
            BuilderInstruction21c(Opcode.CONST_STRING, 3, ImmutableStringReference("pre")),
            BuilderInstruction21c(Opcode.CONST_STRING, 4, ImmutableStringReference("mium")),
            BuilderInstruction3rc(
                Opcode.INVOKE_VIRTUAL_RANGE, 3, 2,
                ImmutableMethodReference(
                    "Ljava/lang/String;", "concat",
                    listOf("Ljava/lang/String;"), "Ljava/lang/String;"
                )
            )
        )
        assertEquals(
            "premium",
            StringResolution.reconstructStringFromProducer(concatInstructions, 2, 0)
        )
    }

    @Test
    fun reactiveFlipDetectionHandlesRangeInvoke() {
        fun layout(rangeForm: Boolean): List<Instruction> {
            val setValue = ImmutableMethodReference(
                "Landroidx/lifecycle/MutableLiveData;", "setValue", listOf("Z"), "V"
            )
            val invoke: Instruction = if (rangeForm) {
                BuilderInstruction3rc(Opcode.INVOKE_VIRTUAL_RANGE, 2, 2, setValue)
            } else {
                BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 2, 3, 0, 0, 0, setValue)
            }
            return listOf(
                BuilderInstruction22c(
                    Opcode.IGET_OBJECT, 2, 0,
                    ImmutableFieldReference(
                        "Ltest/Holder;", "premiumLiveData", "Landroidx/lifecycle/LiveData;"
                    )
                ),
                BuilderInstruction11n(Opcode.CONST_4, 3, 0),
                invoke
            )
        }
        assertTrue(ReactiveDetectors.detectReactiveFlip(layout(rangeForm = false), classContext = false))
        assertTrue(ReactiveDetectors.detectReactiveFlip(layout(rangeForm = true), classContext = false))
    }

    @Test
    fun stateFlowKtFactoryIsDetectedAsReactiveFlip() {
        // Kotlin MutableStateFlow(false) compiles to the static factory
        // StateFlowKt.MutableStateFlow(Object) with Boolean.FALSE in the
        // single argument register — no <init>, no receiver.
        val instructions: List<Instruction> = listOf(
            BuilderInstruction21c(
                Opcode.SGET_OBJECT, 1,
                ImmutableFieldReference("Ljava/lang/Boolean;", "FALSE", "Ljava/lang/Boolean;")
            ),
            BuilderInstruction35c(
                Opcode.INVOKE_STATIC, 1, 1, 0, 0, 0, 0,
                ImmutableMethodReference(
                    "Lkotlinx/coroutines/flow/StateFlowKt;", "MutableStateFlow",
                    listOf("Ljava/lang/Object;"), "Lkotlinx/coroutines/flow/MutableStateFlow;"
                )
            )
        )
        assertTrue(
            ReactiveDetectors.detectReactiveFlip(instructions, classContext = true)
        )
    }

    @Test
    fun reactiveFlipLookbackSpansInterveningInstructions() {
        // const 0 into the value register three instructions before the
        // setValue call: the old 1-instruction lookback missed this.
        fun layout(withGap: Boolean): List<Instruction> {
            val setValue = ImmutableMethodReference(
                "Landroidx/lifecycle/MutableLiveData;", "setValue", listOf("Z"), "V"
            )
            val out = ArrayList<Instruction>()
            out.add(
                BuilderInstruction22c(
                    Opcode.IGET_OBJECT, 2, 0,
                    ImmutableFieldReference(
                        "Ltest/Holder;", "premiumLiveData", "Landroidx/lifecycle/LiveData;"
                    )
                )
            )
            out.add(BuilderInstruction11n(Opcode.CONST_4, 3, 0))
            if (withGap) {
                out.add(BuilderInstruction10x(Opcode.NOP))
                out.add(BuilderInstruction10x(Opcode.NOP))
                out.add(BuilderInstruction10x(Opcode.NOP))
            }
            out.add(BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 2, 3, 0, 0, 0, setValue))
            return out
        }
        assertTrue(ReactiveDetectors.detectReactiveFlip(layout(withGap = true), classContext = false))
    }

    @Test
    fun reactiveFlipLookbackStopsAtOverwrite() {
        // const 0 is overwritten by sget TRUE before the call: the value
        // provably does not come from the false load any more.
        val setValue = ImmutableMethodReference(
            "Landroidx/lifecycle/MutableLiveData;", "setValue", listOf("Z"), "V"
        )
        val instructions: List<Instruction> = listOf(
            BuilderInstruction22c(
                Opcode.IGET_OBJECT, 2, 0,
                ImmutableFieldReference(
                    "Ltest/Holder;", "premiumLiveData", "Landroidx/lifecycle/LiveData;"
                )
            ),
            BuilderInstruction11n(Opcode.CONST_4, 3, 0),
            BuilderInstruction21c(
                Opcode.SGET_OBJECT, 3,
                ImmutableFieldReference("Ljava/lang/Boolean;", "TRUE", "Ljava/lang/Boolean;")
            ),
            BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 2, 3, 0, 0, 0, setValue)
        )
        assertFalse(
            ReactiveDetectors.detectReactiveFlip(instructions, classContext = false)
        )
    }

    @Test
    fun mmkvEncodeRangeLayoutUsesReceiverKeyValueSlots() {
        // MMKV.encode(key, value) via invoke-range: regs[0]=receiver,
        // regs[1]=key, regs[2]=value — the setter's boolean parameter
        // register must match regs[2] even for high register numbers.
        val encodeRef = ImmutableMethodReference(
            "Lcom/tencent/mmkv/MMKV;", "encode", listOf("Ljava/lang/String;", "Z"), "Z"
        )
        val encode = BuilderInstruction3rc(Opcode.INVOKE_VIRTUAL_RANGE, 20, 3, encodeRef)
        val regs = invokeArgRegisters(encode)
        assertEquals(listOf(20, 21, 22), regs)
    }
}

package com.apkpatcher.analyzer

import org.jf.dexlib2.iface.instruction.FiveRegisterInstruction
import org.jf.dexlib2.iface.instruction.Instruction
import org.jf.dexlib2.iface.instruction.RegisterRangeInstruction

/**
 * Ordered argument registers of an invoke instruction, receiver first for
 * virtual/interface/super invokes: element 0 is the 35c `registerC` slot
 * (or a 3rc range's first register), element 1 is `registerD`, element 2
 * is `registerE`, and so on.
 *
 * Handles both invoke forms: 35c ([FiveRegisterInstruction], at most 5
 * registers) and invoke-range ([RegisterRangeInstruction], consecutive
 * registers for calls with more than 5 arguments or high registers).
 * Detectors that cast only to [FiveRegisterInstruction] silently miss
 * every invoke/range, so all analyzer detectors go through this helper.
 *
 * Returns null for instructions that are neither form.
 */
internal fun invokeArgRegisters(ins: Instruction): List<Int>? = when (ins) {
    is FiveRegisterInstruction -> {
        val count = ins.registerCount.coerceIn(0, 5)
        listOf(
            ins.registerC, ins.registerD, ins.registerE, ins.registerF, ins.registerG
        ).take(count)
    }
    is RegisterRangeInstruction ->
        (0 until ins.registerCount).map { ins.startRegister + it }
    else -> null
}

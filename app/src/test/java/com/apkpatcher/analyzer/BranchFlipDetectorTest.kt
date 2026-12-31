package com.apkpatcher.analyzer

import org.jf.dexlib2.DexFileFactory
import org.jf.dexlib2.Opcodes
import org.jf.dexlib2.builder.MutableMethodImplementation
import org.jf.dexlib2.builder.instruction.BuilderInstruction10x
import org.jf.dexlib2.builder.instruction.BuilderInstruction21c
import org.jf.dexlib2.builder.instruction.BuilderInstruction21t
import org.jf.dexlib2.builder.instruction.BuilderInstruction35c
import org.jf.dexlib2.iface.instruction.Instruction
import org.jf.dexlib2.immutable.ImmutableClassDef
import org.jf.dexlib2.immutable.ImmutableMethod
import org.jf.dexlib2.immutable.reference.ImmutableFieldReference
import org.jf.dexlib2.immutable.reference.ImmutableMethodReference
import org.jf.dexlib2.writer.pool.DexPool
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Regression tests for the BRANCH_FLIP detector in [ApkAnalyzer]: a void
 * method that tests a boolean field and shows a paywall on exactly one
 * side of the branch. The branch target comes from the 21t instruction's
 * code offset — reading it as a narrow literal instead made the whole
 * detector dead (zero candidates, ever).
 */
class BranchFlipDetectorTest {

    private fun paywallInvoke() = BuilderInstruction35c(
        org.jf.dexlib2.Opcode.INVOKE_STATIC, 0, 0, 0, 0, 0, 0,
        ImmutableMethodReference("Ltest/app/Paywall;", "showPaywall", emptyList(), "V")
    )

    /**
     * Builds this layout:
     *   0 sget-boolean v0, Flags.isPremium
     *   1 if-eqz v0, :target
     *   2 invoke-static Paywall.showPaywall()   (fallthrough: paywall)
     *   3 return-void
     *   4 :target return-void, or another Paywall invoke when
     *     [paywallOnTarget] is set
     */
    private fun gateInstructions(paywallOnTarget: Boolean): List<Instruction> {
        val impl = MutableMethodImplementation(1)
        impl.addInstruction(
            BuilderInstruction21c(
                org.jf.dexlib2.Opcode.SGET_BOOLEAN, 0,
                ImmutableFieldReference("Ltest/app/Flags;", "isPremium", "Z")
            )
        )
        impl.addInstruction(BuilderInstruction10x(org.jf.dexlib2.Opcode.NOP))
        impl.addInstruction(paywallInvoke())
        impl.addInstruction(BuilderInstruction10x(org.jf.dexlib2.Opcode.RETURN_VOID))
        if (paywallOnTarget) impl.addInstruction(paywallInvoke())
        impl.addInstruction(BuilderInstruction10x(org.jf.dexlib2.Opcode.RETURN_VOID))
        val label = impl.newLabelForIndex(4)
        impl.replaceInstruction(
            1,
            BuilderInstruction21t(org.jf.dexlib2.Opcode.IF_EQZ, 0, label)
        )

        val method = ImmutableMethod(
            "Ltest/app/Gate;", "showFeatureOrPaywall", emptyList(), "V", 0x9,
            emptySet(), emptySet(), impl
        )
        val cls = ImmutableClassDef(
            "Ltest/app/Gate;", 0x1, "Ljava/lang/Object;", emptyList(), null,
            emptySet(), emptyList(), listOf(method)
        )
        val tmp = File.createTempFile("branch-flip", ".dex")
        try {
            val pool = DexPool(Opcodes.getDefault())
            pool.internClass(cls)
            val store = org.jf.dexlib2.writer.io.FileDataStore(tmp)
            try {
                pool.writeTo(store)
            } finally {
                store.close()
            }
            val dex = DexFileFactory.loadDexFile(tmp, Opcodes.getDefault())
            val parsed = dex.classes.first { it.type == "Ltest/app/Gate;" }
                .methods.first { it.name == "showFeatureOrPaywall" }
            return parsed.implementation!!.instructions.toList()
        } finally {
            tmp.delete()
        }
    }

    @Test
    fun detectsBranchFlipWhenPaywallIsFallthrough() {
        val body = ApkAnalyzer.analyzeBody(gateInstructions(paywallOnTarget = false))
        assertEquals(1, body.branchFlipIndex)
        // Paywall is in the fallthrough, so execution must always take
        // the branch target to skip it.
        assertTrue(body.branchTakeTarget)
    }

    @Test
    fun rejectsBranchWhenBothSidesLookPaywallish() {
        val body = ApkAnalyzer.analyzeBody(gateInstructions(paywallOnTarget = true))
        assertEquals(-1, body.branchFlipIndex)
        assertFalse(body.branchTakeTarget)
    }
}

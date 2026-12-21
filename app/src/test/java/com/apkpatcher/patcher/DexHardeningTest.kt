package com.apkpatcher.patcher

import com.apkpatcher.analyzer.AnalysisResult
import org.jf.dexlib2.Opcode
import org.jf.dexlib2.builder.MutableMethodImplementation
import org.jf.dexlib2.builder.instruction.BuilderInstruction11n
import org.jf.dexlib2.builder.instruction.BuilderInstruction11x
import org.jf.dexlib2.builder.instruction.BuilderInstruction21c
import org.jf.dexlib2.iface.instruction.NarrowLiteralInstruction
import org.jf.dexlib2.immutable.ImmutableMethod
import org.jf.dexlib2.immutable.reference.ImmutableStringReference
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Test

/**
 * Pure-JVM regression tests for the dex boolean-gate strategy used by
 * [ApkPatcher]. No Android framework classes are needed here.
 */
class DexHardeningTest {

    /** Two sequential `const/4 vX, 0; return vX` pairs and no branches. */
    private fun twoZeroReturns(): MutableMethodImplementation {
        val impl = MutableMethodImplementation(2)
        impl.addInstruction(BuilderInstruction11n(Opcode.CONST_4, 0, 0))
        impl.addInstruction(BuilderInstruction11x(Opcode.RETURN, 0))
        impl.addInstruction(BuilderInstruction11n(Opcode.CONST_4, 1, 0))
        impl.addInstruction(BuilderInstruction11x(Opcode.RETURN, 1))
        return impl
    }

    private fun booleanMethod(impl: MutableMethodImplementation): ImmutableMethod =
        ImmutableMethod(
            "Ltest/PremiumGate;",
            "isPremium",
            emptyList(),
            "Z",
            0,
            emptySet(),
            emptySet(),
            impl
        )

    @Test
    fun directConstReturnsChooseConstFlipAndFlipEveryZeroReturn() {
        val impl = twoZeroReturns()
        val method = booleanMethod(impl)

        val (strategy, detail) = ApkPatcher.chooseStrategy(method)
        assertEquals(ApkPatcher.Strategy.CONST_FLIP, strategy)
        assertEquals(true, detail.contains("2 direct const-0"))

        val patched = ApkPatcher.flipConst(impl)
        assertNotNull(patched)
        val instructions = patched!!.instructions.toList()
        assertEquals(4, instructions.size)

        val first = instructions[0] as NarrowLiteralInstruction
        val second = instructions[2] as NarrowLiteralInstruction
        assertEquals(1, first.narrowLiteral)
        assertEquals(1, second.narrowLiteral)
        assertEquals(Opcode.RETURN, instructions[1].opcode)
        assertEquals(Opcode.RETURN, instructions[3].opcode)
    }

    @Test
    fun alreadyTrueReturnsAreSkipped() {
        val impl = MutableMethodImplementation(1)
        impl.addInstruction(BuilderInstruction11n(Opcode.CONST_4, 0, 1))
        impl.addInstruction(BuilderInstruction11x(Opcode.RETURN, 0))
        val method = ImmutableMethod(
            "Ltest/PremiumGate;",
            "isPremium",
            emptyList(),
            "Z",
            0,
            emptySet(),
            emptySet(),
            impl
        )
        val (strategy, _) = ApkPatcher.chooseStrategy(method)
        assertEquals(ApkPatcher.Strategy.SKIP, strategy)
    }

    @Test
    fun intReturnUsesConstFlipAndObjectReturnIsSkipped() {
        val impl = twoZeroReturns()
        val intMethod = ImmutableMethod(
            "Ltest/PremiumGate;",
            "premiumPrice",
            emptyList(),
            "I",
            0,
            emptySet(),
            emptySet(),
            impl
        )
        assertEquals(ApkPatcher.Strategy.CONST_FLIP, ApkPatcher.chooseStrategy(intMethod).first)

        val stringMethod = ImmutableMethod(
            "Ltest/PremiumGate;",
            "label",
            emptyList(),
            "Ljava/lang/String;",
            0,
            emptySet(),
            emptySet(),
            impl
        )
        assertEquals(ApkPatcher.Strategy.SKIP, ApkPatcher.chooseStrategy(stringMethod).first)
    }

    @Test
    fun installerSourceStringWrapperRedirectsReturnsOnlyWhenRequested() {
        val impl = MutableMethodImplementation(1)
        impl.addInstruction(
            BuilderInstruction21c(
                Opcode.CONST_STRING,
                0,
                ImmutableStringReference("com.other.store")
            )
        )
        impl.addInstruction(BuilderInstruction11x(Opcode.RETURN_OBJECT, 0))
        val method = ImmutableMethod(
            "Ltest/InstallSource;",
            "installerPackage",
            emptyList(),
            "Ljava/lang/String;",
            0,
            emptySet(),
            emptySet(),
            impl
        )
        assertEquals(ApkPatcher.Strategy.SKIP, ApkPatcher.chooseStrategy(method).first)
        val (strategy, detail) = ApkPatcher.chooseStrategy(
            method,
            AnalysisResult.Type.INSTALL_SOURCE
        )
        assertEquals(ApkPatcher.Strategy.RETURN_STRING, strategy)
        assertEquals(true, detail.contains("com.android.vending"))
    }

    @Test
    fun installerSourceBooleanCheckForcesTrue() {
        val method = booleanMethod(twoZeroReturns())
        val (strategy, _) = ApkPatcher.chooseStrategy(
            method,
            AnalysisResult.Type.INSTALL_SOURCE
        )
        assertEquals(ApkPatcher.Strategy.CONST_FLIP, strategy)
    }
}

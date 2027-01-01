package com.apkpatcher.patcher

import org.jf.dexlib2.Opcode
import org.jf.dexlib2.Opcodes
import org.jf.dexlib2.builder.MutableMethodImplementation
import org.jf.dexlib2.builder.instruction.BuilderInstruction10x
import org.jf.dexlib2.builder.instruction.BuilderInstruction11n
import org.jf.dexlib2.builder.instruction.BuilderInstruction11x
import org.jf.dexlib2.builder.instruction.BuilderInstruction21c
import org.jf.dexlib2.builder.instruction.BuilderInstruction21s
import org.jf.dexlib2.builder.instruction.BuilderInstruction35c
import org.jf.dexlib2.dexbacked.DexBackedDexFile
import org.jf.dexlib2.iface.instruction.OffsetInstruction
import org.jf.dexlib2.iface.instruction.ReferenceInstruction
import org.jf.dexlib2.iface.reference.FieldReference
import org.jf.dexlib2.iface.reference.MethodReference
import org.jf.dexlib2.iface.reference.StringReference
import org.jf.dexlib2.immutable.ImmutableClassDef
import org.jf.dexlib2.immutable.ImmutableMethod
import org.jf.dexlib2.immutable.ImmutableMethodParameter
import org.jf.dexlib2.immutable.reference.ImmutableMethodReference
import org.jf.dexlib2.immutable.reference.ImmutableStringReference
import org.jf.dexlib2.writer.io.FileDataStore
import org.jf.dexlib2.writer.pool.DexPool
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class SignatureSpoofingTest {

    private val pmRef = ImmutableMethodReference(
        "Landroid/content/pm/PackageManager;", "getPackageInfo",
        listOf("Ljava/lang/String;", "I"), "Landroid/content/pm/PackageInfo;"
    )
    private val checkSigsRef = ImmutableMethodReference(
        "Landroid/content/pm/PackageManager;", "checkSignatures",
        listOf("Ljava/lang/String;", "Ljava/lang/String;"), "I"
    )

    private fun dexBytes(classes: List<ImmutableClassDef>): ByteArray {
        val tmp = File.createTempFile("sigspoof-fixture", ".dex")
        try {
            val pool = DexPool(Opcodes.getDefault())
            classes.forEach { pool.internClass(it) }
            val store = FileDataStore(tmp)
            try {
                pool.writeTo(store)
            } finally {
                store.close()
            }
            return tmp.readBytes()
        } finally {
            tmp.delete()
        }
    }

    private fun param(type: String) =
        ImmutableMethodParameter(type, com.google.common.collect.ImmutableSet.of(), null)

    private fun checkerClass() = ImmutableClassDef(
        "Ltest/app/Checker;", 0x1, "Ljava/lang/Object;", emptyList(), null,
        emptySet(), emptyList(),
        listOf(
            // PackageInfo checkPkg() { pm.getPackageInfo("com.example.app", 64) }
            ImmutableMethod(
                "Ltest/app/Checker;", "checkPkg", emptyList(),
                "Landroid/content/pm/PackageInfo;", 0x1, emptySet(), emptySet(),
                MutableMethodImplementation(4).apply {
                    addInstruction(
                        BuilderInstruction21c(
                            Opcode.CONST_STRING, 0,
                            ImmutableStringReference("com.example.app")
                        )
                    )
                    addInstruction(BuilderInstruction11n(Opcode.CONST_4, 1, 0)) // pm (fake)
                    addInstruction(BuilderInstruction21s(Opcode.CONST_16, 2, 64))
                    addInstruction(
                        BuilderInstruction35c(
                            Opcode.INVOKE_VIRTUAL, 3, 1, 0, 2, 0, 0, pmRef
                        )
                    )
                    addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0))
                    addInstruction(BuilderInstruction11x(Opcode.RETURN_OBJECT, 0))
                }
            ),
            // int checkSigs() { pm.checkSignatures("com.example.app", "com.example.app") }
            ImmutableMethod(
                "Ltest/app/Checker;", "checkSigs", emptyList(), "I", 0x1,
                emptySet(), emptySet(),
                MutableMethodImplementation(4).apply {
                    addInstruction(
                        BuilderInstruction21c(
                            Opcode.CONST_STRING, 0,
                            ImmutableStringReference("com.example.app")
                        )
                    )
                    addInstruction(BuilderInstruction11n(Opcode.CONST_4, 1, 0)) // pm (fake)
                    addInstruction(
                        BuilderInstruction21c(
                            Opcode.CONST_STRING, 2,
                            ImmutableStringReference("com.example.app")
                        )
                    )
                    addInstruction(
                        BuilderInstruction35c(
                            Opcode.INVOKE_VIRTUAL, 3, 1, 0, 2, 0, 0, checkSigsRef
                        )
                    )
                    addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT, 0))
                    addInstruction(BuilderInstruction11x(Opcode.RETURN, 0))
                }
            )
        )
    )

    private val checkUidRef = ImmutableMethodReference(
        "Landroid/content/pm/PackageManager;", "checkUidSignatures",
        listOf("I", "[Ljava/lang/String;"), "I"
    )

    private fun uidCheckerClass() = ImmutableClassDef(
        "Ltest/app/UidChecker;", 0x1, "Ljava/lang/Object;", emptyList(), null,
        emptySet(), emptyList(),
        listOf(
            // int checkUid() { pm.checkUidSignatures(1000, null) }
            ImmutableMethod(
                "Ltest/app/UidChecker;", "checkUid",
                listOf(param("I"), param("[Ljava/lang/String;")),
                "I", 0x1, emptySet(), emptySet(),
                MutableMethodImplementation(4).apply {
                    addInstruction(BuilderInstruction11n(Opcode.CONST_4, 1, 0)) // pm (fake)
                    addInstruction(BuilderInstruction11n(Opcode.CONST_4, 2, 0)) // uid
                    addInstruction(
                        BuilderInstruction35c(
                            Opcode.INVOKE_VIRTUAL, 3, 1, 2, 3, 0, 0, checkUidRef
                        )
                    )
                    addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT, 0))
                    addInstruction(BuilderInstruction11x(Opcode.RETURN, 0))
                }
            )
        )
    )

    @Test
    fun rewriteRoutesCheckUidSignaturesThroughHelper() {
        val dex = backedDex(listOf(uidCheckerClass()))
        assertEquals(1, SignatureSpoofing.countSites(dex))

        val result = SignatureSpoofing.rewriteDex(
            dex, "com.example.app", "QUJD", injectHelper = true
        )
        assertNotNull(result)
        assertEquals(1, result!!.sites)
        assertEquals(0, result.remainingSites)
        assertTrue(result.helperInjected)
    }

    private fun backedDex(classes: List<ImmutableClassDef>): DexBackedDexFile =
        DexBackedDexFile(Opcodes.getDefault(), dexBytes(classes))

    @Test
    fun rewriteRoutesCallSitesThroughInjectedHelper() {
        val dex = backedDex(listOf(checkerClass()))
        assertEquals(2, SignatureSpoofing.countSites(dex))

        val result = SignatureSpoofing.rewriteDex(
            dex, "com.example.app", "QUJD", injectHelper = true
        )
        assertNotNull(result)
        val rewritten = result!!
        assertEquals(2, rewritten.sites)
        assertTrue(rewritten.helperInjected)
        assertEquals(0, rewritten.remainingSites)

        val parsed = DexBackedDexFile(Opcodes.getDefault(), rewritten.bytes)
        val helper = parsed.classes.firstOrNull { it.type == SignatureSpoofing.HELPER_CLASS }
        assertNotNull("helper class injected", helper)
        val helperClass = helper!!

        // App call sites now invoke the helper statically.
        val checker = parsed.classes.first { it.type == "Ltest/app/Checker;" }
        val siteRefs = checker.methods.flatMap { m ->
            m.implementation!!.instructions.mapNotNull {
                (it as? ReferenceInstruction)?.reference as? MethodReference
            }
        }
        assertTrue(
            "helper invoke expected: $siteRefs",
            siteRefs.any {
                it.definingClass == SignatureSpoofing.HELPER_CLASS &&
                    it.name == "getPackageInfo"
            }
        )
        assertTrue(
            "helper checkSignatures invoke expected: $siteRefs",
            siteRefs.any {
                it.definingClass == SignatureSpoofing.HELPER_CLASS &&
                    it.name == "checkSignatures"
            }
        )
        assertEquals(0, SignatureSpoofing.countSites(parsed))

        // Helper delegates to the real PM and spoofs the fields.
        val helperRefs = helperClass.methods.flatMap { m ->
            m.implementation!!.instructions.mapNotNull {
                (it as? ReferenceInstruction)?.reference
            }
        }
        assertTrue(
            "delegate getPackageInfo expected: $helperRefs",
            helperRefs.filterIsInstance<MethodReference>().any {
                it.definingClass == "Landroid/content/pm/PackageManager;" &&
                    it.name == "getPackageInfo"
            }
        )
        val fieldRefs = helperRefs.filterIsInstance<FieldReference>()
        assertTrue(
            "signatures field spoof expected: $fieldRefs",
            fieldRefs.any { it.name == "signatures" && it.definingClass == "Landroid/content/pm/PackageInfo;" }
        )
        assertTrue(
            "signingInfo field expected: $fieldRefs",
            fieldRefs.any { it.name == "signingInfo" }
        )
        assertTrue(
            "apkContentsSigners field expected: $fieldRefs",
            fieldRefs.any { it.name == "apkContentsSigners" }
        )

        // <clinit> captured the target package and cert.
        val clinit = helperClass.methods.first { it.name == "<clinit>" }
        val strings = clinit.implementation!!.instructions.mapNotNull {
            ((it as? ReferenceInstruction)?.reference as? StringReference)?.string
        }
        assertTrue("target package in clinit: $strings", "com.example.app" in strings)
        assertTrue("cert in clinit: $strings", "QUJD" in strings)

        // SDK_INT branch in spoof() targets the NEW_INSTANCE instruction.
        val spoofMethod = helperClass.methods.first { it.name == "spoof" }
        val instructions = spoofMethod.implementation!!.instructions.toList()
        val ifGeIndex = instructions.indexOfFirst { it.opcode == Opcode.IF_GE }
        assertTrue("IF_GE present", ifGeIndex >= 0)
        val ifGe = instructions[ifGeIndex]
        val offsets = ArrayList<Int>()
        var acc = 0
        for (ins in instructions) {
            offsets.add(acc)
            acc += ins.codeUnits
        }
        val targetOffset = offsets[ifGeIndex] + (ifGe as OffsetInstruction).codeOffset
        val targetIndex = offsets.indexOf(targetOffset)
        assertTrue("branch target lands on an instruction", targetIndex >= 0)
        assertEquals(Opcode.NEW_INSTANCE, instructions[targetIndex].opcode)
    }

    @Test
    fun noCallSitesReturnsNull() {
        val plain = ImmutableClassDef(
            "Ltest/app/Plain;", 0x1, "Ljava/lang/Object;", emptyList(), null,
            emptySet(), emptyList(),
            listOf(
                ImmutableMethod(
                    "Ltest/app/Plain;", "noop", emptyList(), "V", 0x1,
                    emptySet(), emptySet(),
                    MutableMethodImplementation(1).apply {
                        addInstruction(BuilderInstruction10x(Opcode.RETURN_VOID))
                    }
                )
            )
        )
        val dex = backedDex(listOf(plain))
        assertNull(
            SignatureSpoofing.rewriteDex(dex, "com.example.app", "QUJD", injectHelper = true)
        )
    }

    @Test
    fun rewriteWithoutInjectionStillRoutesSites() {
        val dex = backedDex(listOf(checkerClass()))
        val result = SignatureSpoofing.rewriteDex(
            dex, "com.example.app", "QUJD", injectHelper = false
        )
        assertNotNull(result)
        assertEquals(2, result!!.sites)
        assertTrue(!result.helperInjected)
        assertEquals(0, result.remainingSites)
    }
}

package com.apkpatcher.analyzer

import kotlinx.coroutines.runBlocking
import org.jf.dexlib2.Opcode
import org.jf.dexlib2.Opcodes
import org.jf.dexlib2.builder.MutableMethodImplementation
import org.jf.dexlib2.builder.instruction.BuilderInstruction10x
import org.jf.dexlib2.builder.instruction.BuilderInstruction11n
import org.jf.dexlib2.builder.instruction.BuilderInstruction11x
import org.jf.dexlib2.builder.instruction.BuilderInstruction21c
import org.jf.dexlib2.builder.instruction.BuilderInstruction35c
import org.jf.dexlib2.immutable.ImmutableClassDef
import org.jf.dexlib2.immutable.ImmutableMethod
import org.jf.dexlib2.immutable.reference.ImmutableMethodReference
import org.jf.dexlib2.immutable.reference.ImmutableStringReference
import org.jf.dexlib2.writer.io.FileDataStore
import org.jf.dexlib2.writer.pool.DexPool
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * Pure-JVM regression tests for [TamperDetector]: bundle (split) coverage,
 * per-method signature correlation, and bare-string false positives.
 * The detector is advisory, so these pin its precision, not patching.
 */
class TamperDetectorTest {

    private fun dexBytes(classes: List<ImmutableClassDef>): ByteArray {
        val tmp = File.createTempFile("tamper-fixture", ".dex")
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

    private fun writeApk(dir: File, name: String, entries: Map<String, ByteArray>): File {
        val apk = File(dir, name)
        ZipOutputStream(apk.outputStream()).use { zip ->
            entries.forEach { (path, bytes) ->
                zip.putNextEntry(ZipEntry(path))
                zip.write(bytes)
                zip.closeEntry()
            }
        }
        return apk
    }

    private fun method(
        classType: String,
        name: String,
        returnType: String,
        impl: MutableMethodImplementation
    ): ImmutableMethod = ImmutableMethod(
        classType, name, emptyList(), returnType, 0x9,
        emptySet(), emptySet(), impl
    )

    private fun clazz(classType: String, methods: List<ImmutableMethod>) = ImmutableClassDef(
        classType, 0x1, "Ljava/lang/Object;", emptyList(), null,
        emptySet(), emptyList(), methods
    )

    private fun constString(reg: Int, value: String) = BuilderInstruction21c(
        Opcode.CONST_STRING, reg, ImmutableStringReference(value)
    )

    private fun getPackageInfoInvoke() = BuilderInstruction35c(
        Opcode.INVOKE_VIRTUAL, 3, 2, 0, 1, 0, 0,
        ImmutableMethodReference(
            "Landroid/content/pm/PackageManager;", "getPackageInfo",
            listOf("Ljava/lang/String;", "I"), "Landroid/content/pm/PackageInfo;"
        )
    )

    /** getPackageInfo in one method, signature string+name in another: must NOT correlate. */
    private fun mixedClass() = clazz(
        "Ltest/app/Mixed;",
        listOf(
            method("Ltest/app/Mixed;", "hasFeature", "Z", MutableMethodImplementation(4).apply {
                addInstruction(constString(0, "com.example"))
                addInstruction(BuilderInstruction11n(Opcode.CONST_4, 1, 0))
                addInstruction(getPackageInfoInvoke())
                addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 3))
                addInstruction(BuilderInstruction11n(Opcode.CONST_4, 0, 1))
                addInstruction(BuilderInstruction11x(Opcode.RETURN, 0))
            }),
            method("Ltest/app/Mixed;", "verifySignatureScheme", "Z", MutableMethodImplementation(1).apply {
                addInstruction(constString(0, "signature"))
                addInstruction(BuilderInstruction11n(Opcode.CONST_4, 0, 1))
                addInstruction(BuilderInstruction11x(Opcode.RETURN, 0))
            })
        )
    )

    /** getPackageInfo + signature string in the SAME method: a real signature check. */
    private fun realCheckClass() = clazz(
        "Ltest/app/RealCheck;",
        listOf(
            method("Ltest/app/RealCheck;", "verifySignature", "Z", MutableMethodImplementation(4).apply {
                addInstruction(constString(0, "com.example"))
                addInstruction(BuilderInstruction11n(Opcode.CONST_4, 1, 0))
                addInstruction(getPackageInfoInvoke())
                addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 3))
                addInstruction(constString(0, "signature"))
                addInstruction(BuilderInstruction11n(Opcode.CONST_4, 0, 1))
                addInstruction(BuilderInstruction11x(Opcode.RETURN, 0))
            })
        )
    )

    /** Innocuous strings that used to trip the bare "su"/"integrity"/"emulator" triggers. */
    private fun helpClass() = clazz(
        "Ltest/app/Help;",
        listOf(
            method("Ltest/app/Help;", "helpText", "Ljava/lang/String;", MutableMethodImplementation(1).apply {
                addInstruction(constString(0, "su"))
                addInstruction(constString(0, "data integrity check failed"))
                addInstruction(constString(0, "run on an emulator for testing"))
                addInstruction(
                    BuilderInstruction11x(Opcode.RETURN_OBJECT, 0)
                )
            })
        )
    )

    @Test
    fun signatureEvidenceMustCorrelateWithinOneMethod() = runBlocking {
        val dir = Files.createTempDirectory("tamper-correlate").toFile()
        try {
            val apk = writeApk(
                dir, "mixed.apk",
                mapOf(
                    "AndroidManifest.xml" to byteArrayOf(0),
                    "classes.dex" to dexBytes(listOf(mixedClass(), realCheckClass(), helpClass()))
                )
            )
            val risks = TamperDetector.detect(apk)
            assertTrue(
                "class-wide correlation must not flag Mixed, got: $risks",
                risks.none {
                    it.kind == TamperRisk.Kind.SIGNATURE_CHECK && it.location.contains("Mixed")
                }
            )
            assertTrue(
                "per-method correlation must flag RealCheck, got: $risks",
                risks.any {
                    it.kind == TamperRisk.Kind.SIGNATURE_CHECK && it.location.contains("RealCheck")
                }
            )
            assertTrue(
                "bare su/integrity/emulator strings must not flag Help, got: $risks",
                risks.none { it.location.contains("Help") }
            )
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun bundleScanFindsPackerLibInAbiSplit() = runBlocking {
        val dir = Files.createTempDirectory("tamper-bundle").toFile()
        try {
            val base = writeApk(
                dir, "base.apk",
                mapOf("AndroidManifest.xml" to byteArrayOf(0))
            )
            val split = writeApk(
                dir, "split_config.arm64_v8a.apk",
                mapOf(
                    "AndroidManifest.xml" to byteArrayOf(0),
                    "lib/arm64-v8a/libpairipcore.so" to byteArrayOf(0x7F, 'E'.code.toByte())
                )
            )
            val risks = TamperDetector.detect(listOf(base, split))
            assertTrue(
                "packer .so in the ABI split must be found, got: $risks",
                risks.any { it.kind == TamperRisk.Kind.PACKER }
            )
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun tlsPinningClassesAndConfigAreFlagged() = runBlocking {
        val dir = Files.createTempDirectory("tamper-tls").toFile()
        try {
            val pinner = clazz(
                "Lokhttp3/CertificatePinner;",
                listOf(
                    method(
                        "Lokhttp3/CertificatePinner;", "check", "V",
                        MutableMethodImplementation(3).apply {
                            addInstruction(BuilderInstruction10x(Opcode.RETURN_VOID))
                        }
                    )
                )
            )
            val nsc = "<network-security-config><domain-config>" +
                "<trust-anchors><certificates src=\"system\" /></trust-anchors>" +
                "<pin-set><pin digest=\"SHA-256\">AAAA=</pin></pin-set>" +
                "</domain-config></network-security-config>"
            val apk = writeApk(
                dir, "base.apk",
                mapOf(
                    "classes.dex" to dexBytes(listOf(pinner)),
                    "res/xml/network_security_config.xml" to nsc.toByteArray(Charsets.UTF_8)
                )
            )
            val risks = TamperDetector.detect(apk)
            assertTrue(
                "CertificatePinner must be flagged TLS_PINNING, got: $risks",
                risks.any {
                    it.kind == TamperRisk.Kind.TLS_PINNING &&
                        it.location.contains("CertificatePinner")
                }
            )
            assertTrue(
                "pinned network config must be flagged TLS_PINNING, got: $risks",
                risks.any {
                    it.kind == TamperRisk.Kind.TLS_PINNING &&
                        it.location == "res/xml/network_security_config.xml"
                }
            )
        } finally {
            dir.deleteRecursively()
        }
    }

    private fun stringCheckClass(
        classType: String,
        methodName: String,
        value: String
    ) = clazz(
        classType,
        listOf(
            method(
                classType, methodName, "Z",
                MutableMethodImplementation(2).apply {
                    addInstruction(constString(0, value))
                    addInstruction(BuilderInstruction11n(Opcode.CONST_4, 0, 1))
                    addInstruction(BuilderInstruction11x(Opcode.RETURN, 0))
                }
            )
        )
    )

    @Test
    fun modernRaspAndRootVariantsAreFlagged() = runBlocking {
        val dir = Files.createTempDirectory("tamper-rasp").toFile()
        try {
            val promon = clazz(
                "Lcom/promon/shield/Foo;",
                listOf(
                    method(
                        "Lcom/promon/shield/Foo;", "init", "V",
                        MutableMethodImplementation(1).apply {
                            addInstruction(BuilderInstruction10x(Opcode.RETURN_VOID))
                        }
                    )
                )
            )
            val apk = writeApk(
                dir, "base.apk",
                mapOf(
                    "classes.dex" to dexBytes(
                        listOf(
                            promon,
                            stringCheckClass("Ltest/app/RootCheck;", "checkRoot", "/data/adb/ksu"),
                            stringCheckClass("Ltest/app/TraceCheck;", "isTraced", "TracerPid"),
                            stringCheckClass("Ltest/app/FridaCheck;", "scanPorts", "27042")
                        )
                    ),
                    "lib/arm64-v8a/libijmDataEncryption.so" to byteArrayOf(0x7F, 'E'.code.toByte())
                )
            )
            val risks = TamperDetector.detect(apk)
            assertTrue(
                "Promon class must be RASP_SDK, got: $risks",
                risks.any {
                    it.kind == TamperRisk.Kind.RASP_SDK && it.location.contains("promon")
                }
            )
            assertTrue(
                "KernelSU path string must be ROOT_CHECK, got: $risks",
                risks.any {
                    it.kind == TamperRisk.Kind.ROOT_CHECK && it.location.contains("RootCheck")
                }
            )
            assertTrue(
                "TracerPid read must be DEBUGGER_CHECK, got: $risks",
                risks.any {
                    it.kind == TamperRisk.Kind.DEBUGGER_CHECK && it.location.contains("TraceCheck")
                }
            )
            assertTrue(
                "Frida port probe must be HOOK_CHECK, got: $risks",
                risks.any {
                    it.kind == TamperRisk.Kind.HOOK_CHECK && it.location.contains("FridaCheck")
                }
            )
            assertTrue(
                "Ijiami native lib must be PACKER, got: $risks",
                risks.any { it.kind == TamperRisk.Kind.PACKER }
            )
        } finally {
            dir.deleteRecursively()
        }
    }
}

package com.apkpatcher.analyzer

import kotlinx.coroutines.runBlocking
import org.jf.dexlib2.Opcode
import org.jf.dexlib2.Opcodes
import org.jf.dexlib2.builder.MutableMethodImplementation
import org.jf.dexlib2.builder.instruction.BuilderInstruction10x
import org.jf.dexlib2.iface.instruction.FiveRegisterInstruction
import org.jf.dexlib2.iface.instruction.ReferenceInstruction
import org.jf.dexlib2.iface.reference.MethodReference
import org.jf.dexlib2.immutable.ImmutableClassDef
import org.jf.dexlib2.immutable.ImmutableMethod
import org.jf.dexlib2.writer.io.FileDataStore
import org.jf.dexlib2.writer.pool.DexPool
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class TlsBypassScannerTest {

    private fun dexBytes(classes: List<ImmutableClassDef>): ByteArray {
        val tmp = File.createTempFile("tls-fixture", ".dex")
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
        params: List<String>,
        returnType: String,
        access: Int = 0x1,
        registerCount: Int = 4
    ): ImmutableMethod = ImmutableMethod(
        classType, name,
        params.map {
            org.jf.dexlib2.immutable.ImmutableMethodParameter(
                it, emptySet<org.jf.dexlib2.iface.Annotation>(), null
            )
        },
        returnType, access, emptySet(), emptySet(),
        MutableMethodImplementation(registerCount).apply {
            addInstruction(BuilderInstruction10x(Opcode.RETURN_VOID))
        }
    )

    private fun clazz(
        classType: String,
        superType: String = "Ljava/lang/Object;",
        interfaces: List<String> = emptyList(),
        methods: List<ImmutableMethod> = emptyList()
    ) = ImmutableClassDef(
        classType, 0x1, superType, interfaces, null, emptySet(), emptyList(), methods
    )

    private fun certPinner() = clazz(
        "Lokhttp3/CertificatePinner;",
        methods = listOf(
            method(
                "Lokhttp3/CertificatePinner;", "check",
                listOf("Ljava/lang/String;", "Ljava/util/List;"), "V"
            )
        )
    )

    private fun trustManagerClass() = clazz(
        "Ltest/app/MyTM;",
        interfaces = listOf("Ljavax/net/ssl/X509TrustManager;"),
        methods = listOf(
            method(
                "Ltest/app/MyTM;", "checkServerTrusted",
                listOf("[Ljava/security/cert/X509Certificate;", "Ljava/lang/String;"), "V"
            )
        )
    )

    private fun fixtureClasses() = listOf(
        certPinner(),
        trustManagerClass(),
        // Transitive TM impl: subclass of MyTM, no direct interface.
        clazz(
            "Ltest/app/SubTM;",
            superType = "Ltest/app/MyTM;",
            methods = listOf(
                method(
                    "Ltest/app/SubTM;", "checkServerTrusted",
                    listOf("[Ljava/security/cert/X509Certificate;", "Ljava/lang/String;"), "V"
                )
            )
        ),
        clazz(
            "Ltest/app/MyWebClient;",
            superType = "Landroid/webkit/WebViewClient;",
            methods = listOf(
                method(
                    "Ltest/app/MyWebClient;", "onReceivedSslError",
                    listOf(
                        "Landroid/webkit/WebView;",
                        "Landroid/webkit/SslErrorHandler;",
                        "Landroid/webkit/SslError;"
                    ),
                    "V", registerCount = 5
                )
            )
        ),
        clazz(
            "Lorg/conscrypt/TrustManagerImpl;",
            methods = listOf(
                method(
                    "Lorg/conscrypt/TrustManagerImpl;", "checkServerTrusted",
                    listOf(
                        "[Ljava/security/cert/X509Certificate;",
                        "Ljava/lang/String;",
                        "Ljava/lang/String;"
                    ),
                    "Ljava/util/List;", registerCount = 6
                )
            )
        ),
        // Negative: same method name, no TrustManager interface → not a match.
        clazz(
            "Ltest/app/Nope;",
            methods = listOf(
                method(
                    "Ltest/app/Nope;", "checkServerTrusted",
                    listOf("[Ljava/security/cert/X509Certificate;", "Ljava/lang/String;"), "V"
                )
            )
        ),
        // Negative: the WebViewClient base class itself is never patched.
        clazz(
            "Landroid/webkit/WebViewClient;",
            methods = listOf(
                method(
                    "Landroid/webkit/WebViewClient;", "onReceivedSslError",
                    listOf(
                        "Landroid/webkit/WebView;",
                        "Landroid/webkit/SslErrorHandler;",
                        "Landroid/webkit/SslError;"
                    ),
                    "V", registerCount = 5
                )
            )
        )
    )

    @Test
    fun scanFindsAllTlsChecksAndNetworkConfig() = runBlocking {
        val dir = Files.createTempDirectory("tls-scan").toFile()
        try {
            val nsc = """
                <network-security-config>
                  <domain-config cleartextTrafficPermitted="false">
                    <domain includeSubdomains="true">example.com</domain>
                    <trust-anchors><certificates src="system" /></trust-anchors>
                    <pin-set><pin digest="SHA-256">AAAA=</pin></pin-set>
                  </domain-config>
                </network-security-config>
            """.trimIndent().toByteArray(Charsets.UTF_8)
            val apk = writeApk(
                dir, "base.apk",
                mapOf(
                    "classes.dex" to dexBytes(fixtureClasses()),
                    "res/xml/network_security_config.xml" to nsc
                )
            )

            val findings = TlsBypassScanner.scan(listOf(apk))
            val bySignature = findings.associateBy { it.methodSignature }

            val pinner = bySignature["Lokhttp3/CertificatePinner;->check(Ljava/lang/String;Ljava/util/List;)V"]
            assertNotNull("CertificatePinner.check finding missing: $findings", pinner)
            assertEquals(AnalysisResult.Type.TLS_PINNING, pinner!!.type)
            assertTrue(pinner.patchable)

            assertTrue(
                "direct TM impl must match: $findings",
                bySignature["Ltest/app/MyTM;->checkServerTrusted([Ljava/security/cert/X509Certificate;Ljava/lang/String;)V"]?.patchable == true
            )
            assertTrue(
                "transitive TM subclass must match: $findings",
                bySignature.containsKey("Ltest/app/SubTM;->checkServerTrusted([Ljava/security/cert/X509Certificate;Ljava/lang/String;)V")
            )
            assertTrue(
                "WebViewClient override must match: $findings",
                bySignature.containsKey("Ltest/app/MyWebClient;->onReceivedSslError(Landroid/webkit/WebView;Landroid/webkit/SslErrorHandler;Landroid/webkit/SslError;)V")
            )
            assertTrue(
                "TrustManagerImpl list form must match: $findings",
                bySignature.containsKey("Lorg/conscrypt/TrustManagerImpl;->checkServerTrusted([Ljava/security/cert/X509Certificate;Ljava/lang/String;Ljava/lang/String;)Ljava/util/List;")
            )
            assertTrue(
                "non-TrustManager checkServerTrusted-named method must not match: $findings",
                bySignature.keys.none { it.startsWith("Ltest/app/Nope;") }
            )
            assertTrue(
                "WebViewClient base class must not match: $findings",
                bySignature.keys.none { it.startsWith("Landroid/webkit/WebViewClient;") }
            )

            val nscFinding = findings.firstOrNull { it.patchEngine == "nsc" }
            assertNotNull("network config finding missing: $findings", nscFinding)
            assertEquals("res/xml/network_security_config.xml", nscFinding!!.assetPath)
            assertTrue(nscFinding.patchable)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun sslProceedBodyInvokesProceedOnHandlerRegister() {
        val method = method(
            "Ltest/app/MyWebClient;", "onReceivedSslError",
            listOf(
                "Landroid/webkit/WebView;",
                "Landroid/webkit/SslErrorHandler;",
                "Landroid/webkit/SslError;"
            ),
            "V", registerCount = 5
        )
        val impl = method.implementation!!
        val body = TlsBypassScanner.sslProceedBody(method, impl)
        assertNotNull(body)
        val instructions = body!!.instructions.toList()
        assertEquals(2, instructions.size)
        assertEquals(Opcode.INVOKE_VIRTUAL, instructions[0].opcode)
        val five = instructions[0] as FiveRegisterInstruction
        // registerCount 5: this=v1, view=v2, handler=v3, error=v4.
        assertEquals(3, five.registerC)
        val ref = (instructions[0] as ReferenceInstruction).reference as MethodReference
        assertEquals("Landroid/webkit/SslErrorHandler;", ref.definingClass)
        assertEquals("proceed", ref.name)
        assertEquals(Opcode.RETURN_VOID, instructions[1].opcode)
        assertTrue(TlsBypassScanner.isSslProceedBody(body))
    }

    @Test
    fun trustListBodyReturnsArraysAsListOfChain() {
        val method = method(
            "Lorg/conscrypt/TrustManagerImpl;", "checkServerTrusted",
            listOf(
                "[Ljava/security/cert/X509Certificate;",
                "Ljava/lang/String;",
                "Ljava/lang/String;"
            ),
            "Ljava/util/List;", registerCount = 6
        )
        val body = TlsBypassScanner.trustListBody(method, method.implementation!!)
        assertNotNull(body)
        val instructions = body!!.instructions.toList()
        assertEquals(3, instructions.size)
        assertEquals(Opcode.INVOKE_STATIC, instructions[0].opcode)
        val ref = (instructions[0] as ReferenceInstruction).reference as MethodReference
        assertEquals("Ljava/util/Arrays;", ref.definingClass)
        assertEquals("asList", ref.name)
        // registerCount 6: this=v2, chain=v3, arg1=v4, arg2=v5.
        assertEquals(3, (instructions[0] as FiveRegisterInstruction).registerC)
        assertEquals(Opcode.MOVE_RESULT_OBJECT, instructions[1].opcode)
        assertEquals(Opcode.RETURN_OBJECT, instructions[2].opcode)
        assertTrue(TlsBypassScanner.isTrustListBody(body))
    }
}

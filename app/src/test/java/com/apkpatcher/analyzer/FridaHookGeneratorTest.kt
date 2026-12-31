package com.apkpatcher.analyzer

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class FridaHookGeneratorTest {

    private fun finding(
        method: String = "isPremium",
        classType: String = "Lcom/example/PremiumGate;",
        className: String = "",
        returnType: String = "Z",
        signature: String = "Lcom/example/PremiumGate;->isPremium()Z",
        type: AnalysisResult.Type = AnalysisResult.Type.PREMIUM_CHECK,
        enumConstant: String? = null,
        enumDeclaringClass: String? = null,
        enumFieldName: String? = null
    ): AnalysisResult =
        AnalysisResult(
            type = type,
            location = "com.example.PremiumGate.$method",
            method = method,
            confidence = 90,
            description = "test",
            patchHint = "test",
            className = className,
            classType = classType,
            methodSignature = signature,
            returnType = returnType,
            enumConstant = enumConstant,
            enumDeclaringClass = enumDeclaringClass,
            enumFieldName = enumFieldName
        )

    @Test
    fun booleanGetterHookReturnsTrueWithOverload() {
        val script = FridaHookGenerator.generate(finding())
        assertTrue(script.contains("Java.use(\"com.example.PremiumGate\")"))
        assertTrue(script.contains("clazz[\"isPremium\"]\n        .overload()"))
        assertTrue(script.contains("return true;"))
    }

    @Test
    fun stringParamWrapperHookDeclaresOverloadTypes() {
        val script = FridaHookGenerator.generate(
            finding(
                method = "check",
                signature = "Lcom/example/PremiumGate;->check(Ljava/lang/String;I)Z"
            )
        )
        assertTrue(script.contains(".overload(\"java.lang.String\", \"int\")"))
        assertTrue(script.contains("function (a0, a1)"))
    }

    @Test
    fun boxedAndLongExpiryAndInstallerReturnsAreTypeShaped() {
        val boxed = FridaHookGenerator.generate(
            finding(returnType = "Ljava/lang/Boolean;", signature = "Lcom/example/PremiumGate;->isPremium()Ljava/lang/Boolean;")
        )
        assertTrue(boxed.contains("java.lang.Boolean\").TRUE.value"))

        val expiry = FridaHookGenerator.generate(
            finding(method = "getExpiryTime", returnType = "J", signature = "Lcom/example/PremiumGate;->getExpiryTime()J")
        )
        assertTrue(expiry.contains("4102444799000"))

        val installer = FridaHookGenerator.generate(
            finding(
                method = "getInstaller",
                returnType = "Ljava/lang/String;",
                signature = "Lcom/example/PremiumGate;->getInstaller()Ljava/lang/String;",
                type = AnalysisResult.Type.INSTALL_SOURCE
            )
        )
        assertTrue(installer.contains("com.android.vending"))
    }

    @Test
    fun classNameFallbackAndEnumReturnAreHandled() {
        val script = FridaHookGenerator.generate(
            finding(
                classType = "",
                className = "com.example.Gate",
                returnType = "Lcom/example/Entitlement;",
                signature = "Lcom/example/Gate;->state()Lcom/example/Entitlement;",
                enumConstant = "PREMIUM"
            )
        )
        assertTrue(script.contains("Java.use(\"com.example.Gate\")"))
        assertTrue(script.contains("Java.use(\"com.example.Entitlement\")[\"PREMIUM\"].value"))
    }

    @Test
    fun keywordAndDashedMethodNamesUseBracketAccess() {
        // `in` is a JS keyword and `do-thing` is not a valid identifier:
        // dot access would emit invalid JS for both.
        val keyword = FridaHookGenerator.generate(
            finding(method = "in", signature = "Lcom/example/PremiumGate;->in()Z")
        )
        assertTrue(keyword.contains("clazz[\"in\"]"))
        assertTrue(!keyword.contains("clazz.in"))

        val dashed = FridaHookGenerator.generate(
            finding(method = "do-thing", signature = "Lcom/example/PremiumGate;->do-thing()Z")
        )
        assertTrue(dashed.contains("clazz[\"do-thing\"]"))
    }

    @Test
    fun sealedTierReturnUsesDeclaringClassSingletonField() {
        // Sealed premium tier: the constant lives on the declaring
        // subclass (MemberStatus$Patron.INSTANCE), not on the sealed
        // return type (MemberStatus.PATRON does not exist).
        val script = FridaHookGenerator.generate(
            finding(
                method = "state",
                returnType = "Lcom/example/MemberStatus;",
                signature = "Lcom/example/Gate;->state()Lcom/example/MemberStatus;",
                enumConstant = "PATRON",
                enumDeclaringClass = "Lcom/example/MemberStatus\$Patron;",
                enumFieldName = "INSTANCE"
            )
        )
        assertTrue(script.contains("Java.use(\"com.example.MemberStatus\$Patron\")[\"INSTANCE\"].value"))
        assertTrue(!script.contains("MemberStatus\")[\"PATRON\"]"))
    }

    private fun risk(
        kind: TamperRisk.Kind,
        location: String = "com.example.Checker",
        evidence: List<String> = emptyList()
    ) = TamperRisk(
        kind = kind,
        severity = TamperRisk.Severity.HIGH,
        title = "Test $kind",
        location = location,
        evidence = evidence,
        description = "test risk",
        recommendation = "test"
    )

    @Test
    fun tamperScriptCoversRootTracerAndFridaPortSections() {
        val script = FridaHookGenerator.forTamperRisks(
            listOf(
                risk(
                    TamperRisk.Kind.ROOT_CHECK,
                    evidence = listOf("string \"/data/adb/ksu kernelsu detected\"")
                ),
                risk(
                    TamperRisk.Kind.DEBUGGER_CHECK,
                    evidence = listOf("string \"/proc/self/status TracerPid\"")
                ),
                risk(
                    TamperRisk.Kind.HOOK_CHECK,
                    evidence = listOf("string \"connect 27042 gdbus\"")
                )
            )
        )
        assertTrue(script.contains("Java.perform"))
        assertTrue("kernelsu path hiding expected:\n$script", script.contains("kernelsu"))
        assertTrue("KernelSU note expected:\n$script", script.contains("KernelSU detected"))
        assertTrue("ptrace hook expected:\n$script", script.contains("ptrace"))
        assertTrue("TracerPid note expected:\n$script", script.contains("TracerPid"))
        assertTrue("27042 port block expected:\n$script", script.contains("27042"))
        assertTrue("strstr hiding expected:\n$script", script.contains("strstr"))
        assertTrue("frida-server machine name absent is fine", script.contains("frida"))
    }

    @Test
    fun tamperScriptVendorSectionsAndDedupe() {
        val script = FridaHookGenerator.forTamperRisks(
            listOf(
                risk(
                    TamperRisk.Kind.RASP_SDK,
                    location = "com.promon.shield.Foo",
                    evidence = listOf("class com.promon.shield.Foo")
                ),
                risk(
                    TamperRisk.Kind.RASP_SDK,
                    location = "com.talsec.security.freerasp.Bar",
                    evidence = listOf("talsec freerasp")
                ),
                risk(
                    TamperRisk.Kind.PACKER,
                    location = "com.secneo.apkwrapper.AW",
                    evidence = listOf("libDexHelper.so")
                ),
                risk(TamperRisk.Kind.TLS_PINNING, location = "okhttp3.CertificatePinner")
            )
        )
        assertTrue(script.contains("Promon SHIELD"))
        assertTrue(script.contains("com.talsec.security.Talsec"))
        // Both "talsec" and "freerasp" keywords present: section emitted once.
        assertEquals(1, script.split("com.talsec.security.Talsec").size - 1)
        assertTrue(script.contains("SecNeo"))
        assertTrue(script.contains("CertificatePinner"))
    }

    @Test
    fun tamperScriptEmptyRisksIsHarmless() {
        val script = FridaHookGenerator.forTamperRisks(emptyList())
        assertTrue(script.contains("Java.perform"))
        assertTrue(script.contains("No tamper risks detected"))
    }

    @Test
    fun paramParserHandlesArraysAndRejectsGarbage() {
        assertEquals(
            listOf("java.lang.String[]", "long", "int[][]"),
            FridaHookGenerator.parseParamTypes("Lx/Y;->m([Ljava/lang/String;J[[I)V")
        )
        assertEquals(emptyList<String>(), FridaHookGenerator.parseParamTypes("Lx/Y;->m()V"))
        assertNull(FridaHookGenerator.parseParamTypes("no-signature"))
        assertNull(FridaHookGenerator.parseParamTypes("Lx/Y;->m(Q)V"))
    }
}

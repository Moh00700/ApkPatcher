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
        enumConstant: String? = null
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
            enumConstant = enumConstant
        )

    @Test
    fun booleanGetterHookReturnsTrueWithOverload() {
        val script = FridaHookGenerator.generate(finding())
        assertTrue(script.contains("Java.use(\"com.example.PremiumGate\")"))
        assertTrue(script.contains(".isPremium\n        .overload()"))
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
        assertTrue(script.contains("Java.use(\"com.example.Entitlement\").PREMIUM.value"))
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

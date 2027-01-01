package com.apkpatcher.patcher

import com.apkpatcher.analyzer.AnalysisResult
import com.apkpatcher.analyzer.ApkAnalyzer
import com.apkpatcher.analyzer.OriginalCertificate
import org.jf.dexlib2.Opcode
import org.jf.dexlib2.builder.MutableMethodImplementation
import org.jf.dexlib2.builder.instruction.BuilderInstruction11n
import org.jf.dexlib2.builder.instruction.BuilderInstruction11x
import org.jf.dexlib2.builder.instruction.BuilderInstruction10t
import org.jf.dexlib2.builder.instruction.BuilderInstruction10x
import org.jf.dexlib2.builder.instruction.BuilderInstruction21c
import org.jf.dexlib2.builder.instruction.BuilderInstruction22c
import org.jf.dexlib2.builder.instruction.BuilderInstruction31c
import org.jf.dexlib2.builder.instruction.BuilderInstruction51l
import org.jf.dexlib2.builder.instruction.BuilderInstruction35c
import org.jf.dexlib2.iface.instruction.NarrowLiteralInstruction
import org.jf.dexlib2.iface.instruction.ThreeRegisterInstruction
import org.jf.dexlib2.iface.instruction.TwoRegisterInstruction
import org.jf.dexlib2.Opcodes
import org.jf.dexlib2.immutable.ImmutableAnnotation
import org.jf.dexlib2.immutable.ImmutableClassDef
import org.jf.dexlib2.immutable.ImmutableField
import org.jf.dexlib2.immutable.ImmutableMethod
import org.jf.dexlib2.immutable.reference.ImmutableFieldReference
import org.jf.dexlib2.immutable.reference.ImmutableMethodReference
import org.jf.dexlib2.immutable.reference.ImmutableStringReference
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlinx.coroutines.runBlocking
import org.jf.dexlib2.writer.io.FileDataStore
import org.jf.dexlib2.writer.pool.DexPool
import java.io.File
import java.nio.file.Files
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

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
            emptySet<org.jf.dexlib2.iface.Annotation>(),
            emptySet<org.jf.dexlib2.HiddenApiRestriction>(),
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
    fun branchedDirectReturnsUseReturnOverrideNotConstFlip() {
        // A branch can jump straight to `return vX`, bypassing the constant
        // before it, so CONST_FLIP is unsafe here and the epilogue override
        // must be chosen instead. Opcode.name is the smali name (for example
        // "goto"), which isBranch has to recognise.
        val impl = MutableMethodImplementation(1)
        impl.addInstruction(BuilderInstruction11n(Opcode.CONST_4, 0, 0))
        impl.addInstruction(BuilderInstruction11x(Opcode.RETURN, 0))
        val label = impl.newLabelForIndex(2)
        impl.addInstruction(BuilderInstruction11n(Opcode.CONST_4, 0, 1))
        impl.addInstruction(BuilderInstruction11x(Opcode.RETURN, 0))
        impl.addInstruction(BuilderInstruction10t(Opcode.GOTO, label))
        val method = booleanMethod(impl)

        val (strategy, _) = ApkPatcher.chooseStrategy(method)
        assertEquals(ApkPatcher.Strategy.RETURN_OVERRIDE, strategy)
    }

    @Test
    fun enumStateGetterUsesReturnEnumValue() {
        val impl = MutableMethodImplementation(1)
        impl.addInstruction(
            BuilderInstruction21c(
                Opcode.CONST_STRING,
                0,
                ImmutableStringReference("FREE")
            )
        )
        impl.addInstruction(BuilderInstruction11x(Opcode.RETURN_OBJECT, 0))
        val method = ImmutableMethod(
            "Ltest/BillingState;",
            "getEntitlementState",
            emptyList(),
            "Ltest/EntitlementState;",
            0,
            emptySet(),
            emptySet(),
            impl
        )
        assertEquals(
            ApkPatcher.Strategy.SKIP,
            ApkPatcher.chooseStrategy(method).first
        )
        val (strategy, detail) = ApkPatcher.chooseStrategy(
            method,
            AnalysisResult.Type.BILLING_GATE,
            null,
            "PREMIUM"
        )
        assertEquals(ApkPatcher.Strategy.RETURN_ENUM_VALUE, strategy)
        assertEquals(true, detail.contains("PREMIUM"))
    }

    @Test
    fun intEntitlementFieldWriteUsesFieldTrue() {
        val impl = MutableMethodImplementation(2)
        impl.addInstruction(BuilderInstruction11n(Opcode.CONST_4, 0, 0))
        impl.addInstruction(
            BuilderInstruction22c(
                Opcode.IPUT,
                0,
                1,
                ImmutableFieldReference(
                    "Ltest/BillingState;",
                    "entitlementState",
                    "I"
                )
            )
        )
        impl.addInstruction(
            org.jf.dexlib2.builder.instruction.BuilderInstruction10x(Opcode.RETURN_VOID)
        )
        val method = ImmutableMethod(
            "Ltest/BillingState;",
            "resetState",
            emptyList(),
            "V",
            0,
            emptySet(),
            emptySet(),
            impl
        )
        val (strategy, _) = ApkPatcher.chooseStrategy(method)
        assertEquals(ApkPatcher.Strategy.FIELD_TRUE, strategy)
    }

    @Test
    fun booleanSetterUsesSetterForceTrue() {
        val impl = MutableMethodImplementation(2)
        impl.addInstruction(
            BuilderInstruction22c(
                Opcode.IPUT_BOOLEAN,
                1,
                0,
                ImmutableFieldReference("Ltest/State;", "isPremium", "Z")
            )
        )
        impl.addInstruction(
            org.jf.dexlib2.builder.instruction.BuilderInstruction10x(Opcode.RETURN_VOID)
        )
        val method = ImmutableMethod(
            "Ltest/State;",
            "setPremium",
            listOf(
                org.jf.dexlib2.immutable.ImmutableMethodParameter(
                    "Z",
                    emptySet<org.jf.dexlib2.iface.Annotation>(),
                    null
                )
            ),
            "V",
            0,
            emptySet<org.jf.dexlib2.iface.Annotation>(),
            emptySet<org.jf.dexlib2.HiddenApiRestriction>(),
            impl
        )
        val (strategy, _) = ApkPatcher.chooseStrategy(
            method,
            AnalysisResult.Type.FLAG_TOGGLE,
            null,
            null,
            setterForce = true
        )
        assertEquals(ApkPatcher.Strategy.SETTER_FORCE_TRUE, strategy)
    }

    @Test
    fun literalFalsePrefsWriteUsesPrefWriteTrue() {
        val impl = MutableMethodImplementation(3)
        impl.addInstruction(
            BuilderInstruction21c(
                Opcode.CONST_STRING,
                0,
                ImmutableStringReference("is_premium")
            )
        )
        impl.addInstruction(BuilderInstruction11n(Opcode.CONST_4, 1, 0))
        impl.addInstruction(
            BuilderInstruction35c(
                Opcode.INVOKE_INTERFACE,
                3,
                2, 0, 1, 0, 0,
                ImmutableMethodReference(
                    "Landroid/content/SharedPreferences\$Editor;",
                    "putBoolean",
                    listOf("Ljava/lang/String;", "Z"),
                    "Landroid/content/SharedPreferences\$Editor;"
                )
            )
        )
        impl.addInstruction(
            org.jf.dexlib2.builder.instruction.BuilderInstruction10x(Opcode.RETURN_VOID)
        )
        val method = ImmutableMethod(
            "Ltest/PrefsWriter;",
            "savePremium",
            emptyList(),
            "V",
            0,
            emptySet(),
            emptySet(),
            impl
        )
        val (strategy, _) = ApkPatcher.chooseStrategy(
            method,
            AnalysisResult.Type.FLAG_TOGGLE,
            null,
            null,
            prefWrite = true
        )
        assertEquals(ApkPatcher.Strategy.PREF_WRITE_TRUE, strategy)
    }

    @Test
    fun negativeExpiryGateUsesForceFalse() {
        val impl = MutableMethodImplementation(2)
        impl.addInstruction(BuilderInstruction11n(Opcode.CONST_4, 0, 1))
        impl.addInstruction(BuilderInstruction11x(Opcode.RETURN, 0))
        val method = ImmutableMethod(
            "Ltest/State;",
            "isExpired",
            emptyList(),
            "Z",
            0,
            emptySet(),
            emptySet(),
            impl
        )
        val (strategy, _) = ApkPatcher.chooseStrategy(
            method,
            AnalysisResult.Type.FLAG_TOGGLE,
            null,
            null,
            expiryGate = true
        )
        assertEquals(ApkPatcher.Strategy.FORCE_FALSE, strategy)
    }

    @Test
    fun jsonDefaultFlipUsesJsonDefaultTrue() {
        val impl = MutableMethodImplementation(3)
        impl.addInstruction(
            BuilderInstruction21c(
                Opcode.CONST_STRING,
                0,
                ImmutableStringReference("is_premium")
            )
        )
        impl.addInstruction(BuilderInstruction11n(Opcode.CONST_4, 1, 0))
        impl.addInstruction(
            BuilderInstruction35c(
                Opcode.INVOKE_VIRTUAL,
                3,
                2, 0, 1, 0, 0,
                ImmutableMethodReference(
                    "Lorg/json/JSONObject;",
                    "optBoolean",
                    listOf("Ljava/lang/String;", "Z"),
                    "Z"
                )
            )
        )
        impl.addInstruction(
            org.jf.dexlib2.builder.instruction.BuilderInstruction11x(Opcode.RETURN, 0)
        )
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
        val (strategy, _) = ApkPatcher.chooseStrategy(
            method,
            AnalysisResult.Type.FLAG_TOGGLE,
            null,
            null,
            jsonDefaultFlip = true
        )
        assertEquals(ApkPatcher.Strategy.JSON_DEFAULT_TRUE, strategy)
    }

    /** `return rc.getBoolean("<keyLiteral>")` shaped wrapper body (v0=receiver, v1=key, v2=result). */
    private fun featureFlagImpl(keyLiteral: String, boxed: Boolean): MutableMethodImplementation {
        val impl = MutableMethodImplementation(4)
        impl.addInstruction(
            BuilderInstruction21c(
                Opcode.CONST_STRING,
                1,
                ImmutableStringReference(keyLiteral)
            )
        )
        impl.addInstruction(
            BuilderInstruction35c(
                Opcode.INVOKE_VIRTUAL,
                2,
                0, 1, 0, 0, 0,
                ImmutableMethodReference(
                    "Lcom/google/firebase/remoteconfig/FirebaseRemoteConfig;",
                    if (boxed) "getValue" else "getBoolean",
                    listOf("Ljava/lang/String;"),
                    if (boxed) "Ljava/lang/Object;" else "Z"
                )
            )
        )
        impl.addInstruction(
            BuilderInstruction11x(
                if (boxed) Opcode.MOVE_RESULT_OBJECT else Opcode.MOVE_RESULT,
                2
            )
        )
        impl.addInstruction(
            BuilderInstruction11x(
                if (boxed) Opcode.RETURN_OBJECT else Opcode.RETURN,
                2
            )
        )
        return impl
    }

    private fun featureFlagMethod(
        impl: MutableMethodImplementation,
        returnType: String
    ): ImmutableMethod =
        ImmutableMethod(
            "Ltest/FeatureGate;",
            "isPremium",
            emptyList(),
            returnType,
            0,
            emptySet(),
            emptySet(),
            impl
        )

    @Test
    fun featureFlagSdkWrapperUsesKeyScopedTrueStrategy() {
        val impl = featureFlagImpl("is_premium", boxed = false)
        val method = featureFlagMethod(impl, "Z")

        val (strategy, _) = ApkPatcher.chooseStrategy(
            method,
            AnalysisResult.Type.BILLING_GATE,
            null,
            null,
            featureFlagKey = "is_premium"
        )
        assertEquals(ApkPatcher.Strategy.FEATURE_FLAG_KEY_TRUE, strategy)

        // Only the premium-key invoke result is overwritten; the rest of the
        // body (and therefore every other key flowing through this wrapper)
        // is untouched.
        val patched = ApkPatcher.forceFeatureFlagKeyTrue(impl, "is_premium")
        assertNotNull(patched)
        val instructions = patched!!.instructions.toList()
        assertEquals(5, instructions.size)
        assertEquals(Opcode.CONST_16, instructions[3].opcode)
        assertEquals(
            2,
            (instructions[3] as org.jf.dexlib2.iface.instruction.OneRegisterInstruction).registerA
        )
        assertEquals(1, (instructions[3] as NarrowLiteralInstruction).narrowLiteral)
        assertEquals(Opcode.RETURN, instructions[4].opcode)
    }

    @Test
    fun featureFlagSdkBoxedResultForcesBooleanTrueAtPremiumSite() {
        val impl = featureFlagImpl("is_premium", boxed = true)
        val method = featureFlagMethod(impl, "Ljava/lang/Boolean;")

        val (strategy, _) = ApkPatcher.chooseStrategy(
            method,
            AnalysisResult.Type.BILLING_GATE,
            null,
            null,
            featureFlagKey = "is_premium"
        )
        assertEquals(ApkPatcher.Strategy.FEATURE_FLAG_KEY_TRUE, strategy)

        val patched = ApkPatcher.forceFeatureFlagKeyTrue(impl, "is_premium")
        assertNotNull(patched)
        val instructions = patched!!.instructions.toList()
        assertEquals(Opcode.SGET_OBJECT, instructions[3].opcode)
        val ref = (instructions[3] as org.jf.dexlib2.iface.instruction.ReferenceInstruction)
            .reference as org.jf.dexlib2.iface.reference.FieldReference
        assertEquals("TRUE", ref.name)
        assertEquals("Ljava/lang/Boolean;", ref.definingClass)
    }

    @Test
    fun featureFlagKeyWithoutMatchingSdkInvokeSkips() {
        val impl = featureFlagImpl("ads_enabled", boxed = false)
        val method = featureFlagMethod(impl, "Z")

        val (strategy, _) = ApkPatcher.chooseStrategy(
            method,
            AnalysisResult.Type.BILLING_GATE,
            null,
            null,
            featureFlagKey = "is_premium"
        )
        assertEquals(ApkPatcher.Strategy.SKIP, strategy)
        assertNull(ApkPatcher.forceFeatureFlagKeyTrue(impl, "is_premium"))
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

    @Test
    fun pairIpStartupLauncherAndInitProviderUseExpectedStrategies() {
        val voidImpl = MutableMethodImplementation(1)
        voidImpl.addInstruction(
            org.jf.dexlib2.builder.instruction.BuilderInstruction10x(Opcode.RETURN_VOID)
        )
        val startupLaunch = ImmutableMethod(
            "Lcom/pairip/StartupLauncher;",
            "launch",
            emptyList(),
            "V",
            0,
            emptySet(),
            emptySet(),
            voidImpl
        )
        assertEquals(
            ApkPatcher.Strategy.NEUTRALIZE,
            ApkPatcher.chooseStrategy(startupLaunch, AnalysisResult.Type.PAIRIP_GUARD).first
        )

        val initOnCreate = ImmutableMethod(
            "Lcom/pairip/InitContextProvider;",
            "onCreate",
            emptyList(),
            "Z",
            0,
            emptySet(),
            emptySet(),
            twoZeroReturns()
        )
        assertEquals(
            ApkPatcher.Strategy.EARLY_TRUE,
            ApkPatcher.chooseStrategy(initOnCreate, AnalysisResult.Type.PAIRIP_GUARD).first
        )
    }

    @Test
    fun pairIpBooleanCheckUsesEarlyReturnEvenWhenBodyAlreadyReturnsTrue() {
        val impl = MutableMethodImplementation(1)
        impl.addInstruction(BuilderInstruction11n(Opcode.CONST_4, 0, 1))
        impl.addInstruction(BuilderInstruction11x(Opcode.RETURN, 0))
        val method = ImmutableMethod(
            "Lcom/pairip/licensecheck/LicenseContentProvider;",
            "onCreate",
            emptyList(),
            "Z",
            0,
            emptySet(),
            emptySet(),
            impl
        )
        val (strategy, _) = ApkPatcher.chooseStrategy(
            method,
            AnalysisResult.Type.PAIRIP_GUARD
        )
        assertEquals(ApkPatcher.Strategy.EARLY_TRUE, strategy)
    }

    @Test
    fun pairIpVoidCheckUsesNeutralizeAndPaywallOnStartUsesFinishActivity() {
        val voidImpl = MutableMethodImplementation(1)
        voidImpl.addInstruction(
            org.jf.dexlib2.builder.instruction.BuilderInstruction10x(Opcode.RETURN_VOID)
        )
        val check = ImmutableMethod(
            "Lcom/pairip/licensecheck/LicenseClient;",
            "checkLicense",
            emptyList(),
            "V",
            0,
            emptySet(),
            emptySet(),
            voidImpl
        )
        assertEquals(
            ApkPatcher.Strategy.NEUTRALIZE,
            ApkPatcher.chooseStrategy(check, AnalysisResult.Type.PAIRIP_GUARD).first
        )
        val onStart = ImmutableMethod(
            "Lcom/pairip/licensecheck/LicenseActivity;",
            "onStart",
            emptyList(),
            "V",
            0,
            emptySet(),
            emptySet(),
            voidImpl
        )
        assertEquals(
            ApkPatcher.Strategy.FINISH_ACTIVITY,
            ApkPatcher.chooseStrategy(onStart, AnalysisResult.Type.PAIRIP_GUARD).first
        )
    }

    private fun certificate(): OriginalCertificate = OriginalCertificate(
        sha256 = "aa",
        sha256Base64 = "BASE64SHA256",
        sha1Base64 = "BASE64SHA1",
        subject = "CN=Test",
        issuer = "CN=Test",
        scheme = "v2"
    )

    private fun stringMethod(impl: MutableMethodImplementation): ImmutableMethod =
        ImmutableMethod(
            "Ltest/SignatureHelper;",
            "signatureHash",
            emptyList(),
            "Ljava/lang/String;",
            0,
            emptySet(),
            emptySet(),
            impl
        )

    private fun signatureHashMethod(flags: Int?, trim: Boolean): MutableMethodImplementation {
        val impl = MutableMethodImplementation(4)
        impl.addInstruction(
            BuilderInstruction21c(
                Opcode.CONST_STRING,
                0,
                ImmutableStringReference("SHA")
            )
        )
        impl.addInstruction(
            BuilderInstruction35c(
                Opcode.INVOKE_STATIC,
                1,
                0, 0, 0, 0, 0,
                ImmutableMethodReference(
                    "Ljava/security/MessageDigest;",
                    "getInstance",
                    listOf("Ljava/lang/String;"),
                    "Ljava/security/MessageDigest;"
                )
            )
        )
        impl.addInstruction(
            BuilderInstruction35c(
                Opcode.INVOKE_VIRTUAL,
                1,
                1, 0, 0, 0, 0,
                ImmutableMethodReference(
                    "Landroid/content/pm/Signature;",
                    "toByteArray",
                    emptyList(),
                    "[B"
                )
            )
        )
        impl.addInstruction(
            BuilderInstruction35c(
                Opcode.INVOKE_STATIC,
                1,
                1, 0, 0, 0, 0,
                ImmutableMethodReference(
                    "Ljava/security/MessageDigest;",
                    "update",
                    listOf("[B"),
                    "V"
                )
            )
        )
        impl.addInstruction(
            BuilderInstruction35c(
                Opcode.INVOKE_VIRTUAL,
                1,
                1, 0, 0, 0, 0,
                ImmutableMethodReference(
                    "Ljava/security/MessageDigest;",
                    "digest",
                    emptyList(),
                    "[B"
                )
            )
        )
        if (flags != null) {
            impl.addInstruction(BuilderInstruction11n(Opcode.CONST_4, 2, flags))
        }
        impl.addInstruction(
            BuilderInstruction35c(
                Opcode.INVOKE_STATIC,
                if (flags == null) 1 else 2,
                1,
                if (flags == null) 0 else 2,
                0, 0, 0,
                ImmutableMethodReference(
                    "Landroid/util/Base64;",
                    "encodeToString",
                    listOf("[B", "I"),
                    "Ljava/lang/String;"
                )
            )
        )
        if (trim) {
            impl.addInstruction(
                BuilderInstruction35c(
                    Opcode.INVOKE_VIRTUAL,
                    1,
                    1, 0, 0, 0, 0,
                    ImmutableMethodReference(
                        "Ljava/lang/String;",
                        "trim",
                        emptyList(),
                        "Ljava/lang/String;"
                    )
                )
            )
        }
        impl.addInstruction(BuilderInstruction11x(Opcode.RETURN_OBJECT, 1))
        return impl
    }

    @Test
    fun signatureHashDefaultBase64KeepsTrailingNewline() {
        val value = ApkPatcher.signatureHashReplacement(
            stringMethod(signatureHashMethod(0, trim = false)),
            certificate()
        )
        assertEquals("BASE64SHA1\n", value)
    }

    @Test
    fun signatureHashNoWrapAndTrimDropTrailingNewline() {
        assertEquals(
            "BASE64SHA1",
            ApkPatcher.signatureHashReplacement(
                stringMethod(signatureHashMethod(2, trim = false)),
                certificate()
            )
        )
        assertEquals(
            "BASE64SHA1",
            ApkPatcher.signatureHashReplacement(
                stringMethod(signatureHashMethod(0, trim = true)),
                certificate()
            )
        )
    }

    @Test
    fun signatureHashWithoutSignatureOrDigestIsSkipped() {
        val impl = MutableMethodImplementation(1)
        impl.addInstruction(BuilderInstruction11x(Opcode.RETURN_OBJECT, 0))
        assertNull(ApkPatcher.signatureHashReplacement(stringMethod(impl), certificate()))
    }

    @Test
    fun signatureHashStringFindingRedirectsReturnsToOriginalHash() {
        val method = stringMethod(signatureHashMethod(0, trim = false))
        val (strategy, detail) = ApkPatcher.chooseStrategy(
            method,
            AnalysisResult.Type.TAMPER_CHECK,
            "BASE64SHA1\n"
        )
        assertEquals(ApkPatcher.Strategy.RETURN_STRING, strategy)
        assertEquals(true, detail.contains("original APK signature hash"))
    }

    @Test
    fun pairIpBoxedBooleanCheckUsesEarlyBoxedTrue() {
        val impl = MutableMethodImplementation(1)
        impl.addInstruction(
            BuilderInstruction21c(
                Opcode.SGET_OBJECT,
                0,
                org.jf.dexlib2.immutable.reference.ImmutableFieldReference(
                    "Ljava/lang/Boolean;",
                    "FALSE",
                    "Ljava/lang/Boolean;"
                )
            )
        )
        impl.addInstruction(BuilderInstruction11x(Opcode.RETURN_OBJECT, 0))
        val method = ImmutableMethod(
            "Lcom/pairip/licensecheck/LicenseClient;",
            "isLicensed",
            emptyList(),
            "Ljava/lang/Boolean;",
            0,
            emptySet(),
            emptySet(),
            impl
        )
        assertEquals(
            ApkPatcher.Strategy.EARLY_BOXED_TRUE,
            ApkPatcher.chooseStrategy(method, AnalysisResult.Type.PAIRIP_GUARD).first
        )
    }

    @Test
    fun rootDexEntryOnlyMatchesArchiveRootClassesDex() {
        assertEquals(true, ApkPatcher.isRootDexEntry("classes.dex"))
        assertEquals(true, ApkPatcher.isRootDexEntry("classes2.dex"))
        assertEquals(true, ApkPatcher.isRootDexEntry("classes10.dex"))
        assertEquals(false, ApkPatcher.isRootDexEntry("assets/payload.dex"))
        assertEquals(false, ApkPatcher.isRootDexEntry("assets/classes.dex"))
        assertEquals(false, ApkPatcher.isRootDexEntry("foo.dex"))
        assertEquals(false, ApkPatcher.isRootDexEntry("classes.dex.bak"))
    }

    private fun dexFinding(sourceApkName: String?, classType: String): AnalysisResult =
        AnalysisResult(
            type = AnalysisResult.Type.FLAG_TOGGLE,
            location = "$classType.isPremium()",
            method = "isPremium",
            confidence = 90,
            description = "test",
            patchHint = "test",
            classType = classType,
            methodSignature = "$classType->isPremium()Z",
            patchable = true,
            sourceApkName = sourceApkName
        )

    @Test
    fun bundleDexOwnerUsesSourceStampThenClassFallback() {
        val base = java.io.File("base.apk")
        val split = java.io.File("split_feature.apk")
        val splits = listOf(split)

        assertEquals(
            split,
            ApkPatcher.bundleDexOwner(dexFinding("split_feature.apk", "Ltest/Feature;"), base, splits)
        )
        assertEquals(
            base,
            ApkPatcher.bundleDexOwner(dexFinding("base.apk", "Ltest/Base;"), base, splits)
        )
        assertEquals(
            split,
            ApkPatcher.bundleDexOwner(
                dexFinding(null, "Ltest/Feature;"),
                base,
                splits,
                mapOf(base to setOf("Ltest/Base;"), split to setOf("Ltest/Feature;"))
            )
        )
        assertEquals(
            base,
            ApkPatcher.bundleDexOwner(dexFinding(null, "Ltest/Missing;"), base, splits)
        )
    }

    private fun booleanSetterMethod(impl: MutableMethodImplementation): ImmutableMethod =
        ImmutableMethod(
            "Ltest/State;",
            "setPremium",
            emptyList(),
            "V",
            0,
            emptySet(),
            emptySet(),
            impl
        )

    @Test
    fun setterForceRecoversStaleIndexByFindingTheMatchingStore() {
        // 22c field writes are nibble-addressed, so the value register of a
        // real iput-boolean is always v0-v15 (BuilderInstruction22c rejects
        // higher registers). The stale targetIndex (7, out of range) must not
        // be trusted: the single matching iput-boolean is located instead and
        // preceded by const/4 v1, 0x1.
        val impl = MutableMethodImplementation(2)
        impl.addInstruction(
            BuilderInstruction22c(
                Opcode.IPUT_BOOLEAN,
                1,
                0,
                ImmutableFieldReference("Ltest/State;", "isPremium", "Z")
            )
        )
        impl.addInstruction(
            org.jf.dexlib2.builder.instruction.BuilderInstruction10x(Opcode.RETURN_VOID)
        )
        val method = booleanSetterMethod(impl)
        val target = ApkPatcher.Target(
            method = method,
            signature = "Ltest/State;->setPremium(Z)V",
            strategy = ApkPatcher.Strategy.SETTER_FORCE_TRUE,
            detail = "test",
            fieldName = "isPremium",
            targetIndex = 7
        )

        val patched = ApkPatcher.forceSetterValueTrue(method, target)
        assertNotNull(patched)
        val instructions = patched!!.instructions.toList()
        assertEquals(Opcode.CONST_4, instructions[0].opcode)
        assertEquals(
            1,
            (instructions[0] as org.jf.dexlib2.iface.instruction.OneRegisterInstruction).registerA
        )
        assertEquals(1, (instructions[0] as NarrowLiteralInstruction).narrowLiteral)
        assertEquals(Opcode.IPUT_BOOLEAN, instructions[1].opcode)
    }

    @Test
    fun setterForceSkipsWhenNoStoreMatchesField() {
        val impl = MutableMethodImplementation(2)
        impl.addInstruction(
            BuilderInstruction22c(
                Opcode.IPUT_BOOLEAN,
                1,
                0,
                ImmutableFieldReference("Ltest/State;", "showAds", "Z")
            )
        )
        impl.addInstruction(
            org.jf.dexlib2.builder.instruction.BuilderInstruction10x(Opcode.RETURN_VOID)
        )
        val method = booleanSetterMethod(impl)
        val target = ApkPatcher.Target(
            method = method,
            signature = "Ltest/State;->setPremium(Z)V",
            strategy = ApkPatcher.Strategy.SETTER_FORCE_TRUE,
            detail = "test",
            fieldName = "isPremium",
            targetIndex = 0
        )

        assertNull(ApkPatcher.forceSetterValueTrue(method, target))
    }

    @Test
    fun jumboStringKeyFlipsPrefWrite() {
        val impl = MutableMethodImplementation(3)
        impl.addInstruction(
            BuilderInstruction31c(
                Opcode.CONST_STRING_JUMBO,
                0,
                ImmutableStringReference("is_premium")
            )
        )
        impl.addInstruction(BuilderInstruction11n(Opcode.CONST_4, 1, 0))
        impl.addInstruction(
            BuilderInstruction35c(
                Opcode.INVOKE_INTERFACE,
                3,
                2, 0, 1, 0, 0,
                ImmutableMethodReference(
                    "Landroid/content/SharedPreferences\$Editor;",
                    "putBoolean",
                    listOf("Ljava/lang/String;", "Z"),
                    "Landroid/content/SharedPreferences\$Editor;"
                )
            )
        )
        impl.addInstruction(
            org.jf.dexlib2.builder.instruction.BuilderInstruction10x(Opcode.RETURN_VOID)
        )

        val patched = ApkPatcher.flipPrefWriteTrue(impl, "is_premium")
        assertNotNull(patched)
        val instructions = patched!!.instructions.toList()
        assertEquals(1, (instructions[1] as NarrowLiteralInstruction).narrowLiteral)
    }

    @Test
    fun setterForcePrefsUsesThirdInvokeArgumentAsValueRegister() {
        // putBoolean(key, value) is a 3-register invoke: C=editor, D=key,
        // E=value. The inserted const must target registerE (v1 here), not
        // registerG, which is the fifth argument slot and zero for 3-arg
        // invokes.
        val impl = MutableMethodImplementation(3)
        impl.addInstruction(
            BuilderInstruction21c(
                Opcode.CONST_STRING,
                0,
                ImmutableStringReference("is_premium")
            )
        )
        impl.addInstruction(BuilderInstruction11n(Opcode.CONST_4, 1, 0))
        impl.addInstruction(
            BuilderInstruction35c(
                Opcode.INVOKE_INTERFACE,
                3,
                2, 0, 1, 0, 0,
                ImmutableMethodReference(
                    "Landroid/content/SharedPreferences\$Editor;",
                    "putBoolean",
                    listOf("Ljava/lang/String;", "Z"),
                    "Landroid/content/SharedPreferences\$Editor;"
                )
            )
        )
        impl.addInstruction(
            org.jf.dexlib2.builder.instruction.BuilderInstruction10x(Opcode.RETURN_VOID)
        )
        val method = ImmutableMethod(
            "Ltest/PrefsWriter;",
            "savePremium",
            emptyList(),
            "V",
            0,
            emptySet(),
            emptySet(),
            impl
        )
        val target = ApkPatcher.Target(
            method = method,
            signature = "Ltest/PrefsWriter;->savePremium(Z)V",
            strategy = ApkPatcher.Strategy.SETTER_FORCE_TRUE,
            detail = "test",
            fieldName = "is_premium",
            targetIndex = 2,
            isPrefsSetter = true
        )

        val patched = ApkPatcher.forceSetterValueTrue(method, target)
        assertNotNull(patched)
        val instructions = patched!!.instructions.toList()
        assertEquals(Opcode.CONST_4, instructions[2].opcode)
        assertEquals(
            1,
            (instructions[2] as org.jf.dexlib2.iface.instruction.OneRegisterInstruction).registerA
        )
        assertEquals(Opcode.INVOKE_INTERFACE, instructions[3].opcode)
    }

    @Test
    fun prefReadDefaultFlipUsesStrategyAndFlipsFalseDefault() {
        val impl = MutableMethodImplementation(3)
        impl.addInstruction(
            BuilderInstruction21c(
                Opcode.CONST_STRING,
                0,
                ImmutableStringReference("is_premium")
            )
        )
        impl.addInstruction(BuilderInstruction11n(Opcode.CONST_4, 1, 0))
        impl.addInstruction(
            BuilderInstruction35c(
                Opcode.INVOKE_INTERFACE,
                3,
                2, 0, 1, 0, 0,
                ImmutableMethodReference(
                    "Landroid/content/SharedPreferences;",
                    "getBoolean",
                    listOf("Ljava/lang/String;", "Z"),
                    "Z"
                )
            )
        )
        impl.addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT, 1))
        impl.addInstruction(BuilderInstruction11x(Opcode.RETURN, 1))
        val method = ImmutableMethod(
            "Ltest/PrefsReader;",
            "readPremium",
            emptyList(),
            "Z",
            0,
            emptySet(),
            emptySet(),
            impl
        )

        val (strategy, _) = ApkPatcher.chooseStrategy(
            method,
            AnalysisResult.Type.PREF_GATE,
            null,
            null,
            prefReadDefaultFlip = true
        )
        assertEquals(ApkPatcher.Strategy.PREF_READ_DEFAULT_TRUE, strategy)

        val patched = ApkPatcher.flipPrefReadDefaultTrue(impl, "is_premium")
        assertNotNull(patched)
        val instructions = patched!!.instructions.toList()
        assertEquals(1, (instructions[1] as NarrowLiteralInstruction).narrowLiteral)
    }

    @Test
    fun longExpiryGateUsesWideOverrideStrategy() {
        val impl = MutableMethodImplementation(1)
        impl.addInstruction(BuilderInstruction51l(Opcode.CONST_WIDE, 0, 123L))
        impl.addInstruction(BuilderInstruction11x(Opcode.RETURN_WIDE, 0))
        val method = ImmutableMethod(
            "Ltest/State;",
            "getExpiryTime",
            emptyList(),
            "J",
            0,
            emptySet(),
            emptySet(),
            impl
        )

        val (strategy, _) = ApkPatcher.chooseStrategy(
            method,
            AnalysisResult.Type.FLAG_TOGGLE,
            null,
            null,
            longExpiryGate = true
        )
        assertEquals(ApkPatcher.Strategy.LONG_EXPIRY_FUTURE, strategy)

        val patched = ApkPatcher.overrideReturnsWide(impl, 4102444799000L)
        assertNotNull(patched)
        val instructions = patched!!.instructions.toList()
        // Original const-wide stays; return-wide becomes a goto to the epilogue.
        assertEquals(4, instructions.size)
        assertEquals(Opcode.CONST_WIDE, instructions[0].opcode)
        assertEquals(Opcode.GOTO_32, instructions[1].opcode)
        assertEquals(Opcode.CONST_WIDE, instructions[2].opcode)
        assertEquals(
            4102444799000L,
            (instructions[2] as org.jf.dexlib2.iface.instruction.WideLiteralInstruction).wideLiteral
        )
        assertEquals(Opcode.RETURN_WIDE, instructions[3].opcode)
    }

    @Test
    fun dotNetTokenOfParsesPerMethodSignatureSuffix() {
        assertEquals(
            0x06000012,
            ApkPatcher.dotNetTokenOf("engine:xamarin:assembly:Game.dll#0x6000012")
        )
        assertEquals(
            0x06000001,
            ApkPatcher.dotNetTokenOf("engine:dotnet:assemblies/Game.dll#0x06000001")
        )
        // Legacy whole-assembly signatures carry no token suffix.
        assertNull(ApkPatcher.dotNetTokenOf("engine:xamarin:assembly:Game.dll"))
        assertNull(ApkPatcher.dotNetTokenOf("engine:xamarin:assembly:Game.dll#nothex"))
        assertNull(ApkPatcher.dotNetTokenOf(""))
    }

    @Test
    fun reactiveFlipLiveDataSetFlipsConstFalseToTrue() {
        val impl = MutableMethodImplementation(3)
        impl.addInstruction(
            BuilderInstruction22c(
                Opcode.IGET_OBJECT,
                2,
                0,
                ImmutableFieldReference(
                    "Ltest/State;",
                    "isPremiumLiveData",
                    "Landroidx/lifecycle/MutableLiveData;"
                )
            )
        )
        impl.addInstruction(BuilderInstruction11n(Opcode.CONST_4, 1, 0))
        impl.addInstruction(
            BuilderInstruction35c(
                Opcode.INVOKE_VIRTUAL,
                2,
                2, 1, 0, 0, 0,
                ImmutableMethodReference(
                    "Landroidx/lifecycle/LiveData;",
                    "setValue",
                    listOf("Z"),
                    "V"
                )
            )
        )
        impl.addInstruction(
            org.jf.dexlib2.builder.instruction.BuilderInstruction10x(Opcode.RETURN_VOID)
        )
        val method = ImmutableMethod(
            "Ltest/State;",
            "refreshPremium",
            emptyList(),
            "V",
            0,
            emptySet(),
            emptySet(),
            impl
        )

        val (strategy, _) = ApkPatcher.chooseStrategy(
            method,
            AnalysisResult.Type.FLAG_TOGGLE,
            null,
            null,
            reactiveFlip = true
        )
        assertEquals(ApkPatcher.Strategy.REACTIVE_FLIP_TRUE, strategy)

        val patched = ApkPatcher.flipReactiveTrue(impl)
        assertNotNull(patched)
        val instructions = patched!!.instructions.toList()
        assertEquals(1, (instructions[1] as NarrowLiteralInstruction).narrowLiteral)
    }

    @Test
    fun reactiveFlipStateFlowInitFlipsConstFalseToTrue() {
        val impl = MutableMethodImplementation(2)
        impl.addInstruction(BuilderInstruction11n(Opcode.CONST_4, 1, 0))
        impl.addInstruction(
            BuilderInstruction35c(
                Opcode.INVOKE_DIRECT,
                2,
                0, 1, 0, 0, 0,
                ImmutableMethodReference(
                    "Lkotlinx/coroutines/flow/StateFlowImpl;",
                    "<init>",
                    listOf("Z"),
                    "V"
                )
            )
        )
        impl.addInstruction(
            org.jf.dexlib2.builder.instruction.BuilderInstruction10x(Opcode.RETURN_VOID)
        )
        val method = ImmutableMethod(
            "Ltest/State;",
            "<init>",
            emptyList(),
            "V",
            0,
            emptySet(),
            emptySet(),
            impl
        )

        val (strategy, _) = ApkPatcher.chooseStrategy(
            method,
            AnalysisResult.Type.FLAG_TOGGLE,
            null,
            null,
            reactiveFlip = true
        )
        assertEquals(ApkPatcher.Strategy.REACTIVE_FLIP_TRUE, strategy)

        val patched = ApkPatcher.flipReactiveTrue(impl)
        assertNotNull(patched)
        val instructions = patched!!.instructions.toList()
        assertEquals(1, (instructions[0] as NarrowLiteralInstruction).narrowLiteral)
    }

    @Test
    fun reactiveFlipStateFlowInitBoxedFlipsSgetFalseToTrue() {
        // Real MutableStateFlow<Boolean>(false) erases to StateFlowImpl.<init>(Object)
        // with Boolean.FALSE loaded via sget-object, not a primitive const.
        val impl = MutableMethodImplementation(2)
        impl.addInstruction(
            BuilderInstruction21c(
                Opcode.SGET_OBJECT,
                1,
                ImmutableFieldReference("Ljava/lang/Boolean;", "FALSE", "Ljava/lang/Boolean;")
            )
        )
        impl.addInstruction(
            BuilderInstruction35c(
                Opcode.INVOKE_DIRECT,
                2,
                0, 1, 0, 0, 0,
                ImmutableMethodReference(
                    "Lkotlinx/coroutines/flow/StateFlowImpl;",
                    "<init>",
                    listOf("Ljava/lang/Object;"),
                    "V"
                )
            )
        )
        impl.addInstruction(
            org.jf.dexlib2.builder.instruction.BuilderInstruction10x(Opcode.RETURN_VOID)
        )
        val method = ImmutableMethod(
            "Ltest/State;",
            "<init>",
            emptyList(),
            "V",
            0,
            emptySet(),
            emptySet(),
            impl
        )

        val (strategy, _) = ApkPatcher.chooseStrategy(
            method,
            AnalysisResult.Type.FLAG_TOGGLE,
            null,
            null,
            reactiveFlip = true
        )
        assertEquals(ApkPatcher.Strategy.REACTIVE_FLIP_TRUE, strategy)

        val patched = ApkPatcher.flipReactiveTrue(impl)
        assertNotNull(patched)
        val instructions = patched!!.instructions.toList()
        assertEquals(Opcode.SGET_OBJECT, instructions[0].opcode)
        val ref = (instructions[0] as org.jf.dexlib2.iface.instruction.ReferenceInstruction)
            .reference as org.jf.dexlib2.iface.reference.FieldReference
        assertEquals("TRUE", ref.name)
    }

    @Test
    fun reactiveFlipLiveDataSetBoxedFlipsSgetFalseToTrue() {
        val impl = MutableMethodImplementation(3)
        impl.addInstruction(
            BuilderInstruction22c(
                Opcode.IGET_OBJECT,
                2,
                0,
                ImmutableFieldReference(
                    "Ltest/State;",
                    "isPremiumLiveData",
                    "Landroidx/lifecycle/MutableLiveData;"
                )
            )
        )
        impl.addInstruction(
            BuilderInstruction21c(
                Opcode.SGET_OBJECT,
                1,
                ImmutableFieldReference("Ljava/lang/Boolean;", "FALSE", "Ljava/lang/Boolean;")
            )
        )
        impl.addInstruction(
            BuilderInstruction35c(
                Opcode.INVOKE_VIRTUAL,
                2,
                2, 1, 0, 0, 0,
                ImmutableMethodReference(
                    "Landroidx/lifecycle/LiveData;",
                    "setValue",
                    listOf("Ljava/lang/Object;"),
                    "V"
                )
            )
        )
        impl.addInstruction(
            org.jf.dexlib2.builder.instruction.BuilderInstruction10x(Opcode.RETURN_VOID)
        )
        val method = ImmutableMethod(
            "Ltest/State;",
            "refreshPremium",
            emptyList(),
            "V",
            0,
            emptySet(),
            emptySet(),
            impl
        )

        val (strategy, _) = ApkPatcher.chooseStrategy(
            method,
            AnalysisResult.Type.FLAG_TOGGLE,
            null,
            null,
            reactiveFlip = true
        )
        assertEquals(ApkPatcher.Strategy.REACTIVE_FLIP_TRUE, strategy)

        val patched = ApkPatcher.flipReactiveTrue(impl)
        assertNotNull(patched)
        val instructions = patched!!.instructions.toList()
        assertEquals(Opcode.SGET_OBJECT, instructions[1].opcode)
        val ref = (instructions[1] as org.jf.dexlib2.iface.instruction.ReferenceInstruction)
            .reference as org.jf.dexlib2.iface.reference.FieldReference
        assertEquals("TRUE", ref.name)
    }

    @Test
    fun featureFlagStatsigCheckGateUsesKeyScopedStrategy() {
        val impl = MutableMethodImplementation(4)
        impl.addInstruction(
            BuilderInstruction21c(
                Opcode.CONST_STRING,
                1,
                ImmutableStringReference("premium_enabled")
            )
        )
        impl.addInstruction(
            BuilderInstruction35c(
                Opcode.INVOKE_VIRTUAL,
                2,
                0, 1, 0, 0, 0,
                ImmutableMethodReference(
                    "Lcom/statsig/androidsdk/Statsig;",
                    "checkGate",
                    listOf("Ljava/lang/String;"),
                    "Z"
                )
            )
        )
        impl.addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT, 2))
        impl.addInstruction(BuilderInstruction11x(Opcode.RETURN, 2))
        val method = ImmutableMethod(
            "Ltest/FeatureGate;",
            "isPremium",
            emptyList(),
            "Z",
            0,
            emptySet(),
            emptySet(),
            impl
        )

        val (strategy, _) = ApkPatcher.chooseStrategy(
            method,
            AnalysisResult.Type.BILLING_GATE,
            null,
            null,
            featureFlagKey = "premium_enabled"
        )
        assertEquals(ApkPatcher.Strategy.FEATURE_FLAG_KEY_TRUE, strategy)

        val patched = ApkPatcher.forceFeatureFlagKeyTrue(impl, "premium_enabled")
        assertNotNull(patched)
        val instructions = patched!!.instructions.toList()
        assertEquals(Opcode.CONST_16, instructions[3].opcode)
        assertEquals(1, (instructions[3] as NarrowLiteralInstruction).narrowLiteral)
    }

    private fun objectReturnMethod(
        name: String,
        returnType: String,
        params: List<org.jf.dexlib2.iface.MethodParameter> = emptyList()
    ): ImmutableMethod {
        val impl = MutableMethodImplementation(2)
        impl.addInstruction(BuilderInstruction11x(Opcode.RETURN_OBJECT, 0))
        return ImmutableMethod(
            "Ltest/State;",
            name,
            params,
            returnType,
            0,
            emptySet(),
            emptySet(),
            impl
        )
    }

    @Test
    fun suspendBooleanGetterUsesSuspendTrueConstruction() {
        val method = objectReturnMethod(
            "isPremium",
            "Ljava/lang/Object;",
            listOf(
                org.jf.dexlib2.immutable.ImmutableMethodParameter(
                    "Lkotlin/coroutines/Continuation;",
                    emptySet<org.jf.dexlib2.iface.Annotation>(),
                    null
                )
            )
        )

        val (strategy, _) = ApkPatcher.chooseStrategy(
            method,
            AnalysisResult.Type.COROUTINE_GATE,
            null,
            null
        )
        assertEquals(ApkPatcher.Strategy.SUSPEND_TRUE, strategy)

        val built = ApkPatcher.buildSuspendTrue(method)
        assertNotNull(built)
        val instructions = built!!.instructions.toList()
        assertEquals(Opcode.SGET_OBJECT, instructions[0].opcode)
        assertTrue(instructions.any { it.opcode == Opcode.INVOKE_INTERFACE })
        assertTrue(instructions.any { it.opcode == Opcode.INVOKE_STATIC })
        assertEquals(Opcode.RETURN_OBJECT, instructions.last().opcode)
    }

    @Test
    fun suspendGetterIsDetectedRegardlessOfFindingType() {
        // Analyzer precedence puts BILLING_GATE ahead of COROUTINE_GATE, so
        // a suspend billing getter must still get the suspend construction.
        val method = objectReturnMethod(
            "isPremium",
            "Ljava/lang/Object;",
            listOf(
                org.jf.dexlib2.immutable.ImmutableMethodParameter(
                    "Lkotlin/coroutines/Continuation;",
                    emptySet<org.jf.dexlib2.iface.Annotation>(),
                    null
                )
            )
        )
        val (strategy, _) = ApkPatcher.chooseStrategy(
            method,
            AnalysisResult.Type.BILLING_GATE,
            null,
            null
        )
        assertEquals(ApkPatcher.Strategy.SUSPEND_TRUE, strategy)
    }

    @Test
    fun suspendTrueCopiesContinuationIntoLowRegisterWhenWide() {
        // registerCount 20 => continuation lives in v19, outside 35c range.
        val impl = MutableMethodImplementation(20)
        impl.addInstruction(BuilderInstruction11x(Opcode.RETURN_OBJECT, 0))
        val method = ImmutableMethod(
            "Ltest/State;",
            "isPremium",
            listOf(
                org.jf.dexlib2.immutable.ImmutableMethodParameter(
                    "Lkotlin/coroutines/Continuation;",
                    emptySet<org.jf.dexlib2.iface.Annotation>(),
                    null
                )
            ),
            "Ljava/lang/Object;",
            0,
            emptySet(),
            emptySet(),
            impl
        )
        val built = ApkPatcher.buildSuspendTrue(method)
        assertNotNull(built)
        val instructions = built!!.instructions.toList()
        val move = instructions.first { it.opcode == Opcode.MOVE_OBJECT_16 }
        val invoke = instructions.first { it.opcode == Opcode.INVOKE_INTERFACE }
        val five = invoke as org.jf.dexlib2.iface.instruction.formats.Instruction35c
        assertEquals(1, five.registerC)
        assertEquals(0, five.registerD)
        assertNotNull(move)
        assertTrue(ApkPatcher.verifiedSuspendTrue(built))
    }

    @Test
    fun sharedFlowGetterUsesSharedFlowTrueConstruction() {
        val method = objectReturnMethod(
            "isPremiumShared",
            "Lkotlinx/coroutines/flow/SharedFlow;"
        )
        val (strategy, _) = ApkPatcher.chooseStrategy(
            method,
            AnalysisResult.Type.COROUTINE_GATE,
            null,
            null
        )
        assertEquals(ApkPatcher.Strategy.SHARED_FLOW_TRUE, strategy)

        val built = ApkPatcher.buildSharedFlowTrue(method)
        assertNotNull(built)
        val instructions = built!!.instructions.toList()
        assertTrue(instructions.any { it.opcode == Opcode.NEW_INSTANCE })
        assertTrue(instructions.any { it.opcode == Opcode.INVOKE_VIRTUAL })
        assertEquals(Opcode.RETURN_OBJECT, instructions.last().opcode)
    }

    @Test
    fun callerSidePurchaseStateForcesPurchased() {
        val gateSig = "Lcom/android/billingclient/api/Purchase;->getPurchaseState()I"
        val impl = MutableMethodImplementation(2)
        impl.addInstruction(
            BuilderInstruction35c(
                Opcode.INVOKE_VIRTUAL,
                1,
                0, 0, 0, 0, 0,
                ImmutableMethodReference(
                    "Lcom/android/billingclient/api/Purchase;",
                    "getPurchaseState",
                    emptyList(),
                    "I"
                )
            )
        )
        impl.addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT, 0))
        impl.addInstruction(BuilderInstruction11x(Opcode.RETURN, 0))
        val caller = ImmutableMethod(
            "Ltest/App;",
            "isPurchased",
            emptyList(),
            "I",
            0,
            emptySet(),
            emptySet(),
            impl
        )
        val (strategy, _) = ApkPatcher.chooseStrategy(
            caller,
            AnalysisResult.Type.BILLING_GATE,
            null,
            null,
            purchaseStateGate = true
        )
        assertEquals(ApkPatcher.Strategy.CALLER_SIDE_PURCHASED, strategy)

        val target = ApkPatcher.Target(
            method = caller,
            signature = "Ltest/App;->isPurchased()I",
            strategy = strategy,
            detail = "test",
            gateSignature = gateSig
        )
        val built = ApkPatcher.buildCallerSideConst(caller, target, 1)
        assertNotNull(built)
        val instructions = built!!.instructions.toList()
        assertEquals(Opcode.CONST_4, instructions[1].opcode)
        assertEquals(
            1,
            (instructions[1] as NarrowLiteralInstruction).narrowLiteral
        )
        assertTrue(ApkPatcher.verifiedCallerSideConst(built, gateSig, impl, 1))
    }

    @Test
    fun rootCheckChoosesForceFalse() {
        val impl = MutableMethodImplementation(1)
        impl.addInstruction(BuilderInstruction11n(Opcode.CONST_4, 0, 1))
        impl.addInstruction(BuilderInstruction11x(Opcode.RETURN, 0))
        val method = booleanMethod(impl)
        val (strategy, _) = ApkPatcher.chooseStrategy(
            method,
            AnalysisResult.Type.TAMPER_CHECK,
            null,
            null,
            rootCheck = true
        )
        assertEquals(ApkPatcher.Strategy.FORCE_FALSE, strategy)
    }

    @Test
    fun callerSidePatchForcesCapturedResultTrue() {
        val gateSig = "Ltest/Sdk;->isPremium()Z"
        val impl = MutableMethodImplementation(2)
        impl.addInstruction(
            BuilderInstruction35c(
                Opcode.INVOKE_STATIC,
                0,
                0, 0, 0, 0, 0,
                ImmutableMethodReference("Ltest/Sdk;", "isPremium", emptyList(), "Z")
            )
        )
        impl.addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT, 0))
        impl.addInstruction(BuilderInstruction11x(Opcode.RETURN, 0))
        val caller = ImmutableMethod(
            "Ltest/App;",
            "checkPremium",
            emptyList(),
            "Z",
            0,
            emptySet(),
            emptySet(),
            impl
        )
        assertEquals(1, ApkPatcher.callerSideSites(impl, gateSig))

        val target = ApkPatcher.Target(
            method = caller,
            signature = "Ltest/App;->checkPremium()Z",
            strategy = ApkPatcher.Strategy.CALLER_SIDE_TRUE,
            detail = "test",
            gateSignature = gateSig
        )
        val built = ApkPatcher.buildCallerSideTrue(caller, target)
        assertNotNull(built)
        val instructions = built!!.instructions.toList()
        assertEquals(Opcode.CONST_4, instructions[1].opcode)
        assertEquals(
            1,
            (instructions[1] as org.jf.dexlib2.iface.instruction.NarrowLiteralInstruction)
                .narrowLiteral
        )
        assertTrue(ApkPatcher.verifiedCallerSideTrue(built, gateSig))
    }

    @Test
    fun callerSideVerifyIgnoresInvokeWithUncapturedResult() {
        val gateSig = "Ltest/Sdk;->isPremium()Z"
        val ref = ImmutableMethodReference("Ltest/Sdk;", "isPremium", emptyList(), "Z")
        val impl = MutableMethodImplementation(2)
        // Result ignored: buildCallerSideTrue must leave this invoke alone.
        impl.addInstruction(BuilderInstruction35c(Opcode.INVOKE_STATIC, 0, 0, 0, 0, 0, 0, ref))
        impl.addInstruction(BuilderInstruction10x(Opcode.NOP))
        // Result captured: this one is forced true.
        impl.addInstruction(BuilderInstruction35c(Opcode.INVOKE_STATIC, 0, 0, 0, 0, 0, 0, ref))
        impl.addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT, 0))
        impl.addInstruction(BuilderInstruction11x(Opcode.RETURN, 0))
        val caller = ImmutableMethod(
            "Ltest/App;",
            "checkPremium",
            emptyList(),
            "Z",
            0,
            emptySet(),
            emptySet(),
            impl
        )
        val target = ApkPatcher.Target(
            method = caller,
            signature = "Ltest/App;->checkPremium()Z",
            strategy = ApkPatcher.Strategy.CALLER_SIDE_TRUE,
            detail = "test",
            gateSignature = gateSig
        )
        val built = ApkPatcher.buildCallerSideTrue(caller, target)
        assertNotNull(built)
        assertEquals(Opcode.NOP, built!!.instructions.toList()[1].opcode)
        assertEquals(
            1,
            (built.instructions.toList()[3] as NarrowLiteralInstruction).narrowLiteral
        )
        assertTrue(ApkPatcher.verifiedCallerSideTrue(built, gateSig))
        assertTrue(ApkPatcher.verifiedCallerSideTrue(built, gateSig, impl))
    }

    @Test
    fun callerSidePatchUsesConst16ForWideResultRegister() {
        val gateSig = "Ltest/Sdk;->isPremium()Z"
        val impl = MutableMethodImplementation(18)
        impl.addInstruction(
            BuilderInstruction35c(
                Opcode.INVOKE_STATIC,
                0,
                0, 0, 0, 0, 0,
                ImmutableMethodReference("Ltest/Sdk;", "isPremium", emptyList(), "Z")
            )
        )
        impl.addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT, 17))
        impl.addInstruction(BuilderInstruction11x(Opcode.RETURN, 17))
        val caller = ImmutableMethod(
            "Ltest/App;",
            "checkPremium",
            emptyList(),
            "Z",
            0,
            emptySet(),
            emptySet(),
            impl
        )
        val target = ApkPatcher.Target(
            method = caller,
            signature = "Ltest/App;->checkPremium()Z",
            strategy = ApkPatcher.Strategy.CALLER_SIDE_TRUE,
            detail = "test",
            gateSignature = gateSig
        )
        val built = ApkPatcher.buildCallerSideTrue(caller, target)
        assertNotNull(built)
        val instructions = built!!.instructions.toList()
        assertEquals(Opcode.CONST_16, instructions[1].opcode)
        assertEquals(
            17,
            (instructions[1] as org.jf.dexlib2.iface.instruction.OneRegisterInstruction).registerA
        )
        assertEquals(
            1,
            (instructions[1] as NarrowLiteralInstruction).narrowLiteral
        )
        assertTrue(ApkPatcher.verifiedCallerSideTrue(built, gateSig))
    }

    @Test
    fun callerSidePatchForcesBoxedResultTrue() {
        val gateSig = "Ltest/Sdk;->isPremium()Ljava/lang/Boolean;"
        val impl = MutableMethodImplementation(2)
        impl.addInstruction(
            BuilderInstruction35c(
                Opcode.INVOKE_STATIC,
                0,
                0, 0, 0, 0, 0,
                ImmutableMethodReference(
                    "Ltest/Sdk;", "isPremium", emptyList(), "Ljava/lang/Boolean;"
                )
            )
        )
        impl.addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0))
        impl.addInstruction(BuilderInstruction11x(Opcode.RETURN_OBJECT, 0))
        val caller = ImmutableMethod(
            "Ltest/App;",
            "checkPremium",
            emptyList(),
            "Ljava/lang/Boolean;",
            0,
            emptySet(),
            emptySet(),
            impl
        )
        val target = ApkPatcher.Target(
            method = caller,
            signature = "Ltest/App;->checkPremium()Ljava/lang/Boolean;",
            strategy = ApkPatcher.Strategy.CALLER_SIDE_TRUE,
            detail = "test",
            gateSignature = gateSig
        )
        val built = ApkPatcher.buildCallerSideTrue(caller, target)
        assertNotNull(built)
        val instructions = built!!.instructions.toList()
        assertEquals(Opcode.SGET_OBJECT, instructions[1].opcode)
        assertTrue(ApkPatcher.verifiedCallerSideTrue(built, gateSig))
    }

    @Test
    fun branchFlipSkipsPaywallBranch() {
        val impl = MutableMethodImplementation(1)
        impl.addInstruction(BuilderInstruction11n(Opcode.CONST_4, 0, 0))
        impl.addInstruction(BuilderInstruction10x(Opcode.NOP))
        impl.addInstruction(BuilderInstruction10x(Opcode.RETURN_VOID))
        impl.addInstruction(BuilderInstruction10x(Opcode.RETURN_VOID))
        val label = impl.newLabelForIndex(3)
        impl.replaceInstruction(
            1,
            org.jf.dexlib2.builder.instruction.BuilderInstruction21t(Opcode.IF_EQZ, 0, label)
        )
        val method = ImmutableMethod(
            "Ltest/App;", "maybeShowPaywall", emptyList(), "V",
            0, emptySet(), emptySet(), impl
        )
        val target = ApkPatcher.Target(
            method = method,
            signature = "Ltest/App;->maybeShowPaywall()V",
            strategy = ApkPatcher.Strategy.BRANCH_FLIP,
            detail = "test",
            stringValue = "SKIP",
            targetIndex = 1
        )
        val built = ApkPatcher.buildBranchFlip(method, target)
        assertNotNull(built)
        assertEquals(Opcode.NOP, built!!.instructions.toList()[1].opcode)
        assertTrue(ApkPatcher.verifiedBranchFlip(built, target))
    }

    @Test
    fun branchFlipTakesFeatureBranch() {
        val impl = MutableMethodImplementation(1)
        impl.addInstruction(BuilderInstruction11n(Opcode.CONST_4, 0, 0))
        impl.addInstruction(BuilderInstruction10x(Opcode.NOP))
        impl.addInstruction(BuilderInstruction10x(Opcode.RETURN_VOID))
        impl.addInstruction(BuilderInstruction10x(Opcode.RETURN_VOID))
        val label = impl.newLabelForIndex(3)
        impl.replaceInstruction(
            1,
            org.jf.dexlib2.builder.instruction.BuilderInstruction21t(Opcode.IF_EQZ, 0, label)
        )
        val method = ImmutableMethod(
            "Ltest/App;", "maybeShowPaywall", emptyList(), "V",
            0, emptySet(), emptySet(), impl
        )
        val target = ApkPatcher.Target(
            method = method,
            signature = "Ltest/App;->maybeShowPaywall()V",
            strategy = ApkPatcher.Strategy.BRANCH_FLIP,
            detail = "test",
            stringValue = "TAKE",
            targetIndex = 1
        )
        val built = ApkPatcher.buildBranchFlip(method, target)
        assertNotNull(built)
        assertEquals(Opcode.GOTO_16, built!!.instructions.toList()[1].opcode)
        assertTrue(ApkPatcher.verifiedBranchFlip(built, target))

        val (strategy, _) = ApkPatcher.chooseStrategy(
            method, AnalysisResult.Type.PREMIUM_CHECK, null, null,
            branchFlip = true, branchIndex = 1, branchTakeTarget = true
        )
        assertEquals(ApkPatcher.Strategy.BRANCH_FLIP, strategy)
    }

    @Test
    fun fallbackChainsAreReturnTypeAware() {
        assertEquals(
            listOf(ApkPatcher.Strategy.RETURN_OVERRIDE, ApkPatcher.Strategy.CONST_FLIP),
            ApkPatcher.fallbackChain(ApkPatcher.Strategy.EARLY_TRUE, "Z")
        )
        assertEquals(
            listOf(ApkPatcher.Strategy.BOXED_TRUE, ApkPatcher.Strategy.RETURN_OVERRIDE),
            ApkPatcher.fallbackChain(ApkPatcher.Strategy.SETTER_FORCE_TRUE, "Ljava/lang/Boolean;")
        )
        assertEquals(
            listOf(ApkPatcher.Strategy.FIELD_TRUE),
            ApkPatcher.fallbackChain(ApkPatcher.Strategy.BRANCH_FLIP, "V")
        )
        assertEquals(
            listOf(ApkPatcher.Strategy.STATEFLOW_TRUE),
            ApkPatcher.fallbackChain(
                ApkPatcher.Strategy.REACTIVE_FLIP_TRUE,
                "Lkotlinx/coroutines/flow/StateFlow;"
            )
        )
        assertTrue(
            ApkPatcher.fallbackChain(ApkPatcher.Strategy.LIVEDATA_TRUE, "Landroidx/lifecycle/LiveData;")
                .isEmpty()
        )
    }

    @Test
    fun flowGetterUsesFlowTrueConstruction() {
        val method = objectReturnMethod(
            "isPremiumFlow",
            "Lkotlinx/coroutines/flow/Flow;"
        )

        val (strategy, _) = ApkPatcher.chooseStrategy(
            method,
            AnalysisResult.Type.COROUTINE_GATE,
            null,
            null
        )
        assertEquals(ApkPatcher.Strategy.FLOW_TRUE, strategy)

        val built = ApkPatcher.buildFlowTrue(method)
        assertNotNull(built)
        val instructions = built!!.instructions.toList()
        assertTrue(instructions.any { it.opcode == Opcode.NEW_ARRAY })
        assertTrue(instructions.any { it.opcode == Opcode.INVOKE_STATIC })
        assertEquals(Opcode.RETURN_OBJECT, instructions.last().opcode)
        // Operand regression: the NEW_ARRAY length register must last hold
        // const 1 while the APUT_OBJECT index register holds const 0
        // (index 1 into a length-1 array crashed patched apps at runtime).
        val constValues = HashMap<Int, Int>()
        var sawSizedArray = false
        var sawZeroIndexAput = false
        for (ins in instructions) {
            when (ins.opcode) {
                Opcode.CONST_4, Opcode.CONST_16 ->
                    (ins as? NarrowLiteralInstruction)?.let { lit ->
                        val reg =
                            (ins as? org.jf.dexlib2.iface.instruction.OneRegisterInstruction)?.registerA
                        if (reg != null) constValues[reg] = lit.narrowLiteral
                    }
                Opcode.NEW_ARRAY ->
                    (ins as? TwoRegisterInstruction)?.let {
                        if (constValues[it.registerB] == 1) sawSizedArray = true
                    }
                Opcode.APUT_OBJECT ->
                    (ins as? ThreeRegisterInstruction)?.let {
                        if (constValues[it.registerC] == 0) sawZeroIndexAput = true
                    }
                else -> {}
            }
        }
        assertTrue(sawSizedArray)
        assertTrue(sawZeroIndexAput)
    }

    @Test
    fun stateFlowGetterUsesStateFlowTrueConstruction() {
        val method = objectReturnMethod(
            "isPremiumState",
            "Lkotlinx/coroutines/flow/StateFlow;"
        )

        val (strategy, _) = ApkPatcher.chooseStrategy(
            method,
            AnalysisResult.Type.COROUTINE_GATE,
            null,
            null
        )
        assertEquals(ApkPatcher.Strategy.STATEFLOW_TRUE, strategy)

        val built = ApkPatcher.buildStateFlowTrue(method)
        assertNotNull(built)
        val instructions = built!!.instructions.toList()
        assertTrue(instructions.any { it.opcode == Opcode.NEW_INSTANCE })
        assertTrue(instructions.any { it.opcode == Opcode.INVOKE_DIRECT })
        assertEquals(Opcode.RETURN_OBJECT, instructions.last().opcode)
    }

    @Test
    fun liveDataGetterUsesLiveDataTrueConstruction() {
        val method = objectReturnMethod(
            "getPremiumLiveData",
            "Landroidx/lifecycle/LiveData;"
        )

        val (strategy, _) = ApkPatcher.chooseStrategy(
            method,
            AnalysisResult.Type.PREMIUM_CHECK,
            null,
            null
        )
        assertEquals(ApkPatcher.Strategy.LIVEDATA_TRUE, strategy)

        val built = ApkPatcher.buildLiveDataTrue(method)
        assertNotNull(built)
        val instructions = built!!.instructions.toList()
        assertTrue(instructions.any { it.opcode == Opcode.NEW_INSTANCE })
        assertTrue(instructions.any { it.opcode == Opcode.INVOKE_DIRECT })
        assertEquals(Opcode.RETURN_OBJECT, instructions.last().opcode)
    }

    @Test
    fun promotedFilterGuardsWithInstanceOfNotCheckCast() {
        val method = ImmutableMethod(
            "Ltest/Feed;",
            "setArticles",
            emptyList(),
            "V",
            0,
            emptySet(),
            emptySet(),
            MutableMethodImplementation(8)
        )
        val target = ApkPatcher.Target(
            method = method,
            signature = "Ltest/Feed;->setArticles(Ljava/util/ArrayList;)V",
            strategy = ApkPatcher.Strategy.FILTER_PROMOTED_LIST,
            detail = "test",
            filterField = ImmutableFieldReference(
                "Ltest/Feed;",
                "articles",
                "Ljava/util/ArrayList;"
            ),
            filterElementClass = "Ltest/Article;",
            filterGetterName = "getPromoted"
        )

        val patched = ApkPatcher.buildFilteredListSetter(method, target)
        assertNotNull(patched)
        val instructions = patched!!.instructions.toList()
        assertEquals(23, instructions.size)
        assertEquals(false, instructions.any { it.opcode == Opcode.CHECK_CAST })
        assertEquals(true, instructions.any { it.opcode == Opcode.INSTANCE_OF })
    }

    @Test
    fun patchedOutputNameKeepsInputStem() {
        assertEquals(
            "_2c254d19-patched-42.apks",
            ApkPatcher.patchedOutputName("_2c254d19", 42L, "apks")
        )
        assertEquals(
            "MyApp-patched-42.apk",
            ApkPatcher.patchedOutputName("MyApp", 42L, "apk")
        )
        assertEquals(
            "patched-42.apk",
            ApkPatcher.patchedOutputName(null, 42L, "apk")
        )
        assertEquals(
            "patched-42.apk",
            ApkPatcher.patchedOutputName("  ", 42L, "apk")
        )
        assertEquals(
            "my-app-file-patched-42.apk",
            ApkPatcher.patchedOutputName("my app/file", 42L, "apk")
        )
    }

    @Test
    fun apksArchivePreservesOriginalSplitNames() {
        val dir = java.nio.file.Files.createTempDirectory("apks-names").toFile()
        try {
            val base = java.io.File(dir, "whatever-base.apk").apply { writeBytes(byteArrayOf(1)) }
            val split = java.io.File(dir, "split_config.arm64_v8a.apk").apply { writeBytes(byteArrayOf(2)) }
            val splitDup = java.io.File(dir, "other.apk").apply { writeBytes(byteArrayOf(3)) }
            val archive = java.io.File(dir, "out.apks")
            ApkPatcher.writeApksArchive(
                archive,
                listOf(base, split, splitDup),
                listOf("base.apk", "split_config.arm64_v8a.apk", "split_config.arm64_v8a.apk")
            )
            val names = java.util.zip.ZipFile(archive).use { zip ->
                zip.entries().toList().map { it.name }
            }
            assertEquals(
                listOf("base.apk", "split_config.arm64_v8a.apk", "split_config.arm64_v8a_1.apk"),
                names
            )
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun jsonDefaultFlipOnlyTouchesOptBooleanAndOptInt() {
        val impl = MutableMethodImplementation(4)
        impl.addInstruction(
            BuilderInstruction21c(
                Opcode.CONST_STRING,
                1,
                ImmutableStringReference("is_premium")
            )
        )
        impl.addInstruction(BuilderInstruction11n(Opcode.CONST_4, 2, 0))
        impl.addInstruction(
            BuilderInstruction35c(
                Opcode.INVOKE_VIRTUAL,
                3,
                0, 1, 2, 0, 0,
                ImmutableMethodReference(
                    "Lorg/json/JSONObject;",
                    "optFloat",
                    listOf("Ljava/lang/String;", "F"),
                    "F"
                )
            )
        )
        impl.addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT, 3))
        impl.addInstruction(BuilderInstruction11n(Opcode.CONST_4, 2, 0))
        impl.addInstruction(
            BuilderInstruction35c(
                Opcode.INVOKE_VIRTUAL,
                3,
                0, 1, 2, 0, 0,
                ImmutableMethodReference(
                    "Lorg/json/JSONObject;",
                    "optBoolean",
                    listOf("Ljava/lang/String;", "Z"),
                    "Z"
                )
            )
        )
        impl.addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT, 3))

        val patched = ApkPatcher.flipJsonDefaultTrue(impl, "is_premium")
        assertNotNull(patched)
        val instructions = patched!!.instructions.toList()
        // optFloat's 0 default is left alone; only optBoolean's default flips.
        assertEquals(0, (instructions[1] as NarrowLiteralInstruction).narrowLiteral)
        assertEquals(1, (instructions[4] as NarrowLiteralInstruction).narrowLiteral)
    }

    @Test
    fun reactiveFlipAtomicBooleanSetFlipsConstFalseToTrue() {
        val impl = MutableMethodImplementation(3)
        impl.addInstruction(
            BuilderInstruction22c(
                Opcode.IGET_OBJECT,
                2,
                0,
                ImmutableFieldReference(
                    "Ltest/State;",
                    "isPremiumFlag",
                    "Ljava/util/concurrent/atomic/AtomicBoolean;"
                )
            )
        )
        impl.addInstruction(BuilderInstruction11n(Opcode.CONST_4, 1, 0))
        impl.addInstruction(
            BuilderInstruction35c(
                Opcode.INVOKE_VIRTUAL,
                2,
                2, 1, 0, 0, 0,
                ImmutableMethodReference(
                    "Ljava/util/concurrent/atomic/AtomicBoolean;",
                    "set",
                    listOf("Z"),
                    "V"
                )
            )
        )
        impl.addInstruction(
            org.jf.dexlib2.builder.instruction.BuilderInstruction10x(Opcode.RETURN_VOID)
        )
        val method = ImmutableMethod(
            "Ltest/State;",
            "refreshPremium",
            emptyList(),
            "V",
            0,
            emptySet(),
            emptySet(),
            impl
        )

        val (strategy, _) = ApkPatcher.chooseStrategy(
            method,
            AnalysisResult.Type.FLAG_TOGGLE,
            null,
            null,
            reactiveFlip = true
        )
        assertEquals(ApkPatcher.Strategy.REACTIVE_FLIP_TRUE, strategy)

        val patched = ApkPatcher.flipReactiveTrue(impl)
        assertNotNull(patched)
        val instructions = patched!!.instructions.toList()
        assertEquals(1, (instructions[1] as NarrowLiteralInstruction).narrowLiteral)
    }

    @Test
    fun prefWrapperGateDetectsPremiumPrefKey() {
        // Wrapper shape: isAppPurchased(ctx) -> loadSavedPreferencesBoolean(ctx, "APP_PURCHASED_STATUS")
        fun implFor(key: String): List<org.jf.dexlib2.iface.instruction.Instruction> {
            val impl = MutableMethodImplementation(3)
            impl.addInstruction(
                BuilderInstruction21c(
                    Opcode.CONST_STRING,
                    0,
                    ImmutableStringReference(key)
                )
            )
            impl.addInstruction(
                BuilderInstruction35c(
                    Opcode.INVOKE_STATIC,
                    2,
                    1, 0, 0, 0, 0,
                    ImmutableMethodReference(
                        "Lcom/example/controls/SharedPrefrencesMethods;",
                        "loadSavedPreferencesBoolean",
                        listOf("Landroid/content/Context;", "Ljava/lang/String;"),
                        "Z"
                    )
                )
            )
            impl.addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT, 1))
            impl.addInstruction(BuilderInstruction11x(Opcode.RETURN, 1))
            return impl.instructions.toList()
        }

        assertEquals(
            "APP_PURCHASED_STATUS",
            ApkAnalyzer.detectPrefWrapperGate(implFor("APP_PURCHASED_STATUS"))
        )
        assertEquals(
            "APP_PURCHASED_ONCE",
            ApkAnalyzer.detectPrefWrapperGate(implFor("APP_PURCHASED_ONCE"))
        )
        // UMP consent state is not an entitlement: never a premium pref gate.
        assertNull(ApkAnalyzer.detectPrefWrapperGate(implFor("ump_can_request_ads")))
        assertNull(ApkAnalyzer.detectPrefWrapperGate(implFor("isNightModeEnabled")))
    }

    @Test
    fun enumSpoofNeverAppliesToErasedObjectGetters() {
        // Regression: Metro Factory.invoke(): Object was sealed-tier
        // spoofed to return a PremiumFeaturesProvider singleton, breaking DI
        // casts in ProjectApp.onCreate. Erased-Object getters must skip enum
        // spoofing entirely (they fall through to not-auto-patchable).
        val impl = MutableMethodImplementation(1).apply {
            addInstruction(BuilderInstruction11x(Opcode.RETURN_OBJECT, 0))
        }
        val method = ImmutableMethod(
            "Ltest/Factory;",
            "invoke",
            emptyList(),
            "Ljava/lang/Object;",
            0,
            emptySet(),
            emptySet(),
            impl
        )

        val (strategy, _) = ApkPatcher.chooseStrategy(
            method,
            AnalysisResult.Type.BILLING_GATE,
            null,
            "Premium"
        )
        assertEquals(ApkPatcher.Strategy.SKIP, strategy)
    }

    @Test
    fun enumParamPremiumOverwritesTierParameterAtEntry() {
        // WallsPy shape: static limits factory a(Lva/O;)Lva/P; switching on
        // ordinal. Forcing the param to the PREMIUM constant (field L) at
        // entry must win over RETURN_ENUM_VALUE (which would return the
        // constant itself and break caller casts).
        val impl = MutableMethodImplementation(3).apply {
            addInstruction(BuilderInstruction11x(Opcode.RETURN_OBJECT, 2))
        }
        val method = ImmutableMethod(
            "Lva/Q;",
            "a",
            listOf(
                org.jf.dexlib2.immutable.ImmutableMethodParameter(
                    "Lva/O;",
                    emptySet<org.jf.dexlib2.iface.Annotation>(),
                    null
                )
            ),
            "Lva/P;",
            0x8,
            emptySet(),
            emptySet(),
            impl
        )

        val (strategy, _) = ApkPatcher.chooseStrategy(
            method,
            AnalysisResult.Type.BILLING_GATE,
            null,
            "L",
            enumDeclaringClass = "Lva/O;",
            enumFieldName = "L"
        )
        assertEquals(ApkPatcher.Strategy.ENUM_PARAM_PREMIUM, strategy)

        val target = ApkPatcher.Target(
            method = method,
            signature = "Lva/Q;->a(Lva/O;)Lva/P;",
            strategy = ApkPatcher.Strategy.ENUM_PARAM_PREMIUM,
            detail = "test",
            fieldName = "L",
            enumDeclaringClass = "Lva/O;",
            enumFieldName = "L"
        )
        val built = ApkPatcher.buildEnumParamPremium(method, target)
        assertNotNull(built)
        val first = built!!.instructions.first()
        assertEquals(Opcode.SGET_OBJECT, first.opcode)
        val one = first as org.jf.dexlib2.iface.instruction.OneRegisterInstruction
        assertEquals(2, one.registerA)
    }

    @Test
    fun patchReportJsonEscapesStringsAndKeepsSections() {
        val report = ApkPatcher.PatchReport(
            applied = listOf("com.example.\"Gate\"() -> true"),
            skipped = listOf("a\\b"),
            verification = listOf("classes.dex ok"),
            output = "/tmp/out.apk",
            appLabel = "My \"App\"",
            packageName = "com.example.app",
            engine = "ANDROID",
            createdAt = 42L
        )

        val json = report.toJson()
        assertTrue(json.startsWith("{"))
        assertTrue(json.endsWith("}"))
        assertTrue(json.contains("\"appLabel\":\"My \\\"App\\\"\""))
        assertTrue(json.contains("\"packageName\":\"com.example.app\""))
        assertTrue(json.contains("\"createdAt\":42"))
        assertTrue(json.contains("\"applied\":[\"com.example.\\\"Gate\\\"() -> true\"]"))
        assertTrue(json.contains("\"skipped\":[\"a\\\\b\"]"))
        assertTrue(json.contains("\"verification\":[\"classes.dex ok\"]"))
    }

    @Test
    fun zip64SupportedNear4Gib() {
        // Sparse file: length only, no disk payload. The repacker is
        // Zip64-capable now, so no hard size gate fires.
        val path = java.nio.file.Files.createTempFile("huge-apk", ".apk")
        try {
            java.io.RandomAccessFile(path.toFile(), "rw").use {
                it.setLength(0xFFFFFFFFL - 64L * 1024 * 1024)
            }
            assertNull(ApkPatcher.zip64LimitWarning(path.toFile()))
        } finally {
            java.nio.file.Files.deleteIfExists(path)
        }
    }

    @Test
    fun zip64SupportedOver65535Entries() {
        val apk = java.io.File.createTempFile("many-entries", ".apk")
        try {
            java.util.zip.ZipOutputStream(apk.outputStream()).use { zip ->
                repeat(65536) { i ->
                    zip.putNextEntry(java.util.zip.ZipEntry("e$i"))
                    zip.closeEntry()
                }
            }
            assertNull(ApkPatcher.zip64LimitWarning(apk))
        } finally {
            apk.delete()
        }
    }

    @Test
    fun zip64WarningAbsentForOrdinaryApk() {
        val apk = java.io.File.createTempFile("small-apk", ".apk")
        try {
            java.util.zip.ZipOutputStream(apk.outputStream()).use { zip ->
                zip.putNextEntry(java.util.zip.ZipEntry("classes.dex"))
                zip.write(byteArrayOf(1, 2, 3))
                zip.closeEntry()
            }
            assertNull(ApkPatcher.zip64LimitWarning(apk))
        } finally {
            apk.delete()
        }
    }

    // ---------------------------------------------------------------------
    // Billing/paywall SDK coverage: Stripe wrapper + Moshi DTO defaults
    // ---------------------------------------------------------------------

    private fun poolDexBytes(classes: List<ImmutableClassDef>): ByteArray {
        val tmp = File.createTempFile("billing-fixture", ".dex")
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

    private fun writeScanApk(dir: File, entries: Map<String, ByteArray>): File {
        val apk = File(dir, "base.apk")
        ZipOutputStream(apk.outputStream()).use { zip ->
            entries.forEach { (path, bytes) ->
                zip.putNextEntry(ZipEntry(path))
                zip.write(bytes)
                zip.closeEntry()
            }
        }
        return apk
    }

    private fun scanFindings(apk: File): List<AnalysisResult> {
        val out = ArrayList<AnalysisResult>()
        runBlocking { ApkAnalyzer.scan(apk) { out.add(it) } }
        return out
    }

    @Test
    fun stripeWrapperIsBillingGateWithSdkName() {
        val dir = Files.createTempDirectory("stripe-scan").toFile()
        try {
            val gate = ImmutableClassDef(
                "Ltest/app/StripeGate;", 0x1, "Ljava/lang/Object;", emptyList(), null,
                emptySet(), emptyList(),
                listOf(
                    ImmutableMethod(
                        "Ltest/app/StripeGate;", "isPremium", emptyList(), "Z", 0x1,
                        emptySet(), emptySet(),
                        MutableMethodImplementation(3).apply {
                            addInstruction(BuilderInstruction11n(Opcode.CONST_4, 0, 0))
                            addInstruction(
                                BuilderInstruction35c(
                                    Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0,
                                    ImmutableMethodReference(
                                        "Lcom/stripe/android/PaymentSheet;", "<init>",
                                        listOf("Lcom/stripe/android/PaymentSheet\$CustomerConfig;"),
                                        "V"
                                    )
                                )
                            )
                            addInstruction(BuilderInstruction11n(Opcode.CONST_4, 0, 0))
                            addInstruction(BuilderInstruction11x(Opcode.RETURN, 0))
                        }
                    )
                )
            )
            val apk = writeScanApk(
                dir,
                mapOf(
                    "classes.dex" to poolDexBytes(listOf(gate)),
                    "AndroidManifest.xml" to byteArrayOf(0)
                )
            )
            val finding = scanFindings(apk)
                .firstOrNull { it.methodSignature.contains("StripeGate") }
            assertNotNull("Stripe wrapper finding missing", finding)
            assertEquals(AnalysisResult.Type.BILLING_GATE, finding!!.type)
            assertEquals("Stripe", finding.sdkName)
            assertTrue(finding.patchable)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun moshiDtoConstructorDefaultFlipsToFieldTrue() {
        val dir = Files.createTempDirectory("dto-scan").toFile()
        try {
            val ctor = ImmutableMethod(
                "Ltest/app/EntitlementDto;", "<init>", emptyList(), "V", 0x1,
                emptySet(), emptySet(),
                MutableMethodImplementation(2).apply {
                    addInstruction(
                        BuilderInstruction35c(
                            Opcode.INVOKE_DIRECT, 1, 0, 0, 0, 0, 0,
                            ImmutableMethodReference(
                                "Ljava/lang/Object;", "<init>", emptyList(), "V"
                            )
                        )
                    )
                    addInstruction(BuilderInstruction11n(Opcode.CONST_4, 1, 0))
                    addInstruction(
                        BuilderInstruction22c(
                            Opcode.IPUT_BOOLEAN, 1, 0,
                            ImmutableFieldReference(
                                "Ltest/app/EntitlementDto;", "isPremium", "Z"
                            )
                        )
                    )
                    addInstruction(BuilderInstruction10x(Opcode.RETURN_VOID))
                }
            )
            val dto = ImmutableClassDef(
                "Ltest/app/EntitlementDto;", 0x1, "Ljava/lang/Object;", emptyList(), null,
                setOf(ImmutableAnnotation(1, "Lcom/squareup/moshi/JsonClass;", emptyList())),
                listOf(
                    ImmutableField(
                        "Ltest/app/EntitlementDto;", "isPremium", "Z", 0x1,
                        null, emptySet(), emptySet()
                    )
                ),
                listOf(ctor)
            )
            val apk = writeScanApk(
                dir,
                mapOf(
                    "classes.dex" to poolDexBytes(listOf(dto)),
                    "AndroidManifest.xml" to byteArrayOf(0)
                )
            )
            val finding = scanFindings(apk).firstOrNull {
                it.methodSignature.contains("EntitlementDto") && it.method.contains("<init>")
            }
            assertNotNull("DTO constructor finding missing", finding)
            assertEquals(AnalysisResult.Type.FLAG_TOGGLE, finding!!.type)
            assertEquals("Moshi DTO", finding.sdkName)
            assertTrue(finding.patchable)

            val (strategy, _) = ApkPatcher.chooseStrategy(
                ctor, AnalysisResult.Type.FLAG_TOGGLE
            )
            assertEquals(ApkPatcher.Strategy.FIELD_TRUE, strategy)
        } finally {
            dir.deleteRecursively()
        }
    }

}

package com.apkpatcher.analyzer

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PairIpDisablerTest {

    @Test
    fun patchesModernPairIpLicenseClientEntryPoints() {
        val client = "Lcom/pairip/licensecheck/LicenseClient;"
        assertEquals(
            "neutralize",
            PairIpDisabler.strategyFor(client, "checkLicense", "V")
        )
        assertEquals(
            "neutralize",
            PairIpDisabler.strategyFor(client, "checkLicenseV2", "V")
        )
        assertEquals(
            "neutralize",
            PairIpDisabler.strategyFor(client, "initializeLicenseCheck", "V")
        )
        assertEquals(
            "force_true",
            PairIpDisabler.strategyFor(client, "performLocalInstallerCheck", "Z")
        )
        assertEquals(
            "neutralize",
            PairIpDisabler.strategyFor(client, "connectToLicensingService", "V")
        )
        assertEquals(
            "neutralize",
            PairIpDisabler.strategyFor(client, "handleError", "V")
        )
        assertEquals(
            "neutralize",
            PairIpDisabler.strategyFor(client, "startPaywallActivity", "V")
        )
        assertEquals(
            "neutralize",
            PairIpDisabler.strategyFor(
                "Lcom/pairip/licensecheck/LicenseClient\$1;",
                "run",
                "V"
            )
        )
    }

    @Test
    fun patchesModernPairIpStartupAndInitProvider() {
        assertEquals(
            "neutralize",
            PairIpDisabler.strategyFor(
                "Lcom/pairip/StartupLauncher;",
                "launch",
                "V"
            )
        )
        assertEquals(
            "force_true",
            PairIpDisabler.strategyFor(
                "Lcom/pairip/InitContextProvider;",
                "onCreate",
                "Z"
            )
        )
    }

    @Test
    fun patchesContentProviderAndPaywallActivity() {
        val provider = "Lcom/pairip/licensecheck/LicenseContentProvider;"
        assertEquals(
            "force_true",
            PairIpDisabler.strategyFor(provider, "onCreate", "Z")
        )
        val activity = "Lcom/pairip/licensecheck/LicenseActivity;"
        assertEquals(
            "finish_activity",
            PairIpDisabler.strategyFor(activity, "onStart", "V")
        )
        assertEquals(
            "neutralize",
            PairIpDisabler.strategyFor(activity, "showErrorDialog", "V")
        )
        assertEquals(
            "neutralize",
            PairIpDisabler.strategyFor(activity, "showPaywallAndCloseApp", "V")
        )
        assertEquals(
            "neutralize",
            PairIpDisabler.strategyFor(activity, "closeApp", "V")
        )
        assertEquals(
            "neutralize",
            PairIpDisabler.strategyFor(activity, "exitApp", "V")
        )
    }

    @Test
    fun patchesResponseValidationAndSignatureChecks() {
        assertEquals(
            "neutralize",
            PairIpDisabler.strategyFor(
                "Lcom/pairip/licensecheck/LicenseResponseHelper;",
                "validateResponse",
                "V"
            )
        )
        assertEquals(
            "neutralize",
            PairIpDisabler.strategyFor(
                "Lcom/pairip/licensecheck3/LicenseClientV3;",
                "processResponse",
                "V"
            )
        )
        assertEquals(
            "force_true",
            PairIpDisabler.strategyFor(
                "Lcom/pairip/SignatureCheck;",
                "verifySignatureMatches",
                "Z"
            )
        )
        assertEquals(
            "neutralize",
            PairIpDisabler.strategyFor(
                "Lcom/pairip/SignatureCheck;",
                "verifyIntegrity",
                "V"
            )
        )
        assertEquals(
            "neutralize",
            PairIpDisabler.strategyFor(
                "Lcom/pairip/SignatureCheck;",
                "initAndVerify",
                "V"
            )
        )
    }

    @Test
    fun ignoresAppOwnedAndUnrelatedMethods() {
        assertNull(
            PairIpDisabler.strategyFor(
                "Lcom/example/app/MainActivity;",
                "initializeLicenseCheck",
                "V"
            )
        )
        assertNull(
            PairIpDisabler.strategyFor(
                "Lcom/pairip/licensecheck/LicenseClient;",
                "someOtherMethod",
                "V"
            )
        )
        assertNull(
            PairIpDisabler.strategyFor(
                "Lcom/pairip/licensecheck/LicenseClient;",
                "getPackageName",
                "Ljava/lang/String;"
            )
        )
    }

    @Test
    fun advisoryExplainsVmEncryptionKeyImportVariant() {
        val advisory = PairIpDisabler.advisory(keyImportGate = true)
        assertFalse(advisory.patchable)
        assertTrue(advisory.location.contains("vmencryption"))
        assertTrue(advisory.description.contains("com.pairip.vmencryption"))
        assertTrue(advisory.description.contains("AES-GCM"))
        assertTrue(advisory.description.contains("Play/Keystore"))
        assertTrue(advisory.description.contains("left untouched"))
        assertFalse(advisory.description.contains("no plain-dex"))
        assertTrue(advisory.patchHint.contains("startup components and manifest stay intact"))
        val steps = advisory.steps.joinToString("\n")
        assertTrue(steps.contains("StartupLauncher.launch"))
        assertTrue(steps.contains("Do not neutralise"))
        assertTrue(steps.contains("KeyImportAppComponentFactory"))
        assertTrue(advisory.evidence.any { it.contains("startup components withheld") })
    }

    @Test
    fun advisoryForNativeOnlyPairIpPointsAtNativeFinding() {
        val advisory = PairIpDisabler.advisory(keyImportGate = false)
        assertFalse(advisory.patchable)
        assertEquals("com.pairip.* (classes.dex)", advisory.location)
        assertTrue(advisory.description.contains("no patchable plain-dex"))
        assertTrue(advisory.description.contains("PAIRIP NATIVE"))
        assertTrue(advisory.patchHint.contains("PAIRIP NATIVE"))
        assertFalse(advisory.description.contains("vmencryption"))
        assertTrue(advisory.steps.any { it.contains("libpairipcore.so") })
    }
}

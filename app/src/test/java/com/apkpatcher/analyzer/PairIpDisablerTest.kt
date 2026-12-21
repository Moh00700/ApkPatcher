package com.apkpatcher.analyzer

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class PairIpDisablerTest {

    @Test
    fun patchesModernPairIpLicenseClientEntryPoints() {
        val client = "Lcom/pairip/licensecheck/LicenseClient;"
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
    }

    @Test
    fun ignoresLicenseActivityAndAppOwnedClasses() {
        assertNull(
            PairIpDisabler.strategyFor(
                "Lcom/pairip/licensecheck/LicenseActivity;",
                "handleError",
                "V"
            )
        )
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
    }
}

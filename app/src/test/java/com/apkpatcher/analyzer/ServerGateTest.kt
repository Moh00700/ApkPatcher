package com.apkpatcher.analyzer

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ServerGateTest {

    private fun classify(
        network: Boolean = true,
        pref: Boolean = false,
        setter: Boolean = false,
        json: Boolean = false,
        prefRead: Boolean = false,
        reactive: Boolean = false,
        writtenField: Boolean = false
    ) = ApkAnalyzer.isLikelyServerEnforced(
        hasNetworkCall = network,
        prefTouch = pref,
        setterForce = setter,
        jsonDefaultFlip = json,
        prefReadDefaultFlip = prefRead,
        reactiveFlip = reactive,
        hasWrittenField = writtenField
    )

    @Test
    fun networkOnlyValueIsServerEnforced() {
        assertTrue(classify())
    }

    @Test
    fun localSourcesAreNotServerEnforced() {
        assertFalse(classify(network = false))
        assertFalse(classify(pref = true))
        assertFalse(classify(setter = true))
        assertFalse(classify(json = true))
        assertFalse(classify(prefRead = true))
        assertFalse(classify(reactive = true))
        assertFalse(classify(writtenField = true))
    }
}

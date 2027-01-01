package com.apkpatcher.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class BackgroundEffectTest {

    @Test
    fun seasonalPicksWinterSnow() {
        assertEquals(BackgroundEffect.SNOW, seasonalEffectFor(month = 11, dayOfMonth = 10))
        assertEquals(BackgroundEffect.SNOW, seasonalEffectFor(month = 0, dayOfMonth = 15))
        assertEquals(BackgroundEffect.SNOW, seasonalEffectFor(month = 1, dayOfMonth = 3))
    }

    @Test
    fun seasonalPicksHolidayFireworks() {
        assertEquals(BackgroundEffect.FIREWORKS, seasonalEffectFor(month = 11, dayOfMonth = 25))
        assertEquals(BackgroundEffect.FIREWORKS, seasonalEffectFor(month = 0, dayOfMonth = 1))
        assertEquals(BackgroundEffect.FIREWORKS, seasonalEffectFor(month = 6, dayOfMonth = 4))
    }

    @Test
    fun seasonalPicksValentineHearts() {
        assertEquals(BackgroundEffect.HEARTS, seasonalEffectFor(month = 1, dayOfMonth = 14))
        assertEquals(BackgroundEffect.SNOW, seasonalEffectFor(month = 1, dayOfMonth = 15))
    }

    @Test
    fun seasonalPicksSpringSummerAutumn() {
        assertEquals(BackgroundEffect.SAKURA, seasonalEffectFor(month = 3, dayOfMonth = 5))
        assertEquals(BackgroundEffect.RAIN, seasonalEffectFor(month = 5, dayOfMonth = 12))
        assertEquals(BackgroundEffect.BUBBLES, seasonalEffectFor(month = 7, dayOfMonth = 20))
        assertEquals(BackgroundEffect.LEAVES, seasonalEffectFor(month = 9, dayOfMonth = 31))
        assertEquals(BackgroundEffect.EMBERS, seasonalEffectFor(month = 10, dayOfMonth = 8))
    }

    @Test
    fun resolvedPassesConcreteEffectsThrough() {
        assertEquals(
            BackgroundEffect.RAIN,
            resolvedBackgroundEffect(BackgroundEffect.RAIN, month = 0, dayOfMonth = 1)
        )
        assertEquals(
            BackgroundEffect.SNOW,
            resolvedBackgroundEffect(BackgroundEffect.SEASONAL, month = 0, dayOfMonth = 15)
        )
    }

    @Test
    fun effectLabelsArePresentAndUnique() {
        val labels = BackgroundEffect.entries.map { it.label }
        assertEquals(19, labels.size)
        assertTrue(labels.all { it.isNotBlank() })
        assertEquals(labels.size, labels.toSet().size)
    }

    @Test
    fun newDevToolPresetsAreSelectable() {
        assertTrue(BackgroundEffect.CONSTELLATION in BackgroundEffect.entries)
        assertTrue(BackgroundEffect.CIRCUIT in BackgroundEffect.entries)
        assertTrue(BackgroundEffect.AURORA in BackgroundEffect.entries)
        assertTrue(BackgroundEffect.RIPPLE in BackgroundEffect.entries)
        assertTrue(BackgroundEffect.RIPPLE.usesGlow())
        assertTrue(BackgroundEffect.CONSTELLATION.usesGlow())
        assertTrue(BackgroundEffect.AURORA.usesGlow())
    }
}

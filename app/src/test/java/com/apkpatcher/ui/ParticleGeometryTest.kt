package com.apkpatcher.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Regression guard for the sprite baking/drawing scale pair: the baked
 * bitmap must map back to the shape's unit-space extent, not its pixel size
 * (the old bug drew every 64 px bitmap 64x too large).
 */
class ParticleGeometryTest {

    @Test
    fun bakeAndDrawScalesCancelForEverySpriteRadius() {
        for (radius in listOf(CONFETTI_RADIUS, SHAPE_RADIUS, HEART_RADIUS)) {
            assertEquals(1f, spriteBakeScale(radius) * spriteLocalScale(radius), 1e-5f)
            assertEquals(SPRITE_PX.toFloat(), spriteBakeScale(radius) * 2f * radius, 1e-4f)
        }
    }

    @Test
    fun localSpriteSizeMatchesUnitShapeExtent() {
        // Confetti spans [-0.5, 0.5] => 1 local unit at draw scale.
        assertEquals(1f, spriteLocalScale(CONFETTI_RADIUS) * SPRITE_PX, 1e-5f)
        // Petals/leaves/feathers span [-1, 1] => 2 local units.
        assertEquals(2f, spriteLocalScale(SHAPE_RADIUS) * SPRITE_PX, 1e-5f)
        assertTrue(2f * HEART_RADIUS > 2f)
    }

    @Test
    fun glowSliderOnlyShownForEffectsThatUseIt() {
        val glowEffects = setOf(
            BackgroundEffect.FIREFLIES,
            BackgroundEffect.EMBERS,
            BackgroundEffect.TWINKLE,
            BackgroundEffect.SHOOTING_STARS,
            BackgroundEffect.FIREWORKS,
            BackgroundEffect.CONSTELLATION,
            BackgroundEffect.AURORA,
            BackgroundEffect.RIPPLE
        )
        BackgroundEffect.entries.forEach { effect ->
            assertEquals(effect.name, effect in glowEffects, effect.usesGlow())
        }
        assertFalse(BackgroundEffect.CONFETTI.usesGlow())
    }
}

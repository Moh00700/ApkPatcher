package com.apkpatcher.ui

import androidx.annotation.StringRes
import com.apkpatcher.R

/**
 * Ambient background particle effects drawn behind the app screens.
 *
 * One effect is active at a time; [SEASONAL] resolves to a concrete effect
 * by date via [seasonalEffectFor].
 */
enum class BackgroundEffect(val label: String, @param:StringRes val labelRes: Int) {
    CONFETTI("Confetti", R.string.effect_confetti),
    SNOW("Snowfall", R.string.effect_snow),
    RAIN("Rain", R.string.effect_rain),
    SAKURA("Sakura petals", R.string.effect_sakura),
    LEAVES("Autumn leaves", R.string.effect_leaves),
    FIREFLIES("Fireflies", R.string.effect_fireflies),
    BUBBLES("Bubbles", R.string.effect_bubbles),
    EMBERS("Embers", R.string.effect_embers),
    TWINKLE("Twinkling stars", R.string.effect_twinkle),
    HEARTS("Hearts", R.string.effect_hearts),
    BOKEH("Bokeh orbs", R.string.effect_bokeh),
    SHOOTING_STARS("Shooting stars", R.string.effect_shooting_stars),
    FIREWORKS("Fireworks", R.string.effect_fireworks),
    FEATHERS("Feathers", R.string.effect_feathers),
    CONSTELLATION("Constellation network", R.string.effect_constellation),
    CIRCUIT("Circuit pulse", R.string.effect_circuit),
    AURORA("Aurora mesh", R.string.effect_aurora),
    RIPPLE("Ripples", R.string.effect_ripple),
    SEASONAL("Seasonal auto", R.string.effect_seasonal)
}

/** How the ambient canvas reacts to touches on the root surface. */
enum class AmbientTouchMode(val label: String, @param:StringRes val labelRes: Int) {
    /** Draw glowing tethers from nearby nodes to the finger. */
    GRAB("Grab", R.string.touch_mode_grab),
    /** Smoothly push particles radially away while touched. */
    REPULSE("Repulse", R.string.touch_mode_repulse),
    /** Stronger outward shove on touch plus a tap burst. */
    PUSH("Push", R.string.touch_mode_push),
    /** Nodes near the finger grow and brighten (tsParticles bubble). */
    BUBBLE("Bubble", R.string.touch_mode_bubble),
    /** Nodes within reach drift toward the finger (tsParticles attract). */
    ATTRACT("Attract", R.string.touch_mode_attract),
    /** Nodes near the finger slow down (tsParticles slow). */
    SLOW("Slow", R.string.touch_mode_slow)
}

/**
 * Seasonal pick for a date. [month] is 0-based like `Calendar.MONTH`
 * (0 = January … 11 = December).
 */
fun seasonalEffectFor(month: Int, dayOfMonth: Int): BackgroundEffect = when {
    (month == 11 && dayOfMonth >= 24) || (month == 0 && dayOfMonth == 1) ->
        BackgroundEffect.FIREWORKS
    month == 1 && dayOfMonth in 10..14 -> BackgroundEffect.HEARTS
    month == 11 || month == 0 || month == 1 -> BackgroundEffect.SNOW
    month in 2..4 -> BackgroundEffect.SAKURA
    month == 5 -> BackgroundEffect.RAIN
    month == 6 -> BackgroundEffect.FIREWORKS
    month == 7 -> BackgroundEffect.BUBBLES
    month == 8 || month == 9 -> BackgroundEffect.LEAVES
    else -> BackgroundEffect.EMBERS
}

/** Resolves [BackgroundEffect.SEASONAL] to its concrete effect; others pass through. */
fun resolvedBackgroundEffect(
    effect: BackgroundEffect,
    month: Int,
    dayOfMonth: Int
): BackgroundEffect =
    if (effect == BackgroundEffect.SEASONAL) seasonalEffectFor(month, dayOfMonth) else effect

/** True when an effect's rendering actually applies the glow slider. */
fun BackgroundEffect.usesGlow(): Boolean = when (this) {
    BackgroundEffect.FIREFLIES, BackgroundEffect.EMBERS, BackgroundEffect.TWINKLE,
    BackgroundEffect.SHOOTING_STARS, BackgroundEffect.FIREWORKS,
    BackgroundEffect.CONSTELLATION, BackgroundEffect.AURORA, BackgroundEffect.RIPPLE -> true
    else -> false
}

/** Battery state snapshot used by the battery-aware particle policy. */
data class BatterySnapshot(
    val levelPercent: Int,
    val charging: Boolean,
    val powerSave: Boolean
)

/**
 * How aggressively ambient particles may render under battery pressure:
 * [densityScale] thins the particle count, [glowScale] dims the soft
 * glow falloff, and [enabled] false pauses the effect entirely.
 */
data class ParticleBatteryPolicy(
    val densityScale: Float,
    val glowScale: Float,
    val enabled: Boolean
) {
    companion object {
        val FULL = ParticleBatteryPolicy(1f, 1f, true)
    }
}

/**
 * Battery-aware particle policy. With [batteryAware] off the effect is
 * always full. Otherwise: power-save mode pauses particles, charging
 * always runs full, and on battery the density/glow taper down as the
 * level falls (≤35% reduced, ≤20% sparse without glow, ≤10% minimal).
 */
fun particleBatteryPolicy(snapshot: BatterySnapshot, batteryAware: Boolean): ParticleBatteryPolicy {
    if (!batteryAware) return ParticleBatteryPolicy.FULL
    if (snapshot.powerSave) return ParticleBatteryPolicy(0f, 0f, enabled = false)
    if (snapshot.charging) return ParticleBatteryPolicy.FULL
    return when {
        snapshot.levelPercent <= 10 -> ParticleBatteryPolicy(0.15f, 0f, enabled = true)
        snapshot.levelPercent <= 20 -> ParticleBatteryPolicy(0.4f, 0.5f, enabled = true)
        snapshot.levelPercent <= 35 -> ParticleBatteryPolicy(0.7f, 0.75f, enabled = true)
        else -> ParticleBatteryPolicy.FULL
    }
}

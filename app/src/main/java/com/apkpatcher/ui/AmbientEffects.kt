package com.apkpatcher.ui

/**
 * Ambient background particle effects drawn behind the app screens.
 *
 * One effect is active at a time; [SEASONAL] resolves to a concrete effect
 * by date via [seasonalEffectFor].
 */
enum class BackgroundEffect(val label: String) {
    CONFETTI("Confetti"),
    SNOW("Snowfall"),
    RAIN("Rain"),
    SAKURA("Sakura petals"),
    LEAVES("Autumn leaves"),
    FIREFLIES("Fireflies"),
    BUBBLES("Bubbles"),
    EMBERS("Embers & sparks"),
    TWINKLE("Twinkling stars"),
    HEARTS("Hearts"),
    BOKEH("Bokeh orbs"),
    SHOOTING_STARS("Shooting stars"),
    FIREWORKS("Fireworks"),
    FEATHERS("Feathers"),
    SEASONAL("Seasonal auto")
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

package com.apkpatcher.ui

import androidx.compose.ui.graphics.Color
import com.apkpatcher.analyzer.AnalysisResult

/**
 * Sort order for the findings list.
 */
internal enum class SortMode { CONFIDENCE, NAME, TYPE }

internal fun SortMode.next(): SortMode = when (this) {
    SortMode.CONFIDENCE -> SortMode.NAME
    SortMode.NAME -> SortMode.TYPE
    SortMode.TYPE -> SortMode.CONFIDENCE
}

internal fun SortMode.label(): String = when (this) {
    SortMode.CONFIDENCE -> "confidence"
    SortMode.NAME -> "name"
    SortMode.TYPE -> "type"
}

/**
 * Quick filter chip applied to the findings list.
 */
internal enum class QuickFilter { ALL, PATCHABLE, MANUAL, HIGH, ROOT }

/** Confidence at or above this value counts as high confidence. */
internal const val HIGH_CONFIDENCE = 80

internal fun QuickFilter.label(): String = when (this) {
    QuickFilter.ALL -> "ALL"
    QuickFilter.PATCHABLE -> "PATCHABLE"
    QuickFilter.MANUAL -> "MANUAL"
    QuickFilter.HIGH -> "HIGH 80%+"
    QuickFilter.ROOT -> "ROOT"
}

/**
 * A named bundle of finding types the user can select/patch with a single tap.
 */
internal data class PatchGroup(
    val label: String,
    val color: Color,
    val types: Set<AnalysisResult.Type>
)

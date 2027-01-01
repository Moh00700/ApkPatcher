package com.apkpatcher.ui

import androidx.compose.animation.animateColorAsState
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import com.apkpatcher.R
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

internal enum class BottomTab { START, SCAN, PATCH, HISTORY, SETTINGS }

@Composable
internal fun BottomNav(
    selected: BottomTab,
    onStart: () -> Unit,
    onScanTab: () -> Unit,
    onPatch: () -> Unit,
    onHistory: () -> Unit,
    onSettings: () -> Unit,
    patchCount: Int = 0,
    onHeightChanged: ((Int) -> Unit)? = null
) {
    val scheme = MaterialTheme.colorScheme
    // Floating frosted-glass pill bar: 28dp corners, layered as
    // (1) a vertical gradient scrim that fades the scrolling page into
    // the bar, (2) a translucent pill surface so particles/gradient
    // show through softly, and (3) a top highlight sheen + hairline
    // border. The system navigation-bar inset is applied here (the
    // Scaffold excludes the bottom inset, see ScannerScreen), and the
    // whole bar reports its measured height (scrim + pill + insets)
    // so callers reserve exactly that much, never a fixed guess.
    val barShape = RoundedCornerShape(AppRadii.Dialog)
    val density = LocalDensity.current
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .onGloballyPositioned { coords ->
                onHeightChanged?.invoke(with(density) { coords.size.height.toDp().value.toInt() })
            }
            .navigationBarsPadding()
            .padding(start = 16.dp, end = 16.dp, bottom = 12.dp)
    ) {
        // Layer 1: gradient scrim behind/above the pill. Taller than
        // the pill, so its transparent head fades content scrolling
        // underneath instead of a hard edge.
        Box(
            modifier = Modifier
                .align(Alignment.BottomCenter)
                .fillMaxWidth()
                .height(80.dp)
                .background(
                    Brush.verticalGradient(
                        colors = listOf(
                            Color.Transparent,
                            scheme.surfaceVariant.copy(alpha = 0.35f),
                            scheme.surfaceVariant.copy(alpha = 0.62f)
                        )
                    )
                )
        )
        // Layers 2+3: translucent pill with an inner top highlight.
        Box(
            modifier = Modifier
                .align(Alignment.BottomCenter)
                .fillMaxWidth()
                .clip(barShape)
        ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .background(scheme.surfaceVariant.copy(alpha = 0.78f))
                .border(1.dp, scheme.outline.copy(alpha = 0.65f), barShape)
                .padding(horizontal = 6.dp, vertical = 7.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            BottomNavItem(
                modifier = Modifier.weight(1f),
                tab = BottomTab.START,
                selectedTab = selected,
                label = stringResource(R.string.nav_start),
                onClick = onStart
            ) { color -> Icon(painterResource(R.drawable.ic_nav_start), contentDescription = null, tint = color, modifier = Modifier.size(24.dp)) }
            BottomNavItem(
                modifier = Modifier.weight(1f),
                tab = BottomTab.SCAN,
                selectedTab = selected,
                label = stringResource(R.string.nav_scan),
                onClick = onScanTab
            ) { color -> Icon(painterResource(R.drawable.ic_nav_find), contentDescription = null, tint = color, modifier = Modifier.size(24.dp)) }
            BottomNavItem(
                modifier = Modifier.weight(1f),
                tab = BottomTab.PATCH,
                selectedTab = selected,
                label = stringResource(R.string.nav_patch),
                badgeCount = patchCount,
                onClick = onPatch
            ) { color -> Icon(painterResource(R.drawable.ic_nav_patch), contentDescription = null, tint = color, modifier = Modifier.size(24.dp)) }
            BottomNavItem(
                modifier = Modifier.weight(1f),
                tab = BottomTab.HISTORY,
                selectedTab = selected,
                label = stringResource(R.string.nav_history),
                onClick = onHistory
            ) { color -> Icon(painterResource(R.drawable.ic_nav_history), contentDescription = null, tint = color, modifier = Modifier.size(24.dp)) }
            BottomNavItem(
                modifier = Modifier.weight(1f),
                tab = BottomTab.SETTINGS,
                selectedTab = selected,
                label = stringResource(R.string.nav_settings),
                onClick = onSettings
            ) { color -> Icon(painterResource(R.drawable.ic_nav_settings), contentDescription = null, tint = color, modifier = Modifier.size(24.dp)) }
        }
        // Layer 3 sheen: does not take part in layout measurement of
        // the pill beyond matching its bounds, and never intercepts
        // touches (no clickable), so tab taps pass to the items below.
        Box(
            modifier = Modifier
                .matchParentSize()
                .background(
                    Brush.verticalGradient(
                        colors = listOf(
                            Color.White.copy(alpha = 0.10f),
                            Color.Transparent
                        )
                    )
                )
        )
        }
    }
}

@Composable
private fun BottomNavItem(
    modifier: Modifier = Modifier,
    tab: BottomTab,
    selectedTab: BottomTab,
    label: String,
    badgeCount: Int = 0,
    onClick: () -> Unit,
    icon: @Composable (Color) -> Unit
) {
    val scheme = MaterialTheme.colorScheme
    val selected = tab == selectedTab
    val haptics = LocalHapticFeedback.current
    val interactionSource = remember { MutableInteractionSource() }
    val pillColor by animateColorAsState(
        if (selected) lerp(scheme.surfaceVariant, scheme.primary, 0.3f) else Color.Transparent,
        animationSpec = rememberAppEffectsSpring(),
        label = "navPill"
    )
    val iconColor by animateColorAsState(
        if (selected) scheme.primary else scheme.onSurfaceVariant,
        animationSpec = rememberAppEffectsSpring(),
        label = "navIcon"
    )
    // Resolve resources outside the non-composable semantics lambda.
    val badgeText = if (badgeCount > 99) {
        stringResource(R.string.nav_badge_overflow)
    } else {
        badgeCount.toString()
    }
    val a11yDescription = if (badgeCount > 0) {
        stringResource(R.string.nav_badge_selected, label, badgeCount)
    } else {
        label
    }
    Column(
        modifier = modifier
            .clip(RoundedCornerShape(50.dp))
            .background(pillColor)
            // Expressive press state replaces the suppressed ripple:
            // the pill springs down slightly while pressed.
            .expressivePress(interactionSource)
            // No ripple indication: the default ripple flashed as an
            // unclipped square over the pill on tap.
            .semantics(mergeDescendants = true) {
                contentDescription = a11yDescription
            }
            .selectable(
                selected = selected,
                interactionSource = interactionSource,
                indication = null,
                role = Role.Tab
            ) {
                haptics.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                onClick()
            }
            .padding(horizontal = 6.dp, vertical = 7.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Box(contentAlignment = Alignment.Center) {
            icon(iconColor)
            if (badgeCount > 0) {
                Box(
                    modifier = Modifier
                        .align(Alignment.TopEnd)
                        .clip(RoundedCornerShape(50.dp))
                        .background(scheme.error)
                        .padding(horizontal = 4.dp, vertical = 1.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        badgeText,
                        color = scheme.onError,
                        fontWeight = FontWeight.Medium,
                        fontSize = 10.sp,
                        maxLines = 1
                    )
                }
            }
        }
        Spacer(Modifier.height(3.dp))
        Text(
            label,
            color = if (selected) scheme.onSurface else scheme.onSurfaceVariant.copy(alpha = 0.85f),
            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
            fontSize = 11.sp
        )
    }
}

/** Expanded-width counterpart of [BottomNav]: same tabs/icons/badge, rail layout. */
@Composable
internal fun SideNavRail(
    selected: BottomTab,
    onStart: () -> Unit,
    onScanTab: () -> Unit,
    onPatch: () -> Unit,
    onHistory: () -> Unit,
    onSettings: () -> Unit,
    modifier: Modifier = Modifier,
    patchCount: Int = 0
) {
    val scheme = MaterialTheme.colorScheme
    NavigationRail(
        modifier = modifier,
        containerColor = scheme.surfaceVariant
    ) {
        // The upper items live in a scrollable sub-column bounded by the
        // weighted outer column: on short landscape windows (~360dp tall,
        // width >= 600dp so the rail shows) the rail items can overflow
        // the height, and a non-scrollable rail clips Settings off-screen.
        Column(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
                .verticalScroll(rememberScrollState()),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            SideNavRailItem(BottomTab.START, selected, stringResource(R.string.nav_start), onStart) { color ->
                Icon(painterResource(R.drawable.ic_nav_start), contentDescription = null, tint = color, modifier = Modifier.size(24.dp))
            }
            SideNavRailItem(BottomTab.SCAN, selected, stringResource(R.string.nav_scan), onScanTab) { color ->
                Icon(painterResource(R.drawable.ic_nav_find), contentDescription = null, tint = color, modifier = Modifier.size(24.dp))
            }
            SideNavRailItem(BottomTab.PATCH, selected, stringResource(R.string.nav_patch), onPatch, patchCount) { color ->
                Icon(painterResource(R.drawable.ic_nav_patch), contentDescription = null, tint = color, modifier = Modifier.size(24.dp))
            }
            SideNavRailItem(BottomTab.HISTORY, selected, stringResource(R.string.nav_history), onHistory) { color ->
                Icon(painterResource(R.drawable.ic_nav_history), contentDescription = null, tint = color, modifier = Modifier.size(24.dp))
            }
        }
        SideNavRailItem(BottomTab.SETTINGS, selected, stringResource(R.string.nav_settings), onSettings) { color ->
            Icon(painterResource(R.drawable.ic_nav_settings), contentDescription = null, tint = color, modifier = Modifier.size(24.dp))
        }
    }
}

@Composable
private fun SideNavRailItem(
    tab: BottomTab,
    selectedTab: BottomTab,
    label: String,
    onClick: () -> Unit,
    badgeCount: Int = 0,
    icon: @Composable (Color) -> Unit
) {
    val scheme = MaterialTheme.colorScheme
    val selected = tab == selectedTab
    val haptics = LocalHapticFeedback.current
    val iconColor by animateColorAsState(
        if (selected) scheme.primary else scheme.onSurfaceVariant,
        animationSpec = rememberAppEffectsSpring(),
        label = "railIcon"
    )
    val badgeText = if (badgeCount > 99) {
        stringResource(R.string.nav_badge_overflow)
    } else {
        badgeCount.toString()
    }
    val a11yDescription = stringResource(R.string.nav_badge_selected, label, badgeCount)
    val railModifier = if (badgeCount > 0) {
        Modifier.semantics(mergeDescendants = true) {
            contentDescription = a11yDescription
        }
    } else {
        Modifier
    }
    NavigationRailItem(
        modifier = railModifier,
        selected = selected,
        onClick = {
            haptics.performHapticFeedback(HapticFeedbackType.TextHandleMove)
            onClick()
        },
        icon = {
            Box(contentAlignment = Alignment.Center) {
                icon(iconColor)
                if (badgeCount > 0) {
                    Box(
                        modifier = Modifier
                            .align(Alignment.TopEnd)
                            .clip(RoundedCornerShape(50.dp))
                            .background(scheme.error)
                            .padding(horizontal = 4.dp, vertical = 1.dp)
                    ) {
                        Text(
                            badgeText,
                            color = scheme.onError,
                            fontWeight = FontWeight.Medium,
                            fontSize = 10.sp,
                            maxLines = 1
                        )
                    }
                }
            }
        },
        label = {
            Text(
                label,
                fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                fontSize = 11.sp
            )
        }
    )
}

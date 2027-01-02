package com.apkpatcher.ui

import androidx.compose.animation.animateColorAsState
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.apkpatcher.R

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
    val density = LocalDensity.current
    val shape = RoundedCornerShape(22.dp)

    Box(
        modifier = Modifier
            .fillMaxWidth()
            .onGloballyPositioned { coordinates ->
                onHeightChanged?.invoke(
                    with(density) {
                        coordinates.size.height.toDp().value.toInt()
                    }
                )
            }
            .navigationBarsPadding()
            .padding(horizontal = 12.dp, vertical = 8.dp),
        contentAlignment = Alignment.Center
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clip(shape)
                .background(scheme.surface.copy(alpha = 0.97f))
                .border(
                    width = 1.dp,
                    color = scheme.outlineVariant.copy(alpha = 0.8f),
                    shape = shape
                )
                .padding(horizontal = 5.dp, vertical = 5.dp),
            horizontalArrangement = Arrangement.spacedBy(3.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            BottomNavItem(
                modifier = Modifier.weight(1f),
                tab = BottomTab.START,
                selectedTab = selected,
                label = stringResource(R.string.nav_start),
                onClick = onStart
            ) { color ->
                Icon(
                    painterResource(R.drawable.ic_nav_start),
                    contentDescription = null,
                    tint = color,
                    modifier = Modifier.size(22.dp)
                )
            }

            BottomNavItem(
                modifier = Modifier.weight(1f),
                tab = BottomTab.SCAN,
                selectedTab = selected,
                label = stringResource(R.string.nav_scan),
                onClick = onScanTab
            ) { color ->
                Icon(
                    painterResource(R.drawable.ic_nav_find),
                    contentDescription = null,
                    tint = color,
                    modifier = Modifier.size(22.dp)
                )
            }

            BottomNavItem(
                modifier = Modifier.weight(1f),
                tab = BottomTab.PATCH,
                selectedTab = selected,
                label = stringResource(R.string.nav_patch),
                badgeCount = patchCount,
                onClick = onPatch
            ) { color ->
                Icon(
                    painterResource(R.drawable.ic_nav_patch),
                    contentDescription = null,
                    tint = color,
                    modifier = Modifier.size(22.dp)
                )
            }

            BottomNavItem(
                modifier = Modifier.weight(1f),
                tab = BottomTab.HISTORY,
                selectedTab = selected,
                label = stringResource(R.string.nav_history),
                onClick = onHistory
            ) { color ->
                Icon(
                    painterResource(R.drawable.ic_nav_history),
                    contentDescription = null,
                    tint = color,
                    modifier = Modifier.size(22.dp)
                )
            }

            BottomNavItem(
                modifier = Modifier.weight(1f),
                tab = BottomTab.SETTINGS,
                selectedTab = selected,
                label = stringResource(R.string.nav_settings),
                onClick = onSettings
            ) { color ->
                Icon(
                    painterResource(R.drawable.ic_nav_settings),
                    contentDescription = null,
                    tint = color,
                    modifier = Modifier.size(22.dp)
                )
            }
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
    val interaction = remember { MutableInteractionSource() }

    val background by animateColorAsState(
        targetValue = if (selected) {
            scheme.primaryContainer
        } else {
            Color.Transparent
        },
        animationSpec = rememberAppEffectsSpring(),
        label = "bottomNavBackground"
    )

    val iconColor by animateColorAsState(
        targetValue = if (selected) {
            scheme.onPrimaryContainer
        } else {
            scheme.onSurfaceVariant
        },
        animationSpec = rememberAppEffectsSpring(),
        label = "bottomNavIcon"
    )

    val badgeText = if (badgeCount > 99) {
        stringResource(R.string.nav_badge_overflow)
    } else {
        badgeCount.toString()
    }

    val description = if (badgeCount > 0) {
        stringResource(R.string.nav_badge_selected, label, badgeCount)
    } else {
        label
    }

    Column(
        modifier = modifier
            .heightIn(min = 56.dp)
            .clip(RoundedCornerShape(16.dp))
            .background(background)
            .expressivePress(interaction)
            .semantics(mergeDescendants = true) {
                contentDescription = description
            }
            .selectable(
                selected = selected,
                interactionSource = interaction,
                indication = null,
                role = Role.Tab
            ) {
                haptics.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                onClick()
            }
            .padding(horizontal = 2.dp, vertical = 6.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center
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
                        text = badgeText,
                        color = scheme.onError,
                        fontWeight = FontWeight.Bold,
                        fontSize = 9.sp,
                        maxLines = 1
                    )
                }
            }
        }

        Spacer(Modifier.height(3.dp))

        Text(
            text = label,
            color = if (selected) {
                scheme.onPrimaryContainer
            } else {
                scheme.onSurfaceVariant
            },
            fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
            fontSize = 10.sp,
            maxLines = 1
        )
    }
}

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

    Column(
        modifier = modifier
            .width(88.dp)
            .fillMaxHeight()
            .background(scheme.surface)
            .border(
                width = 1.dp,
                color = scheme.outlineVariant.copy(alpha = 0.55f)
            )
            .padding(horizontal = 6.dp, vertical = 12.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Column(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
                .verticalScroll(rememberScrollState()),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(5.dp)
        ) {
            RailNavItem(
                BottomTab.START, selected,
                stringResource(R.string.nav_start), onStart
            ) { color ->
                Icon(
                    painterResource(R.drawable.ic_nav_start),
                    contentDescription = null,
                    tint = color,
                    modifier = Modifier.size(23.dp)
                )
            }

            RailNavItem(
                BottomTab.SCAN, selected,
                stringResource(R.string.nav_scan), onScanTab
            ) { color ->
                Icon(
                    painterResource(R.drawable.ic_nav_find),
                    contentDescription = null,
                    tint = color,
                    modifier = Modifier.size(23.dp)
                )
            }

            RailNavItem(
                BottomTab.PATCH, selected,
                stringResource(R.string.nav_patch), onPatch, patchCount
            ) { color ->
                Icon(
                    painterResource(R.drawable.ic_nav_patch),
                    contentDescription = null,
                    tint = color,
                    modifier = Modifier.size(23.dp)
                )
            }

            RailNavItem(
                BottomTab.HISTORY, selected,
                stringResource(R.string.nav_history), onHistory
            ) { color ->
                Icon(
                    painterResource(R.drawable.ic_nav_history),
                    contentDescription = null,
                    tint = color,
                    modifier = Modifier.size(23.dp)
                )
            }
        }

        Spacer(Modifier.height(8.dp))

        RailNavItem(
            BottomTab.SETTINGS, selected,
            stringResource(R.string.nav_settings), onSettings
        ) { color ->
            Icon(
                painterResource(R.drawable.ic_nav_settings),
                contentDescription = null,
                tint = color,
                modifier = Modifier.size(23.dp)
            )
        }
    }
}

@Composable
private fun RailNavItem(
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
    val interaction = remember { MutableInteractionSource() }

    val background by animateColorAsState(
        targetValue = if (selected) scheme.primaryContainer else Color.Transparent,
        animationSpec = rememberAppEffectsSpring(),
        label = "railNavBackground"
    )

    val iconColor by animateColorAsState(
        targetValue = if (selected) scheme.onPrimaryContainer else scheme.onSurfaceVariant,
        animationSpec = rememberAppEffectsSpring(),
        label = "railNavIcon"
    )

    val description = if (badgeCount > 0) {
        stringResource(R.string.nav_badge_selected, label, badgeCount)
    } else {
        label
    }

    val badgeText = if (badgeCount > 99) {
        stringResource(R.string.nav_badge_overflow)
    } else {
        badgeCount.toString()
    }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 64.dp)
            .clip(RoundedCornerShape(16.dp))
            .background(background)
            .expressivePress(interaction)
            .semantics(mergeDescendants = true) {
                contentDescription = description
            }
            .selectable(
                selected = selected,
                interactionSource = interaction,
                indication = null,
                role = Role.Tab
            ) {
                haptics.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                onClick()
            }
            .padding(vertical = 7.dp, horizontal = 2.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center
    ) {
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
                        fontSize = 9.sp,
                        fontWeight = FontWeight.Bold,
                        maxLines = 1
                    )
                }
            }
        }

        Spacer(Modifier.height(4.dp))

        Text(
            text = label,
            color = if (selected) scheme.onPrimaryContainer else scheme.onSurfaceVariant,
            fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
            fontSize = 10.sp,
            maxLines = 1
        )
    }
}

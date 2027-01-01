package com.apkpatcher.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedCard
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import com.apkpatcher.R
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties

private data class CapabilityRowData(
    val engine: String,
    val auto: String,
    val manual: String
)

private val CAPABILITY_MATRIX = listOf(
    CapabilityRowData(
        "Native Android (dex)",
        "Boolean gates, flags, fields, storage reads/writes (SharedPreferences, DataStore, MMKV, Hawk, Paper, SQLite), flows, Compose state (incl. mutableStateOf), SDK gates (Play Billing, RevenueCat, Adapty, Superwall, Qonversion, Unity/Amazon/Huawei/Samsung IAP) at app-owned call sites, with windowed evidence, deobfuscated strings and a visible score breakdown; per-package learning pre-checks gates you applied before",
        "Native .so gates, encrypted assets, hard string encryption, control-flow-flattened SDK internals with no app-owned callers, server-enforced entitlements"
    ),
    CapabilityRowData(
        "React Native",
        "Plain JS gates + walker-verified Hermes flips (single, multi-site, getter replacement)",
        "Native modules and SDK code with no JS-side gate"
    ),
    CapabilityRowData(
        "Cordova / Ionic / Capacitor",
        "Plain JS gates in assets/www",
        "Native plugins, encrypted payloads and remote config"
    ),
    CapabilityRowData(
        "Lua (LÖVE / Cocos2d-x / Solar2D)",
        "Plain .lua boolean gates (isPremium, has_pro, …) rewritten in place",
        "Compiled .luac bytecode, XXTEA-encrypted Cocos packs and server receipts"
    ),
    CapabilityRowData(
        "Unity",
        "Mono: simple boolean gates in plain app DLLs (Assembly-CSharp.dll)",
        "IL2CPP libil2cpp.so, encrypted global-metadata.dat, server entitlement bypass"
    ),
    CapabilityRowData(
        "Flutter",
        "—",
        "Dart AOT code in lib/…/libapp.so via blutter and ARM64/ARM32 edits"
    ),
    CapabilityRowData(
        "Xamarin / .NET",
        "Plain app DLL boolean gate methods",
        "Complex methods, obfuscation, native AOT and SDK assemblies"
    ),
    CapabilityRowData(
        "Godot",
        "—",
        "PCK assets, GDScript recovery and native modules"
    ),
    CapabilityRowData(
        "Unreal",
        "—",
        "Pak/uasset/Blueprint edits, libUE4.so/libUnreal.so and pak signing"
    ),
    CapabilityRowData(
        "Every engine",
        "Rename app label · change package ID · repack + sign + install",
        "Server-enforced entitlements; no fake purchases or guaranteed tamper bypass"
    )
)

@Composable
fun CapabilityMatrixDialog(onDismiss: () -> Unit) {
    val scheme = MaterialTheme.colorScheme
    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        OutlinedCard(
            modifier = Modifier.fillMaxWidth(0.92f).fillMaxHeight(0.86f),
            shape = RoundedCornerShape(24.dp),
            border = BorderStroke(1.dp, scheme.outlineVariant),
            colors = CardDefaults.outlinedCardColors(containerColor = scheme.surfaceContainerHigh)
        ) {
            Column(Modifier.fillMaxWidth().padding(16.dp)) {
                Text(
                    stringResource(R.string.matrix_title),
                    color = scheme.onSurface,
                    fontWeight = FontWeight.Bold,
                    fontSize = 15.sp,
                    letterSpacing = 0.5.sp
                )
                Spacer(Modifier.height(6.dp))
                Text(
                    stringResource(R.string.matrix_subtitle),
                    color = scheme.onSurfaceVariant,
                    fontSize = 12.sp,
                    lineHeight = 17.sp
                )
                Spacer(Modifier.height(10.dp))
                Column(
                    Modifier
                        .weight(1f)
                        .fillMaxWidth()
                        .verticalScroll(rememberScrollState())
                ) {
                    CapabilityMatrixCard()
                }
                Spacer(Modifier.height(10.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.End,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    TextButton(onClick = onDismiss) {
                        Text(stringResource(R.string.close), color = scheme.primary, fontWeight = FontWeight.Normal)
                    }
                }
            }
        }
    }
}

@Composable
fun CapabilityMatrixCard() {
    val scheme = MaterialTheme.colorScheme
    OutlinedCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        border = BorderStroke(1.dp, scheme.outlineVariant),
        colors = CardDefaults.outlinedCardColors(containerColor = scheme.surface)
    ) {
        Column(Modifier.fillMaxWidth().padding(vertical = 6.dp)) {
            Column(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp)) {
                Text(
                    stringResource(R.string.matrix_engine),
                    color = scheme.onSurfaceVariant,
                    fontWeight = FontWeight.Normal,
                    fontSize = 10.5.sp,
                    letterSpacing = 0.8.sp
                )
                Spacer(Modifier.height(6.dp))
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        stringResource(R.string.matrix_autopatchable),
                        color = greenColor(),
                        fontWeight = FontWeight.Normal,
                        fontSize = 10.5.sp,
                        letterSpacing = 0.8.sp,
                        modifier = Modifier.weight(1f)
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(
                        stringResource(R.string.matrix_manual_only),
                        color = orangeColor(),
                        fontWeight = FontWeight.Normal,
                        fontSize = 10.5.sp,
                        letterSpacing = 0.8.sp,
                        modifier = Modifier.weight(1f)
                    )
                }
            }
            CapabilityDivider()
            CAPABILITY_MATRIX.forEachIndexed { index, row ->
                Column(
                    Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 10.dp)
                ) {
                    Text(
                        row.engine,
                        color = scheme.onSurface,
                        fontWeight = FontWeight.Normal,
                        fontSize = 12.5.sp
                    )
                    Spacer(Modifier.height(4.dp))
                    Row(Modifier.fillMaxWidth()) {
                        Text(
                            row.auto,
                            color = if (row.auto == "—") scheme.onSurfaceVariant else scheme.onSurface,
                            fontSize = 11.5.sp,
                            lineHeight = 16.sp,
                            modifier = Modifier.weight(1f)
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(
                            row.manual,
                            color = scheme.onSurfaceVariant,
                            fontSize = 11.5.sp,
                            lineHeight = 16.sp,
                            modifier = Modifier.weight(1f)
                        )
                    }
                }
                if (index != CAPABILITY_MATRIX.lastIndex) CapabilityDivider()
            }
        }
    }
}

@Composable
internal fun CapabilityDivider() {
    Box(
        Modifier
            .fillMaxWidth()
            .padding(horizontal = 18.dp)
            .height(1.dp)
            .background(MaterialTheme.colorScheme.outline.copy(alpha = 0.45f))
    )
}

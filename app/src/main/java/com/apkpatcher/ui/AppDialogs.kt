package com.apkpatcher.ui
import com.apkpatcher.ui.theme.JetBrainsMonoFontFamily

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.platform.LocalContext
import com.apkpatcher.R
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Checkbox
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp


@Composable
fun ScanDiffDialog(title: String, diff: HistoryDiff, onDismiss: () -> Unit) {
    val scheme = MaterialTheme.colorScheme
    AlertDialog(
        onDismissRequest = onDismiss,
        shape = RoundedCornerShape(24.dp),
        title = { Text(stringResource(R.string.diff_title_named, title)) },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = 420.dp)
                    .verticalScroll(rememberScrollState())
            ) {
                Text(
                    stringResource(R.string.diff_counts, diff.added.size, diff.removed.size, diff.changed.size),
                    color = scheme.onSurface,
                    fontWeight = FontWeight.Normal,
                    fontSize = 12.5.sp
                )
                Spacer(Modifier.height(10.dp))
                DiffSection("Added", greenColor(), diff.added.map { it.location })
                DiffSection("Removed", redColor(), diff.removed.map { it.location })
                DiffSection(
                    "Changed",
                    goldColor(),
                    diff.changed.map { (old, new) ->
                        "${new.location}: ${old.confidence}%/${old.type} → ${new.confidence}%/${new.type}"
                    }
                )
                if (diff.added.isEmpty() && diff.removed.isEmpty() && diff.changed.isEmpty()) {
                    Text(
                        stringResource(R.string.diff_no_differences),
                        color = scheme.onSurfaceVariant,
                        fontSize = 12.sp
                    )
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) { Text(stringResource(R.string.close)) }
        }
    )
}


@Composable
internal fun DiffSection(title: String, color: Color, lines: List<String>) {
    if (lines.isEmpty()) return
    Text(title, color = color, fontWeight = FontWeight.Normal, fontSize = 11.sp, letterSpacing = 0.5.sp)
    Spacer(Modifier.height(4.dp))
    lines.forEach { line ->
        Box(
            Modifier
                .fillMaxWidth()
                .padding(bottom = 4.dp)
                .clip(RoundedCornerShape(12.dp))
                .background(color.copy(alpha = 0.10f))
                .padding(horizontal = 8.dp, vertical = 5.dp)
        ) {
            Text(
                line,
                color = MaterialTheme.colorScheme.onSurface,
                fontFamily = JetBrainsMonoFontFamily,
                fontSize = 10.5.sp,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
    Spacer(Modifier.height(8.dp))
}

@OptIn(ExperimentalLayoutApi::class, ExperimentalMaterial3Api::class)
@Composable
fun SplitPickerDialog(
    splits: List<com.apkpatcher.util.SplitChoice>,
    onToggleSplit: (String, Boolean) -> Unit,
    onDismiss: () -> Unit
) {
    val scheme = MaterialTheme.colorScheme
    val context = androidx.compose.ui.platform.LocalContext.current
    val included = splits.count { !it.excluded }
    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    ) {
        Column(
            Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp)
        ) {
            Text(
                stringResource(R.string.splits_choose_title),
                color = scheme.onSurface,
                style = MaterialTheme.typography.titleLarge.copy(
                    fontSize = 18.sp, fontWeight = FontWeight.Bold
                )
            )
            Spacer(Modifier.height(12.dp))
            Column {
                Text(
                    stringResource(R.string.splits_choose_body),
                    color = scheme.onSurfaceVariant,
                    fontSize = 12.5.sp,
                    lineHeight = 17.sp
                )
                Spacer(Modifier.height(10.dp))
                // Bounded, scrollable list: bundles with many ABI/language
                // splits must not push the dialog off-screen.
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 320.dp)
                        .verticalScroll(rememberScrollState())
                ) {
                splits.forEach { split ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable {
                                onToggleSplit(split.name, !split.excluded)
                            }
                            .padding(vertical = 6.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Checkbox(
                            checked = !split.excluded,
                            onCheckedChange = { checked ->
                                onToggleSplit(split.name, !checked)
                            }
                        )
                        Spacer(Modifier.width(8.dp))
                        Column(Modifier.weight(1f)) {
                            Text(
                                split.name,
                                color = scheme.onSurface,
                                fontWeight = FontWeight.Medium,
                                fontSize = 13.sp
                            )
                            Text(
                                android.text.format.Formatter.formatShortFileSize(
                                    context, split.sizeBytes
                                ),
                                color = scheme.onSurfaceVariant,
                                fontSize = 11.5.sp
                            )
                        }
                    }
                }
                }
                Spacer(Modifier.height(6.dp))
                Text(
                    stringResource(R.string.splits_included_count, included, splits.size),
                    color = scheme.onSurfaceVariant,
                    fontSize = 12.sp
                )
            }
            Spacer(Modifier.height(8.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.End
            ) {
                TextButton(onClick = onDismiss) {
                    Text(stringResource(R.string.close), color = scheme.primary, fontWeight = FontWeight.Normal)
                }
            }
            Spacer(Modifier.height(12.dp))
        }
    }
}


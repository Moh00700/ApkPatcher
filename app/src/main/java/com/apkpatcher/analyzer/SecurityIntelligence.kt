package com.apkpatcher.analyzer

import java.io.File

enum class SecuritySeverity {
    HIGH,
    MEDIUM,
    LOW
}

data class SecurityFinding(
    val id: String,
    val title: String,
    val severity: SecuritySeverity,
    val confidence: String,
    val evidence: String,
    val recommendation: String
)

object SecurityIntelligence {

    private const val MAX_ARCHIVE_ENTRIES = 5_000
    private const val MAX_TEXT_ENTRIES = 200
    private const val MAX_ENTRY_BYTES = 128 * 1024
    private const val MAX_TOTAL_BYTES = 4 * 1024 * 1024
    private const val MAX_FINDINGS = 100

    private val textExtensions = setOf(
        "xml", "json", "properties", "yml", "yaml", "txt",
        "html", "js", "ts", "cfg", "ini", "gradle",
        "kt", "java"
    )

    private val credentialPatterns = listOf(
        Triple(
            "google-api-key",
            "Possible Google API key",
            Regex("""AIza[0-9A-Za-z_-]{35}""")
        ),
        Triple(
            "aws-access-key",
            "Possible AWS access key ID",
            Regex("""AKIA[0-9A-Z]{16}""")
        ),
        Triple(
            "github-token",
            "Possible GitHub access token",
            Regex("""(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})""")
        ),
        Triple(
            "stripe-secret",
            "Possible Stripe live secret key",
            Regex("""sk_live_[0-9A-Za-z]{20,}""")
        )
    )

    private val genericSecretPattern = Regex(
        """(?i)(?:api[_-]?key|client[_-]?secret|access[_-]?token|secret[_-]?key|password)\s*[:=]\s*["']?([A-Za-z0-9_./+=-]{20,})"""
    )

    fun inspect(
        apk: File,
        report: ApkInspectionReport
    ): List<SecurityFinding> {
        val findings = LinkedHashMap<String, SecurityFinding>()

        fun add(finding: SecurityFinding) {
            if (findings.size < MAX_FINDINGS) {
                findings.putIfAbsent(finding.id, finding)
            }
        }

        if (report.debuggable) {
            add(
                SecurityFinding(
                    id = "manifest-debuggable",
                    title = "Debuggable application",
                    severity = SecuritySeverity.HIGH,
                    confidence = "High",
                    evidence = "The APK manifest declares android:debuggable=true.",
                    recommendation = "Disable debugging in production builds and rebuild the APK."
                )
            )
        }

        if (report.allowBackup) {
            add(
                SecurityFinding(
                    id = "manifest-backup",
                    title = "Application backup is enabled",
                    severity = SecuritySeverity.MEDIUM,
                    confidence = "Medium",
                    evidence = "The APK manifest allows application backup.",
                    recommendation = "Review whether application data should be included in device backups."
                )
            )
        }

        if (report.usesCleartextTraffic == true) {
            add(
                SecurityFinding(
                    id = "manifest-cleartext",
                    title = "Cleartext network traffic is allowed",
                    severity = SecuritySeverity.HIGH,
                    confidence = "High",
                    evidence = "The APK manifest allows cleartext traffic.",
                    recommendation = "Prefer HTTPS and review the network security configuration."
                )
            )
        }

        if ((report.targetSdk ?: Int.MAX_VALUE) < 31) {
            add(
                SecurityFinding(
                    id = "target-sdk-old",
                    title = "Older Android target SDK",
                    severity = SecuritySeverity.MEDIUM,
                    confidence = "High",
                    evidence = "The declared target SDK is ${report.targetSdk}.",
                    recommendation = "Review current Android target SDK requirements and compatibility before updating."
                )
            )
        }

        report.permissions
            .filter { it.risk == PermissionRisk.HIGH }
            .forEach { permission ->
                add(
                    SecurityFinding(
                        id = "permission-${permission.name}",
                        title = "Sensitive permission declared",
                        severity = SecuritySeverity.MEDIUM,
                        confidence = "Medium",
                        evidence = "The manifest declares ${permission.name}. ${permission.explanation}",
                        recommendation = "Confirm that the application genuinely needs this permission and request it only when necessary."
                    )
                )
            }

        report.components
            .filter { it.exported && it.permission.isNullOrBlank() }
            .forEach { component ->
                add(
                    SecurityFinding(
                        id = "exported-${component.kind}-${component.name}",
                        title = "Exported component without a declared permission",
                        severity = SecuritySeverity.MEDIUM,
                        confidence = "Medium",
                        evidence = "${component.kind} ${component.name} is exported and has no component permission declared.",
                        recommendation = "Review its intent filters and entry points. Restrict access if external applications do not need it."
                    )
                )
            }

        scanTextEntries(apk, ::add)

        return findings.values.toList()
    }

    private fun scanTextEntries(apk: File, add: (SecurityFinding) -> Unit) {
        if (!apk.isFile || !apk.canRead()) return

        var scannedEntries = 0
        var totalBytes = 0

        try {
            java.util.zip.ZipFile(apk).use { zip ->
                val entries = zip.entries()
                var archiveEntries = 0

                archiveLoop@ while (
                    entries.hasMoreElements() &&
                    archiveEntries < MAX_ARCHIVE_ENTRIES
                ) {
                    val entry = entries.nextElement()
                    archiveEntries++

                    val extension = entry.name
                        .substringAfterLast('.', "")
                        .lowercase()

                    if (
                        entry.isDirectory ||
                        extension !in textExtensions ||
                        scannedEntries >= MAX_TEXT_ENTRIES ||
                        totalBytes >= MAX_TOTAL_BYTES
                    ) {
                        continue@archiveLoop
                    }

                    val remaining = MAX_TOTAL_BYTES - totalBytes
                    val limit = minOf(MAX_ENTRY_BYTES, remaining)

                    // Read at most limit + 1 bytes to detect truncation.
                    // ZipFile allows us to close this stream without draining
                    // the rest of a potentially enormous compressed entry.
                    val output = java.io.ByteArrayOutputStream()
                    val buffer = ByteArray(8192)
                    var bytesRemaining = limit + 1

                    zip.getInputStream(entry).use { input ->
                        while (bytesRemaining > 0) {
                            val count = input.read(
                                buffer,
                                0,
                                minOf(buffer.size, bytesRemaining)
                            )

                            if (count <= 0) break

                            output.write(buffer, 0, count)
                            bytesRemaining -= count
                        }
                    }

                    val result = output.toByteArray()
                    val truncated = result.size > limit
                    val bytes = if (truncated) {
                        result.copyOf(limit)
                    } else {
                        result
                    }

                    totalBytes += bytes.size
                    scannedEntries++

                    inspectText(
                        entry.name,
                        bytes.toString(Charsets.UTF_8),
                        add
                    )

                    // Stop scanning instead of processing the remainder.
                    if (truncated) break@archiveLoop
                }
            }
        } catch (_: Exception) {
            // An unreadable or malformed archive must not crash inspection.
        }
    }

    private fun inspectText(
        path: String,
        content: String,
        add: (SecurityFinding) -> Unit
    ) {
        credentialPatterns.forEach { (id, title, pattern) ->
            if (pattern.containsMatchIn(content)) {
                add(
                    SecurityFinding(
                        id = "$id:$path",
                        title = title,
                        severity = SecuritySeverity.HIGH,
                        confidence = "High",
                        evidence = "A credential-shaped value was detected in $path. The value is intentionally hidden.",
                        recommendation = "Verify the value, revoke exposed credentials if genuine, and move secrets out of the APK."
                    )
                )
            }
        }

        val genericMatch = genericSecretPattern.find(content)
        if (genericMatch != null) {
            val candidate = genericMatch.groupValues.getOrNull(1).orEmpty()
            if (!isPlaceholder(candidate)) {
                add(
                    SecurityFinding(
                        id = "generic-secret:$path",
                        title = "Possible hard-coded secret",
                        severity = SecuritySeverity.MEDIUM,
                        confidence = "Low",
                        evidence = "A secret-like assignment was detected in $path. The value is intentionally hidden.",
                        recommendation = "Manually verify the match. Do not embed private credentials in an APK."
                    )
                )
            }
        }
    }

    private fun isPlaceholder(value: String): Boolean {
        val normalized = value.lowercase()
        if (value.length < 20) return true

        return listOf(
            "your_",
            "replace",
            "placeholder",
            "example",
            "sample",
            "changeme",
            "dummy",
            "xxxxxxxx"
        ).any { normalized.contains(it) }
    }
}

package com.apkpatcher.analyzer

import java.io.File
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SecurityIntelligenceTest {

    @Test
    fun detectsCredentialShapeWithoutExposingValue() {
        val secret = "AIza" + "A".repeat(35)
        val apk = createApk("assets/config.json", """{"apiKey":"$secret"}""")

        try {
            val findings = SecurityIntelligence.inspect(apk, emptyReport())

            assertTrue(findings.any { it.id.startsWith("google-api-key:") })
            assertFalse(findings.any { it.evidence.contains(secret) })
            assertFalse(findings.any { it.recommendation.contains(secret) })
        } finally {
            apk.delete()
        }
    }

    @Test
    fun oversizedEntryDoesNotScanBeyondEntryLimit() {
        val secret = "AIza" + "A".repeat(35)
        val content = "A".repeat(140 * 1024) + secret
        val apk = createApk("assets/large-config.json", content)

        try {
            val findings = SecurityIntelligence.inspect(apk, emptyReport())

            // The credential is deliberately beyond the 128 KiB scan limit.
            assertFalse(findings.any {
                it.id.startsWith("google-api-key:")
            })
        } finally {
            apk.delete()
        }
    }

    @Test
    fun ignoresGenericPlaceholderValues() {
        val apk = createApk(
            "assets/config.properties",
            "api_key=your_placeholder_value_123456789"
        )

        try {
            val findings = SecurityIntelligence.inspect(apk, emptyReport())
            assertFalse(findings.any { it.id.startsWith("generic-secret:") })
        } finally {
            apk.delete()
        }
    }

    @Test
    fun reportsManifestSecurityConfiguration() {
        val report = emptyReport().copy(
            debuggable = true,
            allowBackup = true,
            usesCleartextTraffic = true,
            targetSdk = 28
        )
        val apk = createApk("assets/readme.txt", "ordinary text")

        try {
            val findings = SecurityIntelligence.inspect(apk, report)
            val ids = findings.map { it.id }

            assertTrue("Missing debuggable finding", "manifest-debuggable" in ids)
            assertTrue("Missing backup finding", "manifest-backup" in ids)
            assertTrue("Missing cleartext finding", "manifest-cleartext" in ids)
            assertTrue("Missing target SDK finding", "target-sdk-old" in ids)
        } finally {
            apk.delete()
        }
    }

    private fun emptyReport() = ApkInspectionReport(
        packageName = "test.package",
        versionName = "1",
        minSdk = 26,
        targetSdk = 36,
        permissions = emptyList(),
        components = emptyList(),
        resources = emptyList(),
        debuggable = false,
        allowBackup = false,
        usesCleartextTraffic = false,
        warnings = emptyList()
    )

    private fun createApk(entryName: String, content: String): File {
        val file = File.createTempFile("security-intelligence", ".apk")
        ZipOutputStream(file.outputStream()).use { zip ->
            zip.putNextEntry(ZipEntry(entryName))
            zip.write(content.toByteArray(Charsets.UTF_8))
            zip.closeEntry()
        }
        return file
    }
}

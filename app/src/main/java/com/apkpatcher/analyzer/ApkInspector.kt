package com.apkpatcher.analyzer

import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import android.content.pm.ApplicationInfo
import java.io.File
import java.util.zip.ZipFile

enum class PermissionRisk { HIGH, MEDIUM, LOW, OTHER }

data class ManifestPermission(
    val name: String,
    val risk: PermissionRisk,
    val explanation: String
)

data class ManifestComponent(
    val kind: String,
    val name: String,
    val exported: Boolean,
    val permission: String?
)

data class ApkResourceEntry(
    val path: String,
    val sizeBytes: Long,
    val category: String
)

data class ApkInspectionReport(
    val packageName: String?,
    val versionName: String?,
    val minSdk: Int?,
    val targetSdk: Int?,
    val permissions: List<ManifestPermission>,
    val components: List<ManifestComponent>,
    val resources: List<ApkResourceEntry>,
    val debuggable: Boolean,
    val allowBackup: Boolean,
    val usesCleartextTraffic: Boolean?,
    val warnings: List<String>
) {
    fun toText(): String = buildString {
        appendLine("APK INSPECTION REPORT")
        appendLine("Package: ${packageName ?: "Unavailable"}")
        appendLine("Version: ${versionName ?: "Unavailable"}")
        appendLine("SDK: min=${minSdk ?: "?"}, target=${targetSdk ?: "?"}")
        appendLine("Application: debuggable=$debuggable, allowBackup=$allowBackup, cleartext=${usesCleartextTraffic ?: "unknown"}")
        appendLine()
        appendLine("PERMISSIONS (${permissions.size})")
        permissions.forEach { appendLine("[${it.risk}] ${it.name} — ${it.explanation}") }
        appendLine()
        appendLine("COMPONENTS (${components.size})")
        components.forEach {
            appendLine("${it.kind}: ${it.name}; exported=${it.exported}; permission=${it.permission ?: "none"}")
        }
        appendLine()
        appendLine("RESOURCES (${resources.size})")
        resources.forEach { appendLine("${it.category}: ${it.path} (${it.sizeBytes} bytes)") }
        if (warnings.isNotEmpty()) {
            appendLine()
            appendLine("LIMITATIONS / WARNINGS")
            warnings.forEach { appendLine("- $it") }
        }
    }
}

/**
 * Reads the compiled manifest through Android's package parser and inventories ZIP
 * entries without extracting them. Processing is bounded and never loads entry data.
 */
object ApkInspector {
    private const val MAX_RESOURCE_ENTRIES = 5_000
    private const val MAX_ARCHIVE_ENTRIES = 50_000

    fun inspect(context: Context, apk: File): ApkInspectionReport {
        require(apk.isFile && apk.length() > 0L) { "The selected APK is missing or empty." }
        val warnings = mutableListOf<String>()
        val packageInfo = readPackageInfo(context, apk)
        if (packageInfo == null) {
            warnings += "Android could not decode this APK's compiled manifest. Manifest fields are unavailable."
        }
        val appInfo = packageInfo?.applicationInfo
        val permissions = packageInfo?.requestedPermissions.orEmpty()
            .distinct()
            .map { permission ->
                val risk = permissionRisk(permission)
                ManifestPermission(permission, risk, permissionExplanation(permission, risk))
            }
            .sortedWith(compareBy<ManifestPermission> { it.risk.ordinal }.thenBy { it.name })

        val components = buildList {
            packageInfo?.activities.orEmpty().forEach {
                add(ManifestComponent("Activity", it.name, it.exported, it.permission))
            }
            packageInfo?.services.orEmpty().forEach {
                add(ManifestComponent("Service", it.name, it.exported, it.permission))
            }
            packageInfo?.receivers.orEmpty().forEach {
                add(ManifestComponent("Receiver", it.name, it.exported, it.permission))
            }
            packageInfo?.providers.orEmpty().forEach {
                add(ManifestComponent("Provider", it.name, it.exported, it.readPermission ?: it.writePermission))
            }
        }.sortedWith(compareBy<ManifestComponent> { it.kind }.thenBy { it.name })

        val resources = readResources(apk, warnings)
        if (packageInfo != null && packageInfo.requestedPermissions.isNullOrEmpty()) {
            warnings += "No requested permissions were reported by Android's package parser."
        }
        if (packageInfo == null) warnings += "Component and application security checks could not be completed."
        warnings += "Intent-filter declarations are not exposed by Android's archive package API; exported flags are shown without filter details."
        warnings += "Permission risk labels are heuristic triage, not a verdict that a permission is malicious or unnecessary."
        if (resources.isEmpty()) warnings += "No resource entries were found within the inventory limit."

        return ApkInspectionReport(
            packageName = packageInfo?.packageName,
            versionName = packageInfo?.versionName,
            minSdk = appInfo?.minSdkVersion,
            targetSdk = appInfo?.targetSdkVersion,
            permissions = permissions,
            components = components,
            resources = resources,
            debuggable = appInfo?.let { it.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0 } ?: false,
            allowBackup = appInfo?.let { it.flags and ApplicationInfo.FLAG_ALLOW_BACKUP != 0 } ?: false,
            usesCleartextTraffic = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) readUsesCleartextTraffic(appInfo) else null,
            warnings = warnings.distinct()
        )
    }


    private fun readUsesCleartextTraffic(info: ApplicationInfo?): Boolean? {
        if (info == null) return null
        return runCatching {
            info.javaClass.getField("usesCleartextTraffic").getBoolean(info)
        }.getOrNull()
    }

    @Suppress("DEPRECATION")
    private fun readPackageInfo(context: Context, apk: File): PackageInfo? = try {
        context.packageManager.getPackageArchiveInfo(
            apk.absolutePath,
            PackageManager.GET_PERMISSIONS or
                PackageManager.GET_ACTIVITIES or
                PackageManager.GET_SERVICES or
                PackageManager.GET_RECEIVERS or
                PackageManager.GET_PROVIDERS
        )
    } catch (_: Throwable) {
        null
    }

    private fun readResources(apk: File, warnings: MutableList<String>): List<ApkResourceEntry> {
        val output = mutableListOf<ApkResourceEntry>()
        return try {
            ZipFile(apk).use { zip ->
                val entries = zip.entries()
                var visited = 0
                while (entries.hasMoreElements()) {
                    val entry = entries.nextElement()
                    if (entry.isDirectory) continue
                    visited++
                    if (visited > MAX_ARCHIVE_ENTRIES) {
                        warnings += "Archive entry scan stopped at $MAX_ARCHIVE_ENTRIES entries."
                        break
                    }
                    val path = entry.name
                    val category = classify(path) ?: continue
                    if (output.size >= MAX_RESOURCE_ENTRIES) {
                        warnings += "Resource inventory capped at $MAX_RESOURCE_ENTRIES entries."
                        break
                    }
                    output += ApkResourceEntry(path, entry.size.coerceAtLeast(0L), category)
                }
            }
            output.sortedWith(compareBy<ApkResourceEntry> { it.category }.thenBy { it.path })
        } catch (t: Throwable) {
            warnings += "Resource inventory failed: ${t.message ?: t.javaClass.simpleName}"
            emptyList()
        }
    }

    private fun classify(path: String): String? {
        val lower = path.lowercase()
        return when {
            lower.startsWith("assets/") -> "Asset"
            lower.startsWith("res/") && lower.endsWith(".xml") -> "XML"
            lower.startsWith("res/drawable") || lower.startsWith("res/mipmap") ||
                lower.endsWith(".png") || lower.endsWith(".jpg") ||
                lower.endsWith(".jpeg") || lower.endsWith(".webp") -> "Image"
            lower.startsWith("res/") -> "Resource"
            lower.endsWith(".so") && lower.startsWith("lib/") -> "Native library"
            else -> null
        }
    }

    private fun permissionRisk(name: String): PermissionRisk = when {
        name in setOf(
            "android.permission.READ_SMS", "android.permission.RECEIVE_SMS",
            "android.permission.SEND_SMS", "android.permission.READ_CALL_LOG",
            "android.permission.WRITE_CALL_LOG", "android.permission.PROCESS_OUTGOING_CALLS",
            "android.permission.RECORD_AUDIO", "android.permission.CAMERA",
            "android.permission.READ_CONTACTS", "android.permission.WRITE_CONTACTS",
            "android.permission.ACCESS_FINE_LOCATION", "android.permission.ACCESS_BACKGROUND_LOCATION",
            "android.permission.READ_PHONE_STATE", "android.permission.CALL_PHONE"
        ) -> PermissionRisk.HIGH
        name in setOf(
            "android.permission.READ_EXTERNAL_STORAGE", "android.permission.WRITE_EXTERNAL_STORAGE",
            "android.permission.READ_MEDIA_IMAGES", "android.permission.READ_MEDIA_VIDEO",
            "android.permission.READ_MEDIA_AUDIO", "android.permission.BLUETOOTH_CONNECT",
            "android.permission.POST_NOTIFICATIONS", "android.permission.ACTIVITY_RECOGNITION"
        ) -> PermissionRisk.MEDIUM
        name.startsWith("android.permission.") -> PermissionRisk.LOW
        else -> PermissionRisk.OTHER
    }

    private fun permissionExplanation(name: String, risk: PermissionRisk): String = when (risk) {
        PermissionRisk.HIGH -> "Sensitive capability; verify it is essential to the app's stated features."
        PermissionRisk.MEDIUM -> "User-data or device capability; check scope and runtime consent handling."
        PermissionRisk.LOW -> "Platform permission; review its purpose and protection level."
        PermissionRisk.OTHER -> "Custom or vendor permission; inspect the declaring package and protection level."
    }
}

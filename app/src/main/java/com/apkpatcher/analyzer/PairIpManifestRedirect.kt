package com.apkpatcher.analyzer

import com.apkpatcher.patcher.ManifestRenamer
import java.io.File
import java.util.zip.ZipFile

/**
 * Finds the real app-owned Application class hidden behind PairIP's manifest
 * shell.
 *
 * PairIP often installs `com.pairip.application.Application` as the manifest
 * `<application android:name>` and makes that shell extend the app's own
 * Application implementation (`super` in smali). Pointing the manifest back at
 * that superclass skips PairIP's `attachBaseContext` startup hook entirely.
 * When the shell directly extends `android.app.Application` there is no app
 * class to redirect to and this returns null.
 *
 * Builds that bundle the plain-dex `com/pairip/licensecheck` flow are NOT
 * redirected: [com.apkpatcher.analyzer.PairIpDisabler] neutralises
 * `LicenseClient.checkLicense` and the rest of the license flow in the DEX,
 * which turns the wrapper into a harmless pass-through (`checkLicense` no-op
 * plus `super.attachBaseContext`). Rewriting the binary manifest for such
 * builds only adds risk (Echogram-style launch crashes) without benefit, so
 * the manifest is left untouched and only the DEX is patched.
 */
object PairIpManifestRedirect {
    private const val PAIRIP_SHELL = "Lcom/pairip/application/Application;"
    private const val LICENSE_DEX_PREFIX = "Lcom/pairip/licensecheck/"
    private val NON_APP_SUPERS = listOf(
        "Landroid/", "Landroidx/", "Ljava/", "Ljavax/", "Lkotlin/", "Lkotlinx/",
        "Ldalvik/", "Lcom/pairip/", "Lorg/jetbrains/"
    )

    /**
     * True when the APK bundles the plain-dex `com/pairip/licensecheck`
     * license flow. Such builds are handled entirely by DEX patching
     * ([PairIpDisabler]); their manifest must stay untouched.
     */
    fun hasLegacyLicenseDex(apk: File): Boolean {
        var found = false
        forEachDexEntry(apk, tag = "PairIpManifestRedirect") { dex ->
            found = dex.classes.any { it.type.startsWith(LICENSE_DEX_PREFIX) }
            found
        }
        return found
    }

    /**
     * Returns the app-owned Application class only when the APK manifest still
     * names `com.pairip.application.Application`, the bundled shell extends
     * an app-owned Application implementation, and no plain-dex
     * `com/pairip/licensecheck` classes exist (those are neutralised in the
     * DEX instead). Returns null otherwise.
     */
    fun redirectTarget(apk: File): String? {
        if (hasLegacyLicenseDex(apk)) return null
        val target = resolve(apk) ?: return null
        val manifest = try {
            ZipFile(apk).use { zip ->
                val entry = zip.getEntry("AndroidManifest.xml") ?: return null
                zip.getInputStream(entry).use { it.readBytes() }
            }
        } catch (_: Throwable) {
            return null
        }
        return try {
            if (ManifestRenamer.redirectPairIpApplication(manifest, target) != null) target else null
        } catch (_: Throwable) {
            null
        }
    }

    fun resolve(apk: File): String? {
        // Streaming collection of just the type -> superclass edges: the
        // chain walk below never needs the ClassDefs themselves, so no
        // dex backing bytes stay alive after their entry is processed.
        val superByType = HashMap<String, String?>()
        var shellSuper: String? = null
        var shellFound = false
        forEachDexEntry(apk, tag = "PairIpManifestRedirect") { dex ->
            for (cls in dex.classes) {
                superByType[cls.type] = cls.superclass
                if (cls.type == PAIRIP_SHELL) {
                    shellFound = true
                    shellSuper = cls.superclass
                }
            }
            false
        }

        if (!shellFound) return null
        val superType = shellSuper ?: return null
        if (NON_APP_SUPERS.any { superType.startsWith(it) }) return null
        if (!superByType.containsKey(superType)) return null
        if (!isApplicationSubclass(superType, superByType)) return null
        return superType.removePrefix("L").removeSuffix(";").replace('/', '.')
    }

    private fun isApplicationSubclass(
        startType: String,
        superByType: Map<String, String?>
    ): Boolean {
        var currentType = startType
        var depth = 0
        while (depth < 32) {
            if (!superByType.containsKey(currentType)) {
                // Framework / AndroidX base classes such as MultiDexApplication
                // are not always bundled in the APK.
                return currentType.endsWith("Application;") &&
                    !currentType.startsWith("Lcom/pairip/")
            }
            val superType: String? = superByType[currentType]
            if (superType == null) return false
            if (superType == "Landroid/app/Application;") return true
            currentType = superType
            depth++
        }
        return false
    }
}

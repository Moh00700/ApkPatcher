package com.apkpatcher.analyzer

import com.apkpatcher.patcher.ManifestRenamer
import org.jf.dexlib2.DexFileFactory
import org.jf.dexlib2.Opcodes
import org.jf.dexlib2.iface.ClassDef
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
 * Builds that bundle the plain-dex `com/pairip/licensecheck/*` flow are NOT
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
     * True when the APK bundles the plain-dex `com/pairip/licensecheck/*`
     * license flow. Such builds are handled entirely by DEX patching
     * ([PairIpDisabler]); their manifest must stay untouched.
     */
    fun hasLegacyLicenseDex(apk: File): Boolean {
        val container = try {
            DexFileFactory.loadDexContainer(apk, Opcodes.getDefault())
        } catch (_: Exception) {
            return false
        }
        val entryNames = try {
            container.dexEntryNames
        } catch (_: Exception) {
            return false
        }
        for (entryName in entryNames) {
            val dex = try {
                container.getEntry(entryName)?.dexFile
            } catch (_: Exception) {
                null
            } ?: continue
            try {
                for (cls in dex.classes) {
                    if (cls.type.startsWith(LICENSE_DEX_PREFIX)) return true
                }
            } catch (_: Exception) {
                // A malformed dex must not block checking the other dex files.
            }
        }
        return false
    }

    /**
     * Returns the app-owned Application class only when the APK manifest still
     * names `com.pairip.application.Application`, the bundled shell extends
     * an app-owned Application implementation, and no plain-dex
     * `com/pairip/licensecheck/*` classes exist (those are neutralised in the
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
        val container = try {
            DexFileFactory.loadDexContainer(apk, Opcodes.getDefault())
        } catch (_: Exception) {
            return null
        }
        val entryNames = try {
            container.dexEntryNames
        } catch (_: Exception) {
            return null
        }
        val classes = HashMap<String, ClassDef>()
        for (entryName in entryNames) {
            val entry = try {
                container.getEntry(entryName)
            } catch (_: Exception) {
                null
            } ?: continue
            val dex = try {
                entry.dexFile
            } catch (_: Exception) {
                null
            } ?: continue
            try {
                for (cls in dex.classes) classes[cls.type] = cls
            } catch (_: Exception) {
                // A malformed dex must not block resolving the other dex files.
            }
        }

        val shell = classes[PAIRIP_SHELL] ?: return null
        val superType = shell.superclass ?: return null
        if (NON_APP_SUPERS.any { superType.startsWith(it) }) return null
        val target = classes[superType] ?: return null
        if (!isApplicationSubclass(target, classes)) return null
        return superType.removePrefix("L").removeSuffix(";").replace('/', '.')
    }

    private fun isApplicationSubclass(
        start: ClassDef,
        classes: Map<String, ClassDef>
    ): Boolean {
        var current: ClassDef? = start
        var depth = 0
        while (depth < 32) {
            val cur: ClassDef = current ?: return false
            val superType: String? = cur.superclass
            if (superType == null) return false
            if (superType == "Landroid/app/Application;") return true
            val next = classes[superType]
            if (next == null) {
                // Framework / AndroidX base classes such as MultiDexApplication
                // are not always bundled in the APK.
                return superType.endsWith("Application;") &&
                    !superType.startsWith("Lcom/pairip/")
            }
            current = next
            depth++
        }
        return false
    }
}

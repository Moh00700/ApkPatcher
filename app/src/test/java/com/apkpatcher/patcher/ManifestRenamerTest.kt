package com.apkpatcher.patcher

import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class ManifestRenamerTest {

    @Test
    fun acceptsJavaStylePackageIds() {
        assertNull(ManifestRenamer.packageNameError("com.example.app"))
        assertNull(ManifestRenamer.packageNameError("a.b"))
        assertNull(ManifestRenamer.packageNameError("com.example.app.debug"))
    }

    @Test
    fun rejectsInvalidPackageIds() {
        assertNotNull(ManifestRenamer.packageNameError(""))
        assertNotNull(ManifestRenamer.packageNameError("   "))
        assertNotNull(ManifestRenamer.packageNameError("app"))
        assertNotNull(ManifestRenamer.packageNameError("1app.2"))
        assertNotNull(ManifestRenamer.packageNameError("com..app"))
        assertNotNull(ManifestRenamer.packageNameError("com.example."))
    }

    @Test
    fun rejectsOversizedPackageIds() {
        val long = "a." + "b.".repeat(60)
        assertNotNull(ManifestRenamer.packageNameError(long))
    }
}

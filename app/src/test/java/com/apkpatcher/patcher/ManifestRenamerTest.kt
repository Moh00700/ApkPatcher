package com.apkpatcher.patcher

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream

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

    @Test
    fun redirectsPairIpApplicationToAppOwnedClass() {
        val manifest = syntheticManifest(
            appClass = "com.pairip.application.Application",
            extraStrings = listOf("com.example.RealApp")
        )
        val redirected = ManifestRenamer.redirectPairIpApplication(manifest, "com.example.RealApp")
        assertNotNull(redirected)
        val result = redirected!!
        assertEquals("com.pairip.application.Application", result.from)
        assertEquals("com.example.RealApp", result.to)
        assertFalse(result.bytes.contentEquals(manifest))
        assertTrue(String(result.bytes, Charsets.ISO_8859_1).contains("com.example.RealApp"))
        // The manifest no longer points at the PairIP shell, so a second call is a no-op.
        assertNull(ManifestRenamer.redirectPairIpApplication(result.bytes, "com.example.Other"))
    }

    @Test
    fun redirectsPairIpApplicationAppendingNewClassString() {
        val manifest = syntheticManifest(
            appClass = "com.pairip.application.Application",
            extraStrings = emptyList()
        )
        val redirected = ManifestRenamer.redirectPairIpApplication(manifest, "com.example.AppendedApp")
        assertNotNull(redirected)
        val result = redirected!!
        assertEquals("com.example.AppendedApp", result.to)
        assertTrue(result.bytes.size > manifest.size)
        assertTrue(String(result.bytes, Charsets.ISO_8859_1).contains("com.example.AppendedApp"))
    }

    @Test
    fun leavesNonPairIpApplicationClassUntouched() {
        val manifest = syntheticManifest(
            appClass = "com.example.MyApplication",
            extraStrings = emptyList()
        )
        assertNull(ManifestRenamer.redirectPairIpApplication(manifest, "com.example.OtherApp"))
        assertNull(ManifestRenamer.redirectPairIpApplication(manifest, "   "))
    }

    @Test
    fun stripsPairIpManifestComponentsAndComponentFactory() {
        val manifest = syntheticPairIpManifest()
        val cleanup = ManifestRenamer.stripPairIpComponents(manifest)
        assertNotNull(cleanup)
        val result = cleanup!!
        assertEquals(
            listOf(
                "com.pairip.InitContextProvider",
                "com.pairip.licensecheck.LicenseContentProvider",
                "com.pairip.licensecheck.LicenseActivity"
            ),
            result.removedComponents
        )
        assertEquals(
            "com.pairip.vmencryption.KeyImportAppComponentFactory",
            result.removedAppComponentFactory
        )
        assertTrue(result.bytes.size < manifest.size)
        assertValidChunkSequence(result.bytes)
        assertEquals(1, firstStartElementAttributeCount(result.bytes))
        // Three component start/end pairs were removed, leaving application + two app-owned components.
        assertEquals(3, countChunks(result.bytes, 0x0102))
        assertEquals(3, countChunks(result.bytes, 0x0103))
        // Idempotent: nothing PairIP-owned remains to strip.
        assertNull(ManifestRenamer.stripPairIpComponents(result.bytes))
        // The application name attribute is preserved for the separate redirect step.
        val redirected = ManifestRenamer.redirectPairIpApplication(
            result.bytes,
            "com.example.app.RealApp"
        )
        assertNotNull(redirected)
        assertEquals("com.example.app.RealApp", redirected!!.to)
    }

    @Test
    fun leavesManifestWithoutPairIpComponentsUntouched() {
        val manifest = syntheticManifest(
            appClass = "com.example.MyApplication",
            extraStrings = emptyList()
        )
        assertNull(ManifestRenamer.stripPairIpComponents(manifest))
    }

    private fun syntheticPairIpManifest(): ByteArray {
        val strings = listOf(
            "http://schemas.android.com/apk/res/android", // 0
            "application", // 1
            "name", // 2
            "com.pairip.application.Application", // 3
            "appComponentFactory", // 4
            "com.pairip.vmencryption.KeyImportAppComponentFactory", // 5
            "provider", // 6
            "com.pairip.InitContextProvider", // 7
            "com.example.app.OwnProvider", // 8
            "com.pairip.licensecheck.LicenseContentProvider", // 9
            "activity", // 10
            "com.pairip.licensecheck.LicenseActivity", // 11
            "com.example.app.MainActivity", // 12
            "com.example.app.RealApp" // 13
        )

        val poolData = ByteArrayOutputStream()
        val offsets = IntArray(strings.size)
        for ((i, value) in strings.withIndex()) {
            offsets[i] = poolData.size()
            val data = value.toByteArray(Charsets.UTF_8)
            check(data.size < 0x80 && value.length < 0x80)
            poolData.write(data.size)
            poolData.write(data.size)
            poolData.write(data)
            poolData.write(0)
        }
        while (poolData.size() % 4 != 0) poolData.write(0)
        val stringsStart = 28 + strings.size * 4
        val poolBytes = poolData.toByteArray()
        val poolSize = stringsStart + poolBytes.size
        val pool = ByteArray(poolSize)
        putU16(pool, 0, 0x0001)
        putU16(pool, 2, 28)
        putU32(pool, 4, poolSize)
        putU32(pool, 8, strings.size)
        putU32(pool, 12, 0)
        putU32(pool, 16, 0x100)
        putU32(pool, 20, stringsStart)
        putU32(pool, 24, 0)
        for (i in strings.indices) putU32(pool, 28 + i * 4, offsets[i])
        poolBytes.copyInto(pool, stringsStart)

        val mapSize = 8 + strings.size * 4
        val map = ByteArray(mapSize)
        putU16(map, 0, 0x0180)
        putU16(map, 2, 8)
        putU32(map, 4, mapSize)
        putU32(map, 8 + 2 * 4, 0x01010003)
        putU32(map, 8 + 4 * 4, 0x0101057a)

        val chunks = listOf(
            startElement(1, listOf(2 to 3, 4 to 5)),
            startElement(6, listOf(2 to 7)),
            endElement(6),
            startElement(6, listOf(2 to 8)),
            endElement(6),
            startElement(6, listOf(2 to 9)),
            endElement(6),
            startElement(10, listOf(2 to 11)),
            endElement(10),
            startElement(10, listOf(2 to 12)),
            endElement(10),
            endElement(1)
        )

        val total = 8 + pool.size + map.size + chunks.sumOf { it.size }
        val out = ByteArray(total)
        putU16(out, 0, 0x0003)
        putU16(out, 2, 8)
        putU32(out, 4, total)
        var pos = 8
        pool.copyInto(out, pos); pos += pool.size
        map.copyInto(out, pos); pos += map.size
        for (chunk in chunks) {
            chunk.copyInto(out, pos)
            pos += chunk.size
        }
        return out
    }

    private fun startElement(tagIndex: Int, attrs: List<Pair<Int, Int>>): ByteArray {
        val size = 36 + attrs.size * 20
        val out = ByteArray(size)
        putU16(out, 0, 0x0102)
        putU16(out, 2, 16)
        putU32(out, 4, size)
        putU32(out, 8, 1)
        putU32(out, 16, -1)
        putU32(out, 20, tagIndex)
        putU16(out, 24, 20)
        putU16(out, 26, 20)
        putU16(out, 28, attrs.size)
        for ((i, attr) in attrs.withIndex()) {
            val p = 36 + i * 20
            putU32(out, p, 0)
            putU32(out, p + 4, attr.first)
            putU32(out, p + 8, attr.second)
            putU16(out, p + 12, 8)
            out[p + 14] = 0
            out[p + 15] = 0x03
            putU32(out, p + 16, attr.second)
        }
        return out
    }

    private fun endElement(tagIndex: Int): ByteArray {
        val out = ByteArray(24)
        putU16(out, 0, 0x0103)
        putU16(out, 2, 16)
        putU32(out, 4, 24)
        putU32(out, 8, 1)
        putU32(out, 16, -1)
        putU32(out, 20, tagIndex)
        return out
    }

    private fun assertValidChunkSequence(manifest: ByteArray) {
        val total = u32(manifest, 4)
        assertEquals(manifest.size, total)
        var offset = u16(manifest, 2)
        while (offset < manifest.size) {
            val size = u32(manifest, offset + 4)
            assertTrue(size >= 8)
            offset += size
        }
        assertEquals(manifest.size, offset)
    }

    private fun countChunks(manifest: ByteArray, type: Int): Int {
        var count = 0
        var offset = u16(manifest, 2)
        while (offset < manifest.size) {
            if (u16(manifest, offset) == type) count++
            offset += u32(manifest, offset + 4)
        }
        return count
    }

    private fun firstStartElementAttributeCount(manifest: ByteArray): Int {
        var offset = u16(manifest, 2)
        while (offset < manifest.size) {
            if (u16(manifest, offset) == 0x0102) {
                return u16(manifest, offset + 28)
            }
            offset += u32(manifest, offset + 4)
        }
        return -1
    }

    /**
     * Minimal compiled AndroidManifest.xml with a string pool, resource map,
     * <application android:name="..."> and an end-element chunk.
     */
    private fun syntheticManifest(appClass: String, extraStrings: List<String>): ByteArray {
        val strings = ArrayList<String>()
        strings.add("http://schemas.android.com/apk/res/android")
        strings.add("application")
        strings.add("name")
        strings.add(appClass)
        strings.addAll(extraStrings)
        val nsIndex = 0
        val appNameIndex = 1
        val attrNameIndex = 2
        val attrValueIndex = 3

        val poolData = ByteArrayOutputStream()
        val offsets = IntArray(strings.size)
        for ((i, value) in strings.withIndex()) {
            offsets[i] = poolData.size()
            val data = value.toByteArray(Charsets.UTF_8)
            check(data.size < 0x80 && value.length < 0x80)
            poolData.write(data.size)
            poolData.write(data.size)
            poolData.write(data)
            poolData.write(0)
        }
        while (poolData.size() % 4 != 0) poolData.write(0)
        val stringsStart = 28 + strings.size * 4
        val poolBytes = poolData.toByteArray()
        val poolSize = stringsStart + poolBytes.size
        val pool = ByteArray(poolSize)
        putU16(pool, 0, 0x0001)
        putU16(pool, 2, 28)
        putU32(pool, 4, poolSize)
        putU32(pool, 8, strings.size)
        putU32(pool, 12, 0)
        putU32(pool, 16, 0x100) // UTF-8
        putU32(pool, 20, stringsStart)
        putU32(pool, 24, 0)
        for (i in strings.indices) putU32(pool, 28 + i * 4, offsets[i])
        poolBytes.copyInto(pool, stringsStart)

        val mapSize = 8 + strings.size * 4
        val map = ByteArray(mapSize)
        putU16(map, 0, 0x0180)
        putU16(map, 2, 8)
        putU32(map, 4, mapSize)
        putU32(map, 8 + attrNameIndex * 4, 0x01010003)

        val start = ByteArray(56)
        putU16(start, 0, 0x0102)
        putU16(start, 2, 16)
        putU32(start, 4, start.size)
        putU32(start, 8, 1) // line
        putU32(start, 16, -1) // attrExt ns
        putU32(start, 20, appNameIndex)
        putU16(start, 24, 20) // attributeStart (from attrExt)
        putU16(start, 26, 20) // attributeSize
        putU16(start, 28, 1) // attributeCount
        putU32(start, 36, nsIndex)
        putU32(start, 40, attrNameIndex)
        putU32(start, 44, attrValueIndex)
        putU16(start, 48, 8)
        start[51] = 0x03 // TYPE_STRING
        putU32(start, 52, attrValueIndex)

        val end = ByteArray(24)
        putU16(end, 0, 0x0103)
        putU16(end, 2, 16)
        putU32(end, 4, end.size)
        putU32(end, 16, -1)
        putU32(end, 20, appNameIndex)

        val total = 8 + pool.size + map.size + start.size + end.size
        val out = ByteArray(total)
        putU16(out, 0, 0x0003)
        putU16(out, 2, 8)
        putU32(out, 4, total)
        var pos = 8
        pool.copyInto(out, pos); pos += pool.size
        map.copyInto(out, pos); pos += map.size
        start.copyInto(out, pos); pos += start.size
        end.copyInto(out, pos)
        return out
    }

    private fun u16(data: ByteArray, offset: Int): Int =
        (data[offset].toInt() and 0xFF) or
            ((data[offset + 1].toInt() and 0xFF) shl 8)

    private fun u32(data: ByteArray, offset: Int): Int =
        u16(data, offset) or (u16(data, offset + 2) shl 16)

    private fun putU16(data: ByteArray, offset: Int, value: Int) {
        data[offset] = (value and 0xFF).toByte()
        data[offset + 1] = ((value ushr 8) and 0xFF).toByte()
    }

    private fun putU32(data: ByteArray, offset: Int, value: Int) {
        putU16(data, offset, value)
        putU16(data, offset + 2, value ushr 16)
    }

    // ------------------------------------------------------------------
    // Richer fixture: <manifest package> + <application label> +
    // <activity label>, pool encoded UTF-8 or UTF-16 on demand.
    // ------------------------------------------------------------------

    private fun syntheticRichManifest(
        utf16: Boolean,
        pkg: String?,
        appLabel: String?,
        activityLabel: String?,
        styledCount: Int = 0
    ): ByteArray {
        val strings = ArrayList<String>()
        fun idx(value: String): Int {
            val existing = strings.indexOf(value)
            if (existing >= 0) return existing
            strings.add(value)
            return strings.size - 1
        }
        val uriIdx = idx("http://schemas.android.com/apk/res/android")
        val manifestIdx = idx("manifest")
        val packageIdx = idx("package")
        val pkgIdx = pkg?.let { idx(it) } ?: -1
        val applicationIdx = idx("application")
        val labelIdx = idx("label")
        val appLabelIdx = appLabel?.let { idx(it) } ?: -1
        val activityIdx = idx("activity")
        val activityLabelIdx = activityLabel?.let { idx(it) } ?: -1

        val poolData = ByteArrayOutputStream()
        val offsets = IntArray(strings.size)
        for ((i, value) in strings.withIndex()) {
            offsets[i] = poolData.size()
            if (utf16) {
                val u16Len = value.length
                poolData.write(u16Len and 0xFF); poolData.write((u16Len ushr 8) and 0xFF)
                val encoded = value.toByteArray(Charsets.UTF_16LE)
                poolData.write(encoded)
                poolData.write(0); poolData.write(0)
            } else {
                val data = value.toByteArray(Charsets.UTF_8)
                check(data.size < 0x80 && value.length < 0x80)
                poolData.write(data.size)
                poolData.write(data.size)
                poolData.write(data)
                poolData.write(0)
            }
            while (poolData.size() % 4 != 0) poolData.write(0)
        }
        check(styledCount <= strings.size)
        val stringsStart = 28 + strings.size * 4 + styledCount * 4
        val stringData = poolData.toByteArray()
        val styleDataBuffer = ByteArrayOutputStream()
        val styleOffsets = IntArray(styledCount)
        for (i in 0 until styledCount) {
            styleOffsets[i] = styleDataBuffer.size()
            if (i % 2 == 0) {
                // One span: name index 0, firstChar 0, lastChar 2.
                val span = ByteArray(12)
                putU32(span, 0, 0)
                putU32(span, 4, 0)
                putU32(span, 8, 2)
                styleDataBuffer.write(span)
            }
            val endWord = ByteArray(4)
            putU32(endWord, 0, -1)
            styleDataBuffer.write(endWord)
        }
        if (styledCount > 0) {
            // AOSP requires the final 12 bytes to be a full END span.
            repeat(3) {
                val endWord = ByteArray(4)
                putU32(endWord, 0, -1)
                styleDataBuffer.write(endWord)
            }
        }
        val styleData = styleDataBuffer.toByteArray()
        val stylesStart = if (styledCount > 0) stringsStart + stringData.size else 0
        val poolSize = if (styledCount > 0) {
            stylesStart + styleData.size
        } else {
            stringsStart + stringData.size
        }
        val pool = ByteArray(poolSize)
        putU16(pool, 0, 0x0001)
        putU16(pool, 2, 28)
        putU32(pool, 4, poolSize)
        putU32(pool, 8, strings.size)
        putU32(pool, 12, styledCount)
        putU32(pool, 16, if (utf16) 0 else 0x100)
        putU32(pool, 20, stringsStart)
        putU32(pool, 24, stylesStart)
        for (i in strings.indices) putU32(pool, 28 + i * 4, offsets[i])
        for (i in 0 until styledCount) {
            putU32(pool, 28 + (strings.size + i) * 4, styleOffsets[i])
        }
        stringData.copyInto(pool, stringsStart)
        if (styledCount > 0) styleData.copyInto(pool, stylesStart)

        fun startElement(nameIndex: Int, attrs: List<IntArray>): ByteArray {
            val b = ByteArray(36 + 20 * attrs.size)
            putU16(b, 0, 0x0102)
            putU16(b, 2, 16)
            putU32(b, 4, b.size)
            putU32(b, 8, 1)
            putU32(b, 16, -1)
            putU32(b, 20, nameIndex)
            putU16(b, 24, 20)
            putU16(b, 26, 20)
            putU16(b, 28, attrs.size)
            attrs.forEachIndexed { i, a ->
                val p = 36 + i * 20
                putU32(b, p, a[0])
                putU32(b, p + 4, a[1])
                putU32(b, p + 8, a[2])
                putU16(b, p + 12, 8)
                b[p + 15] = a[3].toByte()
                putU32(b, p + 16, a[4])
            }
            return b
        }
        fun endElement(nameIndex: Int): ByteArray {
            val b = ByteArray(24)
            putU16(b, 0, 0x0103)
            putU16(b, 2, 16)
            putU32(b, 4, b.size)
            putU32(b, 16, -1)
            putU32(b, 20, nameIndex)
            return b
        }

        val chunks = ArrayList<ByteArray>()
        chunks.add(pool)
        val manifestAttrs = if (pkgIdx >= 0) {
            listOf(intArrayOf(-1, packageIdx, pkgIdx, 3, pkgIdx))
        } else {
            emptyList()
        }
        chunks.add(startElement(manifestIdx, manifestAttrs))
        val appAttrs = if (appLabelIdx >= 0) {
            listOf(intArrayOf(uriIdx, labelIdx, appLabelIdx, 3, appLabelIdx))
        } else {
            emptyList()
        }
        chunks.add(startElement(applicationIdx, appAttrs))
        val actAttrs = if (activityLabelIdx >= 0) {
            listOf(intArrayOf(uriIdx, labelIdx, activityLabelIdx, 3, activityLabelIdx))
        } else {
            emptyList()
        }
        chunks.add(startElement(activityIdx, actAttrs))
        chunks.add(endElement(activityIdx))
        chunks.add(endElement(applicationIdx))
        chunks.add(endElement(manifestIdx))

        val total = 8 + chunks.sumOf { it.size }
        val out = ByteArray(total)
        putU16(out, 0, 0x0003)
        putU16(out, 2, 8)
        putU32(out, 4, total)
        var pos = 8
        for (chunk in chunks) {
            chunk.copyInto(out, pos)
            pos += chunk.size
        }
        return out
    }

    private fun utf16Text(bytes: ByteArray): String = String(bytes, Charsets.UTF_16LE)

    @Test
    fun renameReplacesUtf8Labels() {
        val manifest = syntheticRichManifest(
            utf16 = false, pkg = "com.example.app",
            appLabel = "Old App", activityLabel = "Old Activity"
        )
        val renamed = ManifestRenamer.rename(manifest, "Shiny New App")
        assertTrue(String(renamed, Charsets.ISO_8859_1).contains("Shiny New App"))
        // Result must stay parseable: a second rename can replace its label again.
        val renamedTwice = ManifestRenamer.rename(renamed, "Another Name")
        assertTrue(String(renamedTwice, Charsets.ISO_8859_1).contains("Another Name"))
    }

    @Test
    fun renameInsertsUtf16LabelWithUnicodeAndEmoji() {
        val manifest = syntheticRichManifest(
            utf16 = true, pkg = "com.example.app",
            appLabel = null, activityLabel = null
        )
        val renamed = ManifestRenamer.rename(manifest, "Café 😀 Premium")
        assertTrue(utf16Text(renamed).contains("Café 😀 Premium"))
    }

    @Test
    fun renameReplacesUtf16Labels() {
        val manifest = syntheticRichManifest(
            utf16 = true, pkg = "com.example.app",
            appLabel = "Old Label", activityLabel = "Old Activity"
        )
        val renamed = ManifestRenamer.rename(manifest, "تطبيق جديد")
        assertTrue(utf16Text(renamed).contains("تطبيق جديد"))
        val renamedTwice = ManifestRenamer.rename(renamed, "Second Rename")
        assertTrue(utf16Text(renamedTwice).contains("Second Rename"))
    }

    @Test
    fun renamePackageUtf16() {
        val manifest = syntheticRichManifest(
            utf16 = true, pkg = "com.old.app",
            appLabel = "Old Label", activityLabel = null
        )
        val renamed = ManifestRenamer.renamePackage(manifest, "com.new.package")
        assertTrue(utf16Text(renamed).contains("com.new.package"))
    }

    @Test
    fun renamePackageUtf8LongerAppendsString() {
        val manifest = syntheticRichManifest(
            utf16 = false, pkg = "a.b",
            appLabel = "Old Label", activityLabel = null
        )
        val renamed = ManifestRenamer.renamePackage(manifest, "com.example.much.longer.package")
        assertTrue(String(renamed, Charsets.ISO_8859_1).contains("com.example.much.longer.package"))
    }

    @Test
    fun renamePackageSplitManifestWithoutPackageAttrIsUnchanged() {
        val manifest = syntheticRichManifest(
            utf16 = true, pkg = null,
            appLabel = "Split Label", activityLabel = null
        )
        val renamed = ManifestRenamer.renamePackage(manifest, "com.new.package")
        assertTrue(renamed.contentEquals(manifest))
    }

    @Test
    fun renamePackageRewritesProviderAuthoritiesAndPermissionNames() {
        // Clone installs must not collide with the original app's
        // provider authorities or custom permission names.
        val manifest = syntheticCloneManifest()
        val renamed = ManifestRenamer.renamePackage(manifest, "com.example.newclone")
        val text = String(renamed, Charsets.ISO_8859_1)
        assertEquals(
            "com.example.newclone",
            ManifestRenamer.manifestIdentity(renamed)?.packageName
        )
        assertTrue(text.contains("com.example.newclone.fileprovider"))
        assertTrue(text.contains("com.example.newclone.auth2"))
        assertTrue(text.contains("other.auth"))
        assertTrue(text.contains("org.other.provider"))
        assertTrue(text.contains("com.example.newclone.permission.C2D_MESSAGE"))
        assertTrue(text.contains("com.example.newclone.DYNAMIC_PERMISSION"))
    }

    @Test
    fun applicationBooleanFlagsInsertRewriteAndFlip() {
        val manifest = syntheticCloneManifest()
        val flagged = ManifestRenamer.setApplicationBooleanFlags(
            manifest, debuggable = true, allowBackup = true
        )
        assertFalse(flagged.contentEquals(manifest))
        val text = String(flagged, Charsets.ISO_8859_1)
        assertTrue("debuggable in pool: $text", text.contains("debuggable"))
        assertTrue("allowBackup in pool: $text", text.contains("allowBackup"))
        assertEquals(
            "com.example.old",
            ManifestRenamer.manifestIdentity(flagged)?.packageName
        )

        // Idempotent: already-true flags leave bytes untouched.
        val again = ManifestRenamer.setApplicationBooleanFlags(
            flagged, debuggable = true, allowBackup = true
        )
        assertTrue(again.contentEquals(flagged))

        // Flip to false rewrites the typed values; flipping back restores.
        val unflagged = ManifestRenamer.setApplicationBooleanFlags(
            flagged, debuggable = false, allowBackup = false
        )
        assertFalse(unflagged.contentEquals(flagged))
        val reflaged = ManifestRenamer.setApplicationBooleanFlags(
            unflagged, debuggable = true, allowBackup = true
        )
        assertTrue(reflaged.contentEquals(flagged))
    }

    @Test
    fun applicationBooleanFlagsNoopCases() {
        val manifest = syntheticCloneManifest()
        // No flags requested.
        assertTrue(
            ManifestRenamer.setApplicationBooleanFlags(manifest)
                .contentEquals(manifest)
        )
        // Garbage input is returned untouched.
        val garbage = byteArrayOf(1, 2, 3, 4)
        assertTrue(
            ManifestRenamer.setApplicationBooleanFlags(
                garbage, debuggable = true, allowBackup = true
            ).contentEquals(garbage)
        )
    }

    /**
     * Binary manifest (UTF-8 pool) with uses-permission, two providers and
     * a permission element rooted at com.example.old, for clone tests.
     */
    private fun syntheticCloneManifest(): ByteArray {
        val strings = ArrayList<String>()
        fun idx(s: String): Int {
            val existing = strings.indexOf(s)
            if (existing >= 0) return existing
            strings.add(s)
            return strings.size - 1
        }
        val uri = idx("http://schemas.android.com/apk/res/android")
        val manifestEl = idx("manifest")
        val packageAttr = idx("package")
        val oldPkg = idx("com.example.old")
        val usesPermEl = idx("uses-permission")
        val nameAttr = idx("name")
        val permName = idx("com.example.old.permission.C2D_MESSAGE")
        val providerEl = idx("provider")
        val authAttr = idx("authorities")
        val auth1 = idx("com.example.old.fileprovider;com.example.old.auth2;other.auth")
        val auth2 = idx("org.other.provider")
        val permEl = idx("permission")
        val dynPerm = idx("com.example.old.DYNAMIC_PERMISSION")
        val appEl = idx("application")

        val poolData = ByteArrayOutputStream()
        val offsets = IntArray(strings.size)
        for ((i, s) in strings.withIndex()) {
            offsets[i] = poolData.size()
            val data = s.toByteArray(Charsets.UTF_8)
            check(data.size < 0x80 && s.length < 0x80)
            poolData.write(data.size)
            poolData.write(data.size)
            poolData.write(data)
            poolData.write(0)
            while (poolData.size() % 4 != 0) poolData.write(0)
        }
        val stringsStart = 28 + strings.size * 4
        val poolSize = stringsStart + poolData.size()
        val pool = ByteArray(poolSize)
        putU16(pool, 0, 0x0001); putU16(pool, 2, 28); putU32(pool, 4, poolSize)
        putU32(pool, 8, strings.size); putU32(pool, 12, 0); putU32(pool, 16, 0x100)
        putU32(pool, 20, stringsStart); putU32(pool, 24, 0)
        for (i in strings.indices) putU32(pool, 28 + i * 4, offsets[i])
        poolData.toByteArray().copyInto(pool, stringsStart)

        fun startElement(nameIndex: Int, attrs: List<IntArray>): ByteArray {
            val b = ByteArray(36 + 20 * attrs.size)
            putU16(b, 0, 0x0102); putU16(b, 2, 16); putU32(b, 4, b.size)
            putU32(b, 8, 1); putU32(b, 16, -1); putU32(b, 20, nameIndex)
            putU16(b, 24, 20); putU16(b, 26, 20); putU16(b, 28, attrs.size)
            attrs.forEachIndexed { i, a ->
                val p = 36 + i * 20
                putU32(b, p, a[0]); putU32(b, p + 4, a[1]); putU32(b, p + 8, a[2])
                putU16(b, p + 12, 8); b[p + 15] = 3
                putU32(b, p + 16, a[4])
            }
            return b
        }
        fun endElement(nameIndex: Int): ByteArray {
            val b = ByteArray(24)
            putU16(b, 0, 0x0103); putU16(b, 2, 16); putU32(b, 4, 24)
            putU32(b, 16, -1); putU32(b, 20, nameIndex)
            return b
        }
        fun attr(ns: Int, name: Int, value: Int) = intArrayOf(ns, name, value, 3, value)

        val chunks = ArrayList<ByteArray>()
        chunks.add(pool)
        chunks.add(startElement(manifestEl, listOf(attr(-1, packageAttr, oldPkg))))
        chunks.add(startElement(usesPermEl, listOf(attr(uri, nameAttr, permName))))
        chunks.add(endElement(usesPermEl))
        chunks.add(startElement(providerEl, listOf(attr(uri, authAttr, auth1))))
        chunks.add(endElement(providerEl))
        chunks.add(startElement(providerEl, listOf(attr(uri, authAttr, auth2))))
        chunks.add(endElement(providerEl))
        chunks.add(startElement(permEl, listOf(attr(uri, nameAttr, dynPerm))))
        chunks.add(endElement(permEl))
        chunks.add(startElement(appEl, emptyList()))
        chunks.add(endElement(appEl))
        chunks.add(endElement(manifestEl))

        val total = 8 + chunks.sumOf { it.size }
        val out = ByteArray(total)
        putU16(out, 0, 0x0003); putU16(out, 2, 8); putU32(out, 4, total)
        var pos = 8
        for (chunk in chunks) {
            chunk.copyInto(out, pos)
            pos += chunk.size
        }
        return out
    }

    // PackageManager.getPackageArchiveInfo returns null for every split
    // APK, so split outputs are verified with this direct binary reader
    // instead. A split manifest has no `package` attribute and must still
    // parse as a well-formed identity.

    @Test
    fun manifestIdentityReadsPackageAttribute() {
        val manifest = syntheticRichManifest(
            utf16 = false, pkg = "com.example.app",
            appLabel = "Old Label", activityLabel = null
        )
        val identity = ManifestRenamer.manifestIdentity(manifest)
        assertNotNull(identity)
        assertEquals("com.example.app", identity!!.packageName)
        assertNull(identity.splitName)
    }

    @Test
    fun manifestIdentityReadsUtf16PackageAttribute() {
        val manifest = syntheticRichManifest(
            utf16 = true, pkg = "com.example.app",
            appLabel = "Old Label", activityLabel = null
        )
        val identity = ManifestRenamer.manifestIdentity(manifest)
        assertNotNull(identity)
        assertEquals("com.example.app", identity!!.packageName)
    }

    @Test
    fun manifestIdentityAcceptsSplitManifestWithoutPackageAttribute() {
        val manifest = syntheticRichManifest(
            utf16 = true, pkg = null,
            appLabel = "Split Label", activityLabel = null
        )
        val identity = ManifestRenamer.manifestIdentity(manifest)
        assertNotNull(identity)
        assertNull(identity!!.packageName)
        assertNull(identity.splitName)
    }

    @Test
    fun manifestIdentityRejectsNonBinaryAndTruncatedManifests() {
        assertNull(
            ManifestRenamer.manifestIdentity(
                "<manifest package=\"com.example.app\"/>".toByteArray(Charsets.UTF_8)
            )
        )
        assertNull(ManifestRenamer.manifestIdentity(byteArrayOf(1, 2, 3)))
        val manifest = syntheticRichManifest(
            utf16 = false, pkg = "com.example.app",
            appLabel = "Old Label", activityLabel = null
        )
        assertNull(ManifestRenamer.manifestIdentity(manifest.copyOf(manifest.size - 10)))
    }

    @Test
    fun renamePreservesStyledUtf8StringPool() {
        assertRenamePreservesStyledPool(utf16 = false)
    }

    @Test
    fun renamePreservesStyledUtf16StringPool() {
        assertRenamePreservesStyledPool(utf16 = true)
    }

    private fun assertRenamePreservesStyledPool(utf16: Boolean) {
        val manifest = syntheticRichManifest(
            utf16 = utf16, pkg = "com.example.app",
            appLabel = "Old Styled App", activityLabel = "Old Activity",
            styledCount = 3
        )
        val originalPool = firstStringPool(manifest)
        val originalCount = u32(originalPool, 8)
        val originalStyleCount = u32(originalPool, 12)
        val originalStringsStart = u32(originalPool, 20)
        val originalStylesStart = u32(originalPool, 24)
        assertEquals(3, originalStyleCount)
        assertTrue(originalStylesStart > originalStringsStart)
        val originalStyles = originalPool.copyOfRange(originalStylesStart, originalPool.size)
        val originalStyleOffsets = IntArray(originalStyleCount) {
            u32(originalPool, 28 + (originalCount + it) * 4)
        }
        val originalStringData = originalPool.copyOfRange(originalStringsStart, originalStylesStart)

        val newLabel = if (utf16) "تطبيق منسق" else "Styled Renamed App"
        val renamed = ManifestRenamer.rename(manifest, newLabel)
        assertValidChunkSequence(renamed)
        val renamedPool = firstStringPool(renamed)
        val newCount = u32(renamedPool, 8)
        assertEquals(originalCount + 1, newCount)
        assertEquals(originalStyleCount, u32(renamedPool, 12))
        val newStringsStart = u32(renamedPool, 20)
        assertEquals(originalStringsStart + 4, newStringsStart)
        val newStylesStart = u32(renamedPool, 24)
        assertTrue(newStylesStart > originalStylesStart)
        assertEquals(0, renamedPool.size % 4)

        // Original string offsets and string data stay byte-identical at the front.
        for (i in 0 until originalCount) {
            assertEquals(u32(originalPool, 28 + i * 4), u32(renamedPool, 28 + i * 4))
        }
        assertTrue(
            originalStringData.contentEquals(
                renamedPool.copyOfRange(newStringsStart, newStringsStart + originalStringData.size)
            )
        )
        // Style offsets keep their relative values; the style payload shifts intact.
        for (i in 0 until originalStyleCount) {
            assertEquals(
                originalStyleOffsets[i],
                u32(renamedPool, 28 + (newCount + i) * 4)
            )
        }
        val newStyles = renamedPool.copyOfRange(newStylesStart, renamedPool.size)
        assertTrue(originalStyles.contentEquals(newStyles))

        // The appended string lives in string data before the shifted style block.
        val appended = renamedPool.copyOfRange(
            newStringsStart + originalStringData.size, newStylesStart
        )
        val labelBytes = newLabel.toByteArray(if (utf16) Charsets.UTF_16LE else Charsets.UTF_8)
        assertTrue(appended.size >= labelBytes.size + 4)
        val stringDataText = if (utf16) {
            utf16Text(renamedPool.copyOfRange(newStringsStart, newStylesStart))
        } else {
            String(renamedPool.copyOfRange(newStringsStart, newStylesStart), Charsets.UTF_8)
        }
        assertTrue("new label missing from renamed pool", stringDataText.contains(newLabel))
        // AOSP rejects styled pools unless the final 12 bytes are an END span.
        for (i in 1..3) {
            assertEquals(-1, u32(renamedPool, renamedPool.size - i * 4))
        }

        // A second rename keeps the style block valid too.
        val secondLabel = if (utf16) "اسم ثان" else "Second Styled Name"
        val renamedTwice = ManifestRenamer.rename(renamed, secondLabel)
        assertValidChunkSequence(renamedTwice)
        val twicePool = firstStringPool(renamedTwice)
        assertEquals(originalStyleCount, u32(twicePool, 12))
        val twiceStylesStart = u32(twicePool, 24)
        assertTrue(twiceStylesStart > newStylesStart)
        assertTrue(originalStyles.contentEquals(twicePool.copyOfRange(twiceStylesStart, twicePool.size)))
        val twiceStringsStart = u32(twicePool, 20)
        val twiceText = if (utf16) {
            utf16Text(twicePool.copyOfRange(twiceStringsStart, twiceStylesStart))
        } else {
            String(twicePool.copyOfRange(twiceStringsStart, twiceStylesStart), Charsets.UTF_8)
        }
        assertTrue(twiceText.contains(secondLabel))
    }

    @Test
    fun renamePackagePreservesStyledPool() {
        val manifest = syntheticRichManifest(
            utf16 = false, pkg = "com.old.app",
            appLabel = "Styled App", activityLabel = null,
            styledCount = 2
        )
        val originalPool = firstStringPool(manifest)
        val originalStyles = originalPool.copyOfRange(u32(originalPool, 24), originalPool.size)
        val renamed = ManifestRenamer.renamePackage(manifest, "com.example.much.longer.package")
        assertValidChunkSequence(renamed)
        val newPool = firstStringPool(renamed)
        assertEquals(2, u32(newPool, 12))
        val newStylesStart = u32(newPool, 24)
        assertTrue(newStylesStart > u32(originalPool, 24))
        assertTrue(originalStyles.contentEquals(newPool.copyOfRange(newStylesStart, newPool.size)))
        val newStringsStart = u32(newPool, 20)
        val stringData = String(
            newPool.copyOfRange(newStringsStart, newStylesStart), Charsets.UTF_8
        )
        assertTrue(stringData.contains("com.example.much.longer.package"))
    }

    @Test
    fun renameRejectsStyledPoolWithMissingStylesStart() {
        val manifest = syntheticRichManifest(
            utf16 = false, pkg = "com.example.app",
            appLabel = "Old App", activityLabel = null
        )
        val corrupt = manifest.copyOf()
        val poolOffset = firstStringPoolOffset(corrupt)
        putU32(corrupt, poolOffset + 12, 1) // claim one style entry
        putU32(corrupt, poolOffset + 24, 0) // but drop stylesStart
        assertThrows(IllegalStateException::class.java) {
            ManifestRenamer.rename(corrupt, "New Label")
        }
    }

    private fun firstStringPoolOffset(manifest: ByteArray): Int {
        var offset = u16(manifest, 2)
        while (offset + 8 <= manifest.size) {
            val type = u16(manifest, offset)
            val size = u32(manifest, offset + 4)
            if (type == 0x0001) return offset
            if (size < 8) break
            offset += size
        }
        throw AssertionError("manifest has no string pool")
    }

    private fun firstStringPool(manifest: ByteArray): ByteArray {
        val offset = firstStringPoolOffset(manifest)
        return manifest.copyOfRange(offset, offset + u32(manifest, offset + 4))
    }

    @Test
    fun pairIpVmEncryptionGateDetectsUtf8AndUtf16Pools() {
        val marker = "com.pairip.vmencryption.KeyImportAppComponentFactory"
        assertTrue(ApkPatcher.hasPairIpVmEncryptionGate(marker.toByteArray(Charsets.UTF_8)))
        assertTrue(ApkPatcher.hasPairIpVmEncryptionGate(marker.toByteArray(Charsets.UTF_16LE)))
        val framed = byteArrayOf(0x2f.toByte(), 0x00.toByte()) +
            marker.toByteArray(Charsets.UTF_16LE) +
            byteArrayOf(0x00.toByte(), 0x00.toByte())
        assertTrue(ApkPatcher.hasPairIpVmEncryptionGate(framed))

        val legacy = "com.pairip.application.Application"
        assertFalse(ApkPatcher.hasPairIpVmEncryptionGate(legacy.toByteArray(Charsets.UTF_8)))
        assertFalse(ApkPatcher.hasPairIpVmEncryptionGate(legacy.toByteArray(Charsets.UTF_16LE)))
        assertFalse(ApkPatcher.hasPairIpVmEncryptionGate(ByteArray(0)))
    }
}

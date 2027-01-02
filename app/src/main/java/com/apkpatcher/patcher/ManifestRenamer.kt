package com.apkpatcher.patcher

import java.io.ByteArrayOutputStream

/**
 * Rewrites `android:label` attributes inside a compiled binary
 * AndroidManifest.xml so an APK can be given a new launcher name without
 * rebuilding its resources.
 *
 * The <application> label is always rewritten (and added if missing). Any
 * <activity> or <activity-alias> that declares its own label is rewritten too,
 * because launchers prefer the launcher activity's label over the application
 * label.
 *
 * The manifest string pool is append-only: existing string indices stay exactly
 * where they are, so every other chunk keeps working, and the new label is added
 * as a `TYPE_STRING` attribute value (overriding any `@string/...` reference).
 */
object ManifestRenamer {
    private const val CHUNK_STRING_POOL = 0x0001
    private const val CHUNK_RESOURCE_MAP = 0x0180
    private const val CHUNK_START_ELEMENT = 0x0102
    private const val CHUNK_END_ELEMENT = 0x0103
    private const val TYPE_STRING = 0x03
    private const val TYPE_BOOLEAN = 0x12
    private const val ATTR_LABEL_ID = 0x01010001
    private const val ATTR_NAME_ID = 0x01010003
    private const val PAIRIP_APPLICATION = "com.pairip.application.Application"
    private const val ANDROID_NS = "http://schemas.android.com/apk/res/android"
    private val PACKAGE_NAME = Regex("^[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+$")
    private const val UTF8_FLAG = 0x100
    private const val SORTED_FLAG = 0x1
    private const val NO_INDEX = -1

    private data class Chunk(val type: Int, val start: Int, val size: Int)

    data class AppClassRedirect(
        val bytes: ByteArray,
        val from: String,
        val to: String
    )

    data class PairIpManifestCleanup(
        val bytes: ByteArray,
        val removedComponents: List<String>,
        val removedAppComponentFactory: String?
    )

    /**
     * Identity attributes read from the root `<manifest>` element.
     * [packageName] is null for split APKs (only the base manifest carries
     * the application ID); [splitName] is the `android:split` config name
     * when present.
     */
    data class ManifestIdentity(
        val packageName: String?,
        val splitName: String?
    )

    fun rename(manifest: ByteArray, newLabel: String): ByteArray {
        val label = newLabel.trim()
        if (label.isEmpty()) throw IllegalStateException("New app name is empty")
        if (label.length > 200) throw IllegalStateException("New app name is too long")
        if (manifest.size < 8 || u16(manifest, 0) != 0x0003) {
            throw IllegalStateException("AndroidManifest.xml is not binary XML")
        }

        val xmlHeaderSize = u16(manifest, 2)
        if (xmlHeaderSize < 8 || xmlHeaderSize > manifest.size) {
            throw IllegalStateException("Invalid AndroidManifest.xml header")
        }

        val chunks = ArrayList<Chunk>()
        var offset = xmlHeaderSize
        while (offset + 8 <= manifest.size) {
            val type = u16(manifest, offset)
            val headerSize = u16(manifest, offset + 2)
            val size = u32(manifest, offset + 4)
            if (headerSize < 8 || size < 8 || offset + size > manifest.size) {
                throw IllegalStateException("Invalid AndroidManifest.xml chunk")
            }
            chunks.add(Chunk(type, offset, size))
            offset += size
        }

        val poolIndex = chunks.indexOfFirst { it.type == CHUNK_STRING_POOL }
        if (poolIndex < 0) throw IllegalStateException("AndroidManifest.xml has no string pool")
        val poolChunk = manifest.copyOfRange(chunks[poolIndex].start, chunks[poolIndex].start + chunks[poolIndex].size)
        val strings = decodeStrings(poolChunk)

        val mapIndex = chunks.indexOfFirst { it.type == CHUNK_RESOURCE_MAP }
        val resourceMap = if (mapIndex >= 0) {
            val mapChunk = manifest.copyOfRange(chunks[mapIndex].start, chunks[mapIndex].start + chunks[mapIndex].size)
            readResourceMap(mapChunk)
        } else {
            IntArray(0)
        }

        fun elementNameOf(index: Int): String? {
            val chunk = chunks[index]
            if (chunk.type != CHUNK_START_ELEMENT) return null
            return strings.getOrNull(elementName(manifest, chunk))
        }

        val appIndex = chunks.indices.firstOrNull { elementNameOf(it) == "application" }
            ?: throw IllegalStateException("AndroidManifest.xml has no <application> element")

        fun labelOffsetOf(index: Int): Int? {
            val chunk = chunks[index]
            val bytes = manifest.copyOfRange(chunk.start, chunk.start + chunk.size)
            return findLabelAttribute(bytes, strings, resourceMap)
        }

        val appLabelAttr = labelOffsetOf(appIndex)

        // Activities/aliases that set their own label take precedence for the
        // launcher icon, so override those labels as well. Activities without a
        // label inherit the application label and need no attribute added.
        val targetIndices = ArrayList<Int>()
        targetIndices.add(appIndex)
        val targetAttrOffsets = HashMap<Int, Int?>()
        targetAttrOffsets[appIndex] = appLabelAttr
        for (index in chunks.indices) {
            if (index == appIndex) continue
            val name = elementNameOf(index) ?: continue
            if (name != "activity" && name != "activity-alias") continue
            val attr = labelOffsetOf(index) ?: continue
            targetIndices.add(index)
            targetAttrOffsets[index] = attr
        }

        val added = ArrayList<String>()
        fun ensure(value: String): Int {
            val existing = strings.indexOf(value)
            if (existing >= 0) return existing
            val queued = added.indexOf(value)
            if (queued >= 0) return strings.size + queued
            added.add(value)
            return strings.size + added.size - 1
        }

        val labelValueIndex = ensure(label)
        val needsInsert = appLabelAttr == null
        val androidNsIndex = if (needsInsert) ensure(ANDROID_NS) else NO_INDEX
        val labelNameIndex = if (needsInsert) ensure("label") else NO_INDEX

        val newPool = if (added.isEmpty()) poolChunk else appendStrings(poolChunk, added)

        val replaced = HashMap<Int, ByteArray>()
        for (index in targetIndices) {
            val chunk = chunks[index]
            val raw = manifest.copyOfRange(chunk.start, chunk.start + chunk.size)
            replaced[index] = setLabelAttribute(
                chunk = raw,
                existingAttrOffset = targetAttrOffsets[index],
                labelValueIndex = labelValueIndex,
                labelNameIndex = labelNameIndex,
                androidNsIndex = androidNsIndex
            )
        }

        var newMap: ByteArray? = null
        var insertMapAfterPool = false
        if (needsInsert) {
            val existingMap = if (mapIndex >= 0) {
                manifest.copyOfRange(chunks[mapIndex].start, chunks[mapIndex].start + chunks[mapIndex].size)
            } else {
                null
            }
            newMap = ensureResourceMap(existingMap, labelNameIndex, ATTR_LABEL_ID)
            if (existingMap == null) {
                insertMapAfterPool = true
            }
        }

        val pieces = ArrayList<ByteArray>()
        val header = manifest.copyOfRange(0, xmlHeaderSize)
        pieces.add(header)
        for ((index, chunk) in chunks.withIndex()) {
            val bytes = when {
                index == poolIndex -> newPool
                index in replaced -> replaced.getValue(index)
                index == mapIndex && newMap != null -> newMap
                else -> manifest.copyOfRange(chunk.start, chunk.start + chunk.size)
            }
            pieces.add(bytes)
            if (index == poolIndex && insertMapAfterPool && newMap != null) {
                pieces.add(newMap)
            }
        }

        val total = pieces.sumOf { it.size }
        val headerOut = header.copyOf()
        putU32(headerOut, 4, total)
        pieces[0] = headerOut

        val out = ByteArray(total)
        var pos = 0
        for (piece in pieces) {
            piece.copyInto(out, pos)
            pos += piece.size
        }
        return out
    }

    /**
     * Validates an Android package/application ID. Returns null when valid,
     * otherwise a user-facing reason. The rewrite changes only the manifest's
     * package attribute; code that hardcodes the old package or checks its
     * signing certificate can still reject the result.
     */
    fun packageNameError(value: String): String? {
        val pkg = value.trim()
        if (pkg.isEmpty()) return "Package ID is empty"
        if (pkg.length > 200) return "Package ID is too long"
        if (!PACKAGE_NAME.matches(pkg)) {
            return "Use a Java-style package name like com.example.app (at least two segments, each starting with a letter)."
        }
        return null
    }

    /**
     * Reads the `package` / `android:split` attributes of the root
     * `<manifest>` element from a compiled binary manifest. Returns null
     * when the bytes are not well-formed binary XML (bad header, chunks
     * that do not tile the file exactly, no string pool, or no `<manifest>`
     * element). A split APK manifest with no `package` attribute is
     * well-formed and returns an identity with a null package name.
     *
     * This exists because `PackageManager.getPackageArchiveInfo()` returns
     * null for every split APK (it can only parse the base APK), so split
     * outputs cannot be verified through PackageManager alone.
     */
    fun manifestIdentity(manifest: ByteArray): ManifestIdentity? {
        if (manifest.size < 8 || u16(manifest, 0) != 0x0003) return null
        val xmlHeaderSize = u16(manifest, 2)
        if (xmlHeaderSize < 8 || xmlHeaderSize > manifest.size) return null
        return try {
            val chunks = ArrayList<Chunk>()
            var offset = xmlHeaderSize
            while (offset + 8 <= manifest.size) {
                val type = u16(manifest, offset)
                val headerSize = u16(manifest, offset + 2)
                val size = u32(manifest, offset + 4)
                if (headerSize < 8 || size < 8 || offset + size > manifest.size) return null
                chunks.add(Chunk(type, offset, size))
                offset += size
            }
            if (offset != manifest.size) return null

            val poolIndex = chunks.indexOfFirst { it.type == CHUNK_STRING_POOL }
            if (poolIndex < 0) return null
            val poolChunk = manifest.copyOfRange(
                chunks[poolIndex].start,
                chunks[poolIndex].start + chunks[poolIndex].size
            )
            val strings = decodeStrings(poolChunk)

            fun elementNameAt(index: Int): String? {
                val chunk = chunks[index]
                if (chunk.type != CHUNK_START_ELEMENT) return null
                return strings.getOrNull(elementName(manifest, chunk))
            }

            val manifestIndex = chunks.indices.firstOrNull { elementNameAt(it) == "manifest" }
                ?: return null
            val manifestChunk = manifest.copyOfRange(
                chunks[manifestIndex].start,
                chunks[manifestIndex].start + chunks[manifestIndex].size
            )
            val packageName = findPackageAttribute(manifestChunk, strings)
                ?.let { attributeStringValue(manifestChunk, it, strings) }
            val splitName = findPlainAttribute(
                manifestChunk, strings, "split", androidNsAllowed = true
            )?.let { attributeStringValue(manifestChunk, it, strings) }
            ManifestIdentity(
                packageName = packageName?.takeIf { it.isNotBlank() },
                splitName = splitName?.takeIf { it.isNotBlank() }
            )
        } catch (_: Throwable) {
            null
        }
    }

    /**
     * Rewrites the `package` attribute of the <manifest> element. This changes
     * the application ID Android uses for installation and `getPackageName()`;
     * it does not rewrite references to the old ID inside code or resources.
     *
     * For side-by-side (cloned) installs it also rewrites the other
     * install-time identities that would otherwise collide with the
     * original app: `<provider android:authorities>` values rooted at the
     * old package (INSTALL_FAILED_CONFLICTING_PROVIDER) and
     * `<permission>` / `<uses-permission>` / `<permission-tree>` names
     * rooted at the old package (duplicate/conflicting permission
     * definitions). Values that are resource references rather than
     * literals, and authorities not rooted at the old package, are left
     * untouched.
     */
    fun renamePackage(manifest: ByteArray, newPackage: String): ByteArray {
        val pkg = newPackage.trim()
        packageNameError(pkg)?.let { throw IllegalStateException(it) }
        if (manifest.size < 8 || u16(manifest, 0) != 0x0003) {
            throw IllegalStateException("AndroidManifest.xml is not binary XML")
        }
        val xmlHeaderSize = u16(manifest, 2)
        if (xmlHeaderSize < 8 || xmlHeaderSize > manifest.size) {
            throw IllegalStateException("Invalid AndroidManifest.xml header")
        }
        val chunks = ArrayList<Chunk>()
        var offset = xmlHeaderSize
        while (offset + 8 <= manifest.size) {
            val type = u16(manifest, offset)
            val headerSize = u16(manifest, offset + 2)
            val size = u32(manifest, offset + 4)
            if (headerSize < 8 || size < 8 || offset + size > manifest.size) {
                throw IllegalStateException("Invalid AndroidManifest.xml chunk")
            }
            chunks.add(Chunk(type, offset, size))
            offset += size
        }

        val poolIndex = chunks.indexOfFirst { it.type == CHUNK_STRING_POOL }
        if (poolIndex < 0) throw IllegalStateException("AndroidManifest.xml has no string pool")
        val poolChunk = manifest.copyOfRange(
            chunks[poolIndex].start,
            chunks[poolIndex].start + chunks[poolIndex].size
        )
        val strings = decodeStrings(poolChunk)

        fun elementNameAt(index: Int): String? {
            val chunk = chunks[index]
            if (chunk.type != CHUNK_START_ELEMENT) return null
            return strings.getOrNull(elementName(manifest, chunk))
        }

        val manifestIndex = chunks.indices.firstOrNull { elementNameAt(it) == "manifest" }
            ?: throw IllegalStateException("AndroidManifest.xml has no <manifest> element")
        val manifestChunk = manifest.copyOfRange(
            chunks[manifestIndex].start,
            chunks[manifestIndex].start + chunks[manifestIndex].size
        )
        // Split APKs usually have no package attribute; leave such manifests
        // untouched (only the base manifest carries the application ID).
        val attrOffset = findPackageAttribute(manifestChunk, strings)
            ?: return manifest
        val oldPackage = attributeStringValue(manifestChunk, attrOffset, strings)

        // Attribute rewrites: (chunk index, attribute offset in chunk, new value).
        val rewrites = ArrayList<Triple<Int, Int, String>>()
        rewrites.add(Triple(manifestIndex, attrOffset, pkg))
        if (!oldPackage.isNullOrBlank()) {
            for ((index, chunk) in chunks.withIndex()) {
                if (chunk.type != CHUNK_START_ELEMENT) continue
                val element = elementNameAt(index) ?: continue
                val chunkBytes = manifest.copyOfRange(chunk.start, chunk.start + chunk.size)
                when (element) {
                    "provider" -> {
                        val off = findPlainAttribute(
                            chunkBytes, strings, "authorities", androidNsAllowed = true
                        ) ?: continue
                        val value = attributeStringValue(chunkBytes, off, strings) ?: continue
                        val rewritten = rewriteAuthorities(value, oldPackage, pkg)
                        if (rewritten != value) rewrites.add(Triple(index, off, rewritten))
                    }
                    "permission", "uses-permission", "permission-tree" -> {
                        val off = findPlainAttribute(
                            chunkBytes, strings, "name", androidNsAllowed = true
                        ) ?: continue
                        val value = attributeStringValue(chunkBytes, off, strings) ?: continue
                        if (value == oldPackage || value.startsWith("$oldPackage.")) {
                            rewrites.add(
                                Triple(index, off, pkg + value.removePrefix(oldPackage))
                            )
                        }
                    }
                }
            }
        }

        val added = ArrayList<String>()
        fun ensureIndex(value: String): Int {
            val existing = strings.indexOf(value)
            if (existing >= 0) return existing
            val queued = added.indexOf(value)
            if (queued >= 0) return strings.size + queued
            added.add(value)
            return strings.size + added.size - 1
        }
        val replacedChunks = HashMap<Int, ByteArray>()
        for ((chunkIndex, off, newValue) in rewrites) {
            val base = replacedChunks[chunkIndex] ?: manifest.copyOfRange(
                chunks[chunkIndex].start,
                chunks[chunkIndex].start + chunks[chunkIndex].size
            )
            replacedChunks[chunkIndex] = setStringAttribute(base, off, ensureIndex(newValue))
        }
        val newPool = if (added.isEmpty()) poolChunk else appendStrings(poolChunk, added)

        val header = manifest.copyOfRange(0, xmlHeaderSize)
        val pieces = ArrayList<ByteArray>(chunks.size + 1)
        pieces.add(header)
        for ((index, chunk) in chunks.withIndex()) {
            val bytes = when {
                index == poolIndex -> newPool
                index in replacedChunks -> replacedChunks.getValue(index)
                else -> manifest.copyOfRange(chunk.start, chunk.start + chunk.size)
            }
            pieces.add(bytes)
        }
        val total = pieces.sumOf { it.size }
        val headerOut = header.copyOf()
        putU32(headerOut, 4, total)
        pieces[0] = headerOut
        val out = ByteArray(total)
        var pos = 0
        for (piece in pieces) {
            piece.copyInto(out, pos)
            pos += piece.size
        }
        return out
    }

    /**
     * Sets boolean attributes on the `<application>` element (e.g.
     * `android:debuggable`, `android:allowBackup`) to the requested values,
     * inserting the attribute when absent (string-pool appends via the same
     * append-only rebuild as [renamePackage]) and rewriting the typed value
     * in place (TYPE_BOOLEAN, data -1/0) when present. Null flags are left
     * alone. Returns the original bytes unchanged when nothing needs to
     * change or the manifest cannot be parsed — callers compare bytes to
     * decide whether anything was applied.
     */
    fun setApplicationBooleanFlags(
        manifest: ByteArray,
        debuggable: Boolean? = null,
        allowBackup: Boolean? = null,
        usesCleartextTraffic: Boolean? = null
    ): ByteArray {
        return try {
        val flags = ArrayList<Pair<String, Boolean>>()
        if (debuggable != null) flags.add("debuggable" to debuggable)
        if (allowBackup != null) flags.add("allowBackup" to allowBackup)
        if (usesCleartextTraffic != null) flags.add("usesCleartextTraffic" to usesCleartextTraffic)
        if (flags.isEmpty()) return manifest
        if (manifest.size < 8 || u16(manifest, 0) != 0x0003) return manifest
        val xmlHeaderSize = u16(manifest, 2)
        if (xmlHeaderSize < 8 || xmlHeaderSize > manifest.size) return manifest

        val chunks = ArrayList<Chunk>()
        var offset = xmlHeaderSize
        while (offset + 8 <= manifest.size) {
            val type = u16(manifest, offset)
            val headerSize = u16(manifest, offset + 2)
            val size = u32(manifest, offset + 4)
            if (headerSize < 8 || size < 8 || offset + size > manifest.size) return manifest
            chunks.add(Chunk(type, offset, size))
            offset += size
        }

        val poolIndex = chunks.indexOfFirst { it.type == CHUNK_STRING_POOL }
        if (poolIndex < 0) return manifest
        val poolChunk = manifest.copyOfRange(
            chunks[poolIndex].start,
            chunks[poolIndex].start + chunks[poolIndex].size
        )
        val strings = decodeStrings(poolChunk)

        fun elementNameAt(index: Int): String? {
            val chunk = chunks[index]
            if (chunk.type != CHUNK_START_ELEMENT) return null
            return strings.getOrNull(elementName(manifest, chunk))
        }

        val appIndex = chunks.indices.firstOrNull { elementNameAt(it) == "application" }
            ?: return manifest

        val added = ArrayList<String>()
        fun ensureIndex(value: String): Int {
            val existing = strings.indexOf(value)
            if (existing >= 0) return existing
            val queued = added.indexOf(value)
            if (queued >= 0) return strings.size + queued
            added.add(value)
            return strings.size + added.size - 1
        }

        var appChunk = manifest.copyOfRange(
            chunks[appIndex].start,
            chunks[appIndex].start + chunks[appIndex].size
        )
        var changed = false
        for ((attrName, value) in flags) {
            val existing = findPlainAttribute(appChunk, strings, attrName, androidNsAllowed = true)
            if (existing != null) {
                val current = booleanAttributeValue(appChunk, existing, strings)
                if (current != value) {
                    appChunk = setBooleanAttribute(appChunk, existing, value)
                    changed = true
                }
            } else {
                val nameIndex = ensureIndex(attrName)
                val nsIndex = ensureIndex(ANDROID_NS)
                appChunk = insertBooleanAttribute(appChunk, nameIndex, nsIndex, value)
                changed = true
            }
        }
        if (!changed) return manifest

        val newPool = if (added.isEmpty()) poolChunk else appendStrings(poolChunk, added)
        val header = manifest.copyOfRange(0, xmlHeaderSize)
        val pieces = ArrayList<ByteArray>(chunks.size + 1)
        pieces.add(header)
        for ((index, chunk) in chunks.withIndex()) {
            val bytes = when {
                index == poolIndex -> newPool
                index == appIndex -> appChunk
                else -> manifest.copyOfRange(chunk.start, chunk.start + chunk.size)
            }
            pieces.add(bytes)
        }
        val total = pieces.sumOf { it.size }
        val headerOut = header.copyOf()
        putU32(headerOut, 4, total)
        pieces[0] = headerOut
        val out = ByteArray(total)
        var pos = 0
        for (piece in pieces) {
            piece.copyInto(out, pos)
            pos += piece.size
        }
        out
        } catch (_: Throwable) {
            manifest
        }
    }

    /** Current boolean value of an attribute record, or null if not boolean-shaped. */
    private fun booleanAttributeValue(chunk: ByteArray, off: Int, strings: List<String>): Boolean? {
        val dataType = chunk[off + 15].toInt() and 0xFF
        return when (dataType) {
            TYPE_BOOLEAN -> u32(chunk, off + 16) != 0
            TYPE_STRING -> {
                val idx = u32(chunk, off + 16)
                when (strings.getOrNull(idx)?.lowercase()) {
                    "true" -> true
                    "false" -> false
                    else -> null
                }
            }
            else -> null
        }
    }

    private fun writeBooleanTypedValue(out: ByteArray, off: Int, value: Boolean) {
        putU32(out, off + 8, -1) // rawValue: none for typed booleans
        putU16(out, off + 12, 8)
        out[off + 14] = 0
        out[off + 15] = TYPE_BOOLEAN.toByte()
        putU32(out, off + 16, if (value) -1 else 0)
    }

    private fun setBooleanAttribute(chunk: ByteArray, off: Int, value: Boolean): ByteArray {
        val out = chunk.copyOf()
        writeBooleanTypedValue(out, off, value)
        return out
    }

    private fun insertBooleanAttribute(
        chunk: ByteArray,
        nameIndex: Int,
        androidNsIndex: Int,
        value: Boolean
    ): ByteArray {
        val ext = chunkAttrExtOffset(chunk)
        val attrStartRel = u16(chunk, ext + 8)
        val attrSize = attributeSize(chunk, ext)
        val attrCount = u16(chunk, ext + 12)
        val insertAt = ext + attrStartRel + attrCount * attrSize
        if (insertAt < ext || insertAt > chunk.size) {
            throw IllegalStateException("Invalid <application> attribute table")
        }
        val out = ByteArray(chunk.size + attrSize)
        chunk.copyInto(out, 0, 0, insertAt)
        val attr = ByteArray(attrSize)
        putU32(attr, 0, androidNsIndex)
        putU32(attr, 4, nameIndex)
        writeBooleanTypedValue(attr, 0, value)
        attr.copyInto(out, insertAt)
        val tailLen = chunk.size - insertAt
        if (tailLen > 0) chunk.copyInto(out, insertAt + attrSize, insertAt, chunk.size)
        putU16(out, ext + 12, attrCount + 1)
        putU32(out, 4, out.size)
        return out
    }

    /**
     * Redirects `<application android:name="com.pairip.application.Application">`
     * to the real app-owned Application class that the PairIP shell extends.
     * Returns null when the manifest does not use the PairIP shell as its
     * application class, or when the replacement is blank.
     */
    fun redirectPairIpApplication(
        manifest: ByteArray,
        replacement: String
    ): AppClassRedirect? {
        val newName = replacement.trim()
        if (newName.isEmpty()) return null
        if (manifest.size < 8 || u16(manifest, 0) != 0x0003) return null
        val xmlHeaderSize = u16(manifest, 2)
        if (xmlHeaderSize < 8 || xmlHeaderSize > manifest.size) return null

        val chunks = ArrayList<Chunk>()
        var offset = xmlHeaderSize
        while (offset + 8 <= manifest.size) {
            val type = u16(manifest, offset)
            val headerSize = u16(manifest, offset + 2)
            val size = u32(manifest, offset + 4)
            if (headerSize < 8 || size < 8 || offset + size > manifest.size) return null
            chunks.add(Chunk(type, offset, size))
            offset += size
        }

        val poolIndex = chunks.indexOfFirst { it.type == CHUNK_STRING_POOL }
        if (poolIndex < 0) return null
        val poolChunk = manifest.copyOfRange(
            chunks[poolIndex].start,
            chunks[poolIndex].start + chunks[poolIndex].size
        )
        val strings = try {
            decodeStrings(poolChunk)
        } catch (_: Throwable) {
            return null
        }

        val mapIndex = chunks.indexOfFirst { it.type == CHUNK_RESOURCE_MAP }
        val resourceMap = if (mapIndex >= 0) {
            val mapChunk = manifest.copyOfRange(
                chunks[mapIndex].start,
                chunks[mapIndex].start + chunks[mapIndex].size
            )
            readResourceMap(mapChunk)
        } else {
            IntArray(0)
        }

        fun elementNameAt(index: Int): String? {
            val chunk = chunks[index]
            if (chunk.type != CHUNK_START_ELEMENT) return null
            return strings.getOrNull(elementName(manifest, chunk))
        }

        val appIndex = chunks.indices.firstOrNull { elementNameAt(it) == "application" }
            ?: return null
        val appChunk = manifest.copyOfRange(
            chunks[appIndex].start,
            chunks[appIndex].start + chunks[appIndex].size
        )
        val attrOffset = findApplicationNameAttribute(appChunk, strings, resourceMap)
            ?: return null

        val rawValue = u32(appChunk, attrOffset + 8)
        val valueType = appChunk[attrOffset + 15].toInt() and 0xFF
        val typedValue = u32(appChunk, attrOffset + 16)
        val valueIndex = if (valueType == TYPE_STRING) typedValue else rawValue
        val current = strings.getOrNull(valueIndex) ?: return null
        if (current != PAIRIP_APPLICATION) return null

        val existing = strings.indexOf(newName)
        val added = if (existing >= 0) emptyList() else listOf(newName)
        val newValueIndex = if (existing >= 0) existing else strings.size
        val newPool = if (added.isEmpty()) poolChunk else appendStrings(poolChunk, added)
        val newApp = setStringAttribute(appChunk, attrOffset, newValueIndex)

        val header = manifest.copyOfRange(0, xmlHeaderSize)
        val pieces = ArrayList<ByteArray>(chunks.size + 1)
        pieces.add(header)
        for ((index, chunk) in chunks.withIndex()) {
            val bytes = when {
                index == poolIndex -> newPool
                index == appIndex -> newApp
                else -> manifest.copyOfRange(chunk.start, chunk.start + chunk.size)
            }
            pieces.add(bytes)
        }
        val total = pieces.sumOf { it.size }
        val headerOut = header.copyOf()
        putU32(headerOut, 4, total)
        pieces[0] = headerOut
        val out = ByteArray(total)
        var pos = 0
        for (piece in pieces) {
            piece.copyInto(out, pos)
            pos += piece.size
        }
        return AppClassRedirect(out, current, newName)
    }

    /**
     * Removes PairIP's manifest startup components (`provider`, `activity`,
     * `activity-alias`, `service`, `receiver` whose `android:name` starts with
     * `com.pairip.`) and strips a PairIP `android:appComponentFactory`
     * attribute from `<application>`.
     *
     * Modern PairIP declares `com.pairip.InitContextProvider` and/or
     * `com.pairip.licensecheck.LicenseContentProvider` so its checks run
     * before `Application.onCreate()`, and can install
     * `com.pairip.vmencryption.KeyImportAppComponentFactory` to swap real
     * components for placeholders. Removing those declarations leaves the
     * app-owned components untouched. Returns null when there is nothing to
     * remove.
     */
    fun stripPairIpComponents(manifest: ByteArray): PairIpManifestCleanup? {
        if (manifest.size < 8 || u16(manifest, 0) != 0x0003) return null
        val xmlHeaderSize = u16(manifest, 2)
        if (xmlHeaderSize < 8 || xmlHeaderSize > manifest.size) return null

        val chunks = ArrayList<Chunk>()
        var offset = xmlHeaderSize
        while (offset + 8 <= manifest.size) {
            val type = u16(manifest, offset)
            val headerSize = u16(manifest, offset + 2)
            val size = u32(manifest, offset + 4)
            if (headerSize < 8 || size < 8 || offset + size > manifest.size) return null
            chunks.add(Chunk(type, offset, size))
            offset += size
        }

        val poolIndex = chunks.indexOfFirst { it.type == CHUNK_STRING_POOL }
        if (poolIndex < 0) return null
        val poolChunk = manifest.copyOfRange(
            chunks[poolIndex].start,
            chunks[poolIndex].start + chunks[poolIndex].size
        )
        val strings = try {
            decodeStrings(poolChunk)
        } catch (_: Throwable) {
            return null
        }

        val mapIndex = chunks.indexOfFirst { it.type == CHUNK_RESOURCE_MAP }
        val resourceMap = if (mapIndex >= 0) {
            val mapChunk = manifest.copyOfRange(
                chunks[mapIndex].start,
                chunks[mapIndex].start + chunks[mapIndex].size
            )
            try {
                readResourceMap(mapChunk)
            } catch (_: Throwable) {
                return null
            }
        } else {
            IntArray(0)
        }

        fun elementNameAt(index: Int): String? {
            val chunk = chunks[index]
            if (chunk.type != CHUNK_START_ELEMENT) return null
            return strings.getOrNull(elementName(manifest, chunk))
        }

        val appIndex = chunks.indices.firstOrNull { elementNameAt(it) == "application" }
            ?: return null
        val appChunk = manifest.copyOfRange(
            chunks[appIndex].start,
            chunks[appIndex].start + chunks[appIndex].size
        )

        var removedFactory: String? = null
        var newAppChunk = appChunk
        val factoryAttr = findAndroidAttribute(
            appChunk, strings, resourceMap, "appComponentFactory", 0
        )
        if (factoryAttr != null) {
            val factoryValue = attributeStringValue(appChunk, factoryAttr, strings)
            if (factoryValue != null && factoryValue.startsWith("com.pairip.")) {
                removedFactory = factoryValue
                newAppChunk = removeAttributeAt(appChunk, factoryAttr)
            }
        }

        val componentTags = setOf(
            "activity", "activity-alias", "provider", "service", "receiver"
        )
        val removed = BooleanArray(chunks.size)
        val removedComponents = ArrayList<String>()
        var depth = 0
        var removing = false
        var skipDepth = 0

        for (index in appIndex until chunks.size) {
            val chunk = chunks[index]
            val isStart = chunk.type == CHUNK_START_ELEMENT
            val isEnd = chunk.type == CHUNK_END_ELEMENT
            if (index == appIndex) {
                depth = 1
                continue
            }
            if (removing) {
                removed[index] = true
                if (isStart) {
                    skipDepth++
                } else if (isEnd) {
                    skipDepth--
                    if (skipDepth == 0) removing = false
                }
                continue
            }
            if (isStart) {
                if (depth == 1) {
                    val tag = elementNameAt(index)
                    if (tag != null && tag in componentTags) {
                        val componentName = androidStringAttribute(
                            manifest, chunk, strings, resourceMap, "name", ATTR_NAME_ID
                        )
                        if (componentName != null && componentName.startsWith("com.pairip.")) {
                            removed[index] = true
                            removedComponents.add(componentName)
                            removing = true
                            skipDepth = 1
                            continue
                        }
                    }
                }
                depth++
            } else if (isEnd) {
                depth--
                if (depth <= 0) break
            }
        }

        if (removedComponents.isEmpty() && removedFactory == null) return null

        val pieces = ArrayList<ByteArray>()
        val header = manifest.copyOfRange(0, xmlHeaderSize)
        pieces.add(header)
        for ((index, chunk) in chunks.withIndex()) {
            if (removed[index]) continue
            val bytes = if (index == appIndex) {
                newAppChunk
            } else {
                manifest.copyOfRange(chunk.start, chunk.start + chunk.size)
            }
            pieces.add(bytes)
        }

        val total = pieces.sumOf { it.size }
        val headerOut = header.copyOf()
        putU32(headerOut, 4, total)
        pieces[0] = headerOut
        val out = ByteArray(total)
        var pos = 0
        for (piece in pieces) {
            piece.copyInto(out, pos)
            pos += piece.size
        }
        return PairIpManifestCleanup(
            bytes = out,
            removedComponents = removedComponents,
            removedAppComponentFactory = removedFactory
        )
    }

    // ---------------------------------------------------------------------
    // Manifest element / attribute editing
    // ---------------------------------------------------------------------

    private fun elementName(data: ByteArray, chunk: Chunk): Int {
        val base = chunk.start
        val nodeHeader = u16(data, base + 2)
        if (nodeHeader < 16 || nodeHeader + 8 > chunk.size) return -1
        return u32(data, base + nodeHeader + 4)
    }

    private fun androidStringAttribute(
        data: ByteArray,
        chunk: Chunk,
        strings: List<String>,
        resourceMap: IntArray,
        name: String,
        resId: Int
    ): String? {
        val bytes = data.copyOfRange(chunk.start, chunk.start + chunk.size)
        val attr = findAndroidAttribute(bytes, strings, resourceMap, name, resId) ?: return null
        return attributeStringValue(bytes, attr, strings)
    }

    private fun findAndroidAttribute(
        chunk: ByteArray,
        strings: List<String>,
        resourceMap: IntArray,
        name: String,
        resId: Int
    ): Int? {
        val ext = chunkAttrExtOffset(chunk)
        val attrStartRel = u16(chunk, ext + 8)
        val attrSize = attributeSize(chunk, ext)
        val attrCount = u16(chunk, ext + 12)
        val attrsBase = ext + attrStartRel
        if (attrsBase < ext || attrCount < 0) return null
        for (i in 0 until attrCount) {
            val p = attrsBase + i * attrSize
            if (p + 20 > chunk.size) break
            val nsIndex = u32(chunk, p)
            val nameIndex = u32(chunk, p + 4)
            val attrName = strings.getOrNull(nameIndex).orEmpty()
            val ns = strings.getOrNull(nsIndex).orEmpty()
            val attrResId = if (nameIndex in resourceMap.indices) resourceMap[nameIndex] else 0
            val nameMatch = attrName == name || (resId != 0 && attrResId == resId)
            val nsMatch = ns == ANDROID_NS || ns.isEmpty() || (resId != 0 && attrResId == resId)
            if (nameMatch && nsMatch) return p
        }
        return null
    }

    private fun attributeStringValue(
        chunk: ByteArray,
        attrOffset: Int,
        strings: List<String>
    ): String? {
        if (attrOffset < 0 || attrOffset + 20 > chunk.size) return null
        val rawValue = u32(chunk, attrOffset + 8)
        val valueType = chunk[attrOffset + 15].toInt() and 0xFF
        val typedValue = u32(chunk, attrOffset + 16)
        val valueIndex = if (valueType == TYPE_STRING) typedValue else rawValue
        return strings.getOrNull(valueIndex)
    }

    private fun removeAttributeAt(chunk: ByteArray, attrOffset: Int): ByteArray {
        val ext = chunkAttrExtOffset(chunk)
        val attrStartRel = u16(chunk, ext + 8)
        val attrSize = attributeSize(chunk, ext)
        val attrCount = u16(chunk, ext + 12)
        val attrsBase = ext + attrStartRel
        if (attrSize <= 0 || attrOffset < attrsBase || attrOffset >= chunk.size) return chunk
        val index = (attrOffset - attrsBase) / attrSize
        if (index < 0 || index >= attrCount) return chunk

        val out = ByteArray(chunk.size - attrSize)
        chunk.copyInto(out, 0, 0, attrOffset)
        if (attrOffset + attrSize < chunk.size) {
            chunk.copyInto(out, attrOffset, attrOffset + attrSize, chunk.size)
        }
        putU16(out, ext + 12, attrCount - 1)
        val removedIndex = index + 1
        for (slot in intArrayOf(ext + 14, ext + 16, ext + 18)) {
            val value = u16(out, slot)
            if (value == removedIndex) {
                putU16(out, slot, 0)
            } else if (value > removedIndex) {
                putU16(out, slot, value - 1)
            }
        }
        putU32(out, 4, out.size)
        return out
    }

    private fun findApplicationNameAttribute(
        chunk: ByteArray,
        strings: List<String>,
        resourceMap: IntArray
    ): Int? {
        val ext = chunkAttrExtOffset(chunk)
        val attrStartRel = u16(chunk, ext + 8)
        val attrSize = attributeSize(chunk, ext)
        val attrCount = u16(chunk, ext + 12)
        val attrsBase = ext + attrStartRel
        if (attrsBase < ext || attrCount < 0) return null
        for (i in 0 until attrCount) {
            val p = attrsBase + i * attrSize
            if (p + 20 > chunk.size) break
            val nsIndex = u32(chunk, p)
            val nameIndex = u32(chunk, p + 4)
            val name = strings.getOrNull(nameIndex).orEmpty()
            val ns = strings.getOrNull(nsIndex).orEmpty()
            val resId = if (nameIndex in resourceMap.indices) resourceMap[nameIndex] else 0
            if ((name == "name" || resId == ATTR_NAME_ID) &&
                (ns == ANDROID_NS || resId == ATTR_NAME_ID)
            ) {
                return p
            }
        }
        return null
    }

    private fun findLabelAttribute(
        chunk: ByteArray,
        strings: List<String>,
        resourceMap: IntArray
    ): Int? {
        val ext = chunkAttrExtOffset(chunk)
        val attrStartRel = u16(chunk, ext + 8)
        val attrSize = attributeSize(chunk, ext)
        val attrCount = u16(chunk, ext + 12)
        val attrsBase = ext + attrStartRel
        if (attrsBase < ext || attrCount < 0) return null
        for (i in 0 until attrCount) {
            val p = attrsBase + i * attrSize
            if (p + 20 > chunk.size) break
            val nsIndex = u32(chunk, p)
            val nameIndex = u32(chunk, p + 4)
            val name = strings.getOrNull(nameIndex).orEmpty()
            val ns = strings.getOrNull(nsIndex).orEmpty()
            val resId = if (nameIndex in resourceMap.indices) resourceMap[nameIndex] else 0
            if ((name == "label" || resId == ATTR_LABEL_ID) &&
                (ns == ANDROID_NS || resId == ATTR_LABEL_ID)
            ) {
                return p
            }
        }
        return null
    }

    private fun setLabelAttribute(
        chunk: ByteArray,
        existingAttrOffset: Int?,
        labelValueIndex: Int,
        labelNameIndex: Int,
        androidNsIndex: Int
    ): ByteArray {
        if (existingAttrOffset != null) {
            val out = chunk.copyOf()
            putU32(out, existingAttrOffset + 8, labelValueIndex)
            putU16(out, existingAttrOffset + 12, 8)
            out[existingAttrOffset + 14] = 0
            out[existingAttrOffset + 15] = TYPE_STRING.toByte()
            putU32(out, existingAttrOffset + 16, labelValueIndex)
            return out
        }

        val ext = chunkAttrExtOffset(chunk)
        val attrStartRel = u16(chunk, ext + 8)
        val attrSize = attributeSize(chunk, ext)
        val attrCount = u16(chunk, ext + 12)
        val insertAt = ext + attrStartRel + attrCount * attrSize
        if (insertAt < ext || insertAt > chunk.size) {
            throw IllegalStateException("Invalid <application> attribute table")
        }

        val out = ByteArray(chunk.size + attrSize)
        chunk.copyInto(out, 0, 0, insertAt)
        if (insertAt + attrSize <= out.size) {
            val attr = ByteArray(attrSize)
            putU32(attr, 0, androidNsIndex)
            putU32(attr, 4, labelNameIndex)
            putU32(attr, 8, labelValueIndex)
            putU16(attr, 12, 8)
            attr[14] = 0
            attr[15] = TYPE_STRING.toByte()
            putU32(attr, 16, labelValueIndex)
            attr.copyInto(out, insertAt)
        }
        val tailLen = chunk.size - insertAt
        if (tailLen > 0) chunk.copyInto(out, insertAt + attrSize, insertAt, chunk.size)
        putU16(out, ext + 12, attrCount + 1)
        putU32(out, 4, out.size)
        return out
    }

    private fun findPackageAttribute(chunk: ByteArray, strings: List<String>): Int? =
        findPlainAttribute(chunk, strings, "package", androidNsAllowed = false)

    /**
     * Finds a no-namespace attribute by name in a start-element chunk.
     * [androidNsAllowed] also accepts the `http://schemas.android.com/apk/res/android`
     * namespace (used by `android:split` on split manifests).
     */
    private fun findPlainAttribute(
        chunk: ByteArray,
        strings: List<String>,
        name: String,
        androidNsAllowed: Boolean
    ): Int? {
        val ext = chunkAttrExtOffset(chunk)
        val attrStartRel = u16(chunk, ext + 8)
        val attrSize = attributeSize(chunk, ext)
        val attrCount = u16(chunk, ext + 12)
        val attrsBase = ext + attrStartRel
        if (attrsBase < ext || attrCount < 0) return null
        for (i in 0 until attrCount) {
            val p = attrsBase + i * attrSize
            if (p + 20 > chunk.size) break
            val nsIndex = u32(chunk, p)
            val nameIndex = u32(chunk, p + 4)
            val attrName = strings.getOrNull(nameIndex).orEmpty()
            val ns = strings.getOrNull(nsIndex).orEmpty()
            val nsMatch = ns.isEmpty() || (androidNsAllowed && ns == ANDROID_NS)
            if (attrName == name && nsMatch) return p
        }
        return null
    }

    /**
     * Rewrites each `;`-separated authority rooted at [oldPackage] to the
     * new package (e.g. `com.example.old.fileprovider` →
     * `com.example.new.fileprovider` for a clone), leaving other
     * authorities untouched.
     */
    private fun rewriteAuthorities(value: String, oldPackage: String, newPackage: String): String =
        value.split(';').joinToString(";") { token ->
            val trimmed = token.trim()
            when {
                trimmed == oldPackage -> newPackage
                trimmed.startsWith("$oldPackage.") ->
                    newPackage + trimmed.removePrefix(oldPackage)
                else -> token
            }
        }

    private fun setStringAttribute(chunk: ByteArray, attrOffset: Int, valueIndex: Int): ByteArray {
        val out = chunk.copyOf()
        putU32(out, attrOffset + 8, valueIndex)
        putU16(out, attrOffset + 12, 8)
        out[attrOffset + 14] = 0
        out[attrOffset + 15] = TYPE_STRING.toByte()
        putU32(out, attrOffset + 16, valueIndex)
        return out
    }

    private fun chunkAttrExtOffset(chunk: ByteArray): Int {
        val nodeHeader = u16(chunk, 2)
        if (nodeHeader + 20 > chunk.size) throw IllegalStateException("Invalid start element chunk")
        return nodeHeader
    }

    private fun attributeSize(chunk: ByteArray, ext: Int): Int {
        val size = u16(chunk, ext + 10)
        return if (size >= 20) size else 20
    }

    private fun readResourceMap(chunk: ByteArray): IntArray {
        val headerSize = u16(chunk, 2)
        val count = (chunk.size - headerSize) / 4
        if (count < 0) return IntArray(0)
        return IntArray(count) { i -> u32(chunk, headerSize + i * 4) }
    }

    private fun ensureResourceMap(
        existing: ByteArray?,
        nameIndex: Int,
        resId: Int
    ): ByteArray {
        if (existing == null) {
            val count = nameIndex + 1
            val out = ByteArray(8 + count * 4)
            putU16(out, 0, CHUNK_RESOURCE_MAP)
            putU16(out, 2, 8)
            putU32(out, 4, out.size)
            putU32(out, 8 + nameIndex * 4, resId)
            return out
        }
        val headerSize = u16(existing, 2)
        val oldCount = ((existing.size - headerSize) / 4).coerceAtLeast(0)
        val newCount = maxOf(oldCount, nameIndex + 1)
        val out = ByteArray(headerSize + newCount * 4)
        existing.copyInto(out, 0, 0, minOf(existing.size, out.size))
        putU32(out, 4, out.size)
        putU32(out, headerSize + nameIndex * 4, resId)
        return out
    }

    // ---------------------------------------------------------------------
    // String pool (append-only rebuild)
    // ---------------------------------------------------------------------

    private fun decodeStrings(chunk: ByteArray): List<String> {
        val headerSize = u16(chunk, 2)
        val count = u32(chunk, 8)
        val styleCount = u32(chunk, 12)
        val flags = u32(chunk, 16)
        val stringsStart = u32(chunk, 20)
        val stylesStart = u32(chunk, 24)
        val utf8 = (flags and UTF8_FLAG) != 0
        if (count < 0 || headerSize < 28 || stringsStart < 0 || stringsStart > chunk.size) {
            throw IllegalStateException("Invalid manifest string pool")
        }
        // Styled pools place span data after the string data, so cap reads at
        // stylesStart when the style table is present and sane.
        val dataEnd = if (styleCount > 0 && stylesStart > stringsStart && stylesStart <= chunk.size) {
            stylesStart
        } else {
            chunk.size
        }
        val out = ArrayList<String>(count)
        for (i in 0 until count) {
            val offPos = headerSize + i * 4
            if (offPos + 4 > dataEnd) throw IllegalStateException("Truncated manifest string offsets")
            val strOff = u32(chunk, offPos)
            var p = stringsStart + strOff
            if (p < 0 || p >= dataEnd) {
                out.add("")
                continue
            }
            if (utf8) {
                val len = u8(chunk, p)
                p++
                if (len and 0x80 != 0) {
                    if (p >= dataEnd) { out.add(""); continue }
                    u8(chunk, p) // second character-count byte; byteLen below is authoritative
                    p++
                }
                if (p >= dataEnd) { out.add(""); continue }
                var byteLen = u8(chunk, p)
                p++
                if (byteLen and 0x80 != 0) {
                    if (p >= dataEnd) { out.add(""); continue }
                    byteLen = ((byteLen and 0x7F) shl 8) or u8(chunk, p)
                    p++
                }
                val end = minOf(dataEnd, p + byteLen)
                out.add(String(chunk, p, (end - p).coerceAtLeast(0), Charsets.UTF_8))
            } else {
                if (p + 2 > dataEnd) { out.add(""); continue }
                var len = u16(chunk, p)
                p += 2
                if (len and 0x8000 != 0) {
                    if (p + 2 > dataEnd) { out.add(""); continue }
                    len = ((len and 0x7FFF) shl 16) or u16(chunk, p)
                    p += 2
                }
                val byteLen = len * 2
                val end = minOf(dataEnd, p + byteLen)
                out.add(String(chunk, p, (end - p).coerceAtLeast(0), Charsets.UTF_16LE))
            }
        }
        return out
    }

    private fun appendStrings(chunk: ByteArray, values: List<String>): ByteArray {
        if (values.isEmpty()) return chunk
        val headerSize = u16(chunk, 2)
        val stringCount = u32(chunk, 8)
        val styleCount = u32(chunk, 12)
        val flags = u32(chunk, 16)
        val stringsStart = u32(chunk, 20)
        val stylesStart = u32(chunk, 24)
        val utf8 = (flags and UTF8_FLAG) != 0
        // Match ResStringPool: stylesStart is only meaningful when styleCount > 0.
        val hasStyles = styleCount > 0
        if (stringCount < 0 || styleCount < 0 ||
            (hasStyles && (stylesStart <= stringsStart || stylesStart >= chunk.size))
        ) {
            throw IllegalStateException("Invalid manifest string pool style table")
        }
        val styleStartAbs = if (hasStyles) stylesStart else chunk.size
        val stringDataSize = styleStartAbs - stringsStart
        if (stringDataSize < 0) {
            throw IllegalStateException("Invalid manifest string pool layout")
        }
        val offsetTableEnd = headerSize.toLong() +
            (stringCount.toLong() + styleCount.toLong()) * 4L
        if (offsetTableEnd > stringsStart.toLong() ||
            offsetTableEnd > styleStartAbs.toLong() ||
            offsetTableEnd > chunk.size.toLong()
        ) {
            throw IllegalStateException("Truncated manifest string/style offsets")
        }

        val encoded = values.map { encodePoolString(it, utf8) }
        val addedBytes = encoded.sumOf { it.size }
        val offsetGrow = values.size * 4
        val rawDataSize = stringDataSize + addedBytes
        val pad = (4 - (rawDataSize % 4)) % 4
        val newStringsStart = stringsStart + offsetGrow
        // Existing style offsets are relative to stylesStart and stay valid;
        // the whole style block shifts past the grown string offset table and
        // the appended string bytes. New strings are past styleCount, so they
        // simply have no style spans.
        val newStylesStart = if (hasStyles) stylesStart + offsetGrow + addedBytes + pad else 0
        val newSize = chunk.size + offsetGrow + addedBytes + pad

        val out = ByteArray(newSize)
        chunk.copyInto(out, 0, 0, headerSize)
        putU32(out, 4, newSize)
        putU32(out, 8, stringCount + values.size)
        putU32(out, 12, styleCount)
        putU32(out, 16, flags and SORTED_FLAG.inv())
        putU32(out, 20, newStringsStart)
        putU32(out, 24, newStylesStart)

        val oldOffsetEnd = headerSize + stringCount * 4
        chunk.copyInto(out, headerSize, headerSize, oldOffsetEnd)

        var writePos = oldOffsetEnd
        var rel = stringDataSize
        for (enc in encoded) {
            putU32(out, writePos, rel)
            writePos += 4
            rel += enc.size
        }

        val oldStyleOffsetsEnd = oldOffsetEnd + styleCount * 4
        if (styleCount > 0) {
            chunk.copyInto(out, writePos, oldOffsetEnd, oldStyleOffsetsEnd)
            writePos += styleCount * 4
        }

        if (stringDataSize > 0) {
            chunk.copyInto(out, newStringsStart, stringsStart, stringsStart + stringDataSize)
        }
        var dataPos = newStringsStart + stringDataSize
        for (enc in encoded) {
            enc.copyInto(out, dataPos)
            dataPos += enc.size
        }
        if (hasStyles) {
            val stylesLen = chunk.size - stylesStart
            if (stylesLen > 0) chunk.copyInto(out, newStylesStart, stylesStart, chunk.size)
        }
        return out
    }

    private fun encodePoolString(value: String, utf8: Boolean): ByteArray {
        val out = ByteArrayOutputStream()
        if (utf8) {
            writeUtf8Length(out, value.length)
            val data = value.toByteArray(Charsets.UTF_8)
            writeUtf8Length(out, data.size)
            out.write(data)
            out.write(0)
        } else {
            writeUtf16Length(out, value.length)
            out.write(value.toByteArray(Charsets.UTF_16LE))
            out.write(0)
            out.write(0)
        }
        return out.toByteArray()
    }

    private fun writeUtf8Length(out: ByteArrayOutputStream, len: Int) {
        if (len > 0x7FFF) throw IllegalStateException("Manifest string too long")
        if (len > 0x7F) {
            out.write(0x80 or ((len ushr 8) and 0x7F))
            out.write(len and 0xFF)
        } else {
            out.write(len and 0x7F)
        }
    }

    private fun writeUtf16Length(out: ByteArrayOutputStream, len: Int) {
        if (len > 0x7FFF) {
            val high = 0x8000 or ((len ushr 16) and 0x7FFF)
            out.write(high and 0xFF)
            out.write((high ushr 8) and 0xFF)
            out.write(len and 0xFF)
            out.write((len ushr 8) and 0xFF)
        } else {
            out.write(len and 0xFF)
            out.write((len ushr 8) and 0xFF)
        }
    }

    // ---------------------------------------------------------------------
    // Little-endian helpers
    // ---------------------------------------------------------------------

    private fun u8(data: ByteArray, offset: Int): Int = data[offset].toInt() and 0xFF

    private fun u16(data: ByteArray, offset: Int): Int =
        u8(data, offset) or (u8(data, offset + 1) shl 8)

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
}

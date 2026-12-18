package com.apkpatcher.patcher

import android.content.Context
import com.android.apksig.ApkSigner
import com.apkpatcher.analyzer.AnalysisResult
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.jf.dexlib2.DexFileFactory
import org.jf.dexlib2.Opcode
import org.jf.dexlib2.Opcodes
import org.jf.dexlib2.dexbacked.DexBackedDexFile
import org.jf.dexlib2.iface.ClassDef
import org.jf.dexlib2.iface.Method
import org.jf.dexlib2.immutable.ImmutableClassDef
import org.jf.dexlib2.immutable.ImmutableMethod
import org.jf.dexlib2.immutable.ImmutableMethodImplementation
import org.jf.dexlib2.immutable.instruction.ImmutableInstruction11n
import org.jf.dexlib2.immutable.instruction.ImmutableInstruction11x
import org.jf.dexlib2.writer.pool.DexPool
import java.io.ByteArrayInputStream
import java.io.File
import java.io.FileOutputStream
import java.io.InputStream
import java.io.RandomAccessFile
import java.security.KeyStore
import java.security.PrivateKey
import java.security.cert.X509Certificate
import java.util.zip.CRC32
import java.util.zip.Deflater
import java.util.zip.DeflaterOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipFile

/**
 * Experimental auto-patcher.
 *
 * For every finding flagged as `patchable` (boolean-returning gate methods), the method
 * body is replaced with `const/4 v0, 0x1` + `return v0`. The dex files are rebuilt,
 * the APK is repacked (resources.arsc and .so kept uncompressed + aligned) and signed
 * with the bundled test key.
 *
 * The patched APK has a different signature than the original, so the original app must
 * be uninstalled before installing the patched build.
 */
object ApkPatcher {
    private const val KEYSTORE_ASSET = "apkpatcher.p12"
    private const val KEYSTORE_PASS = "apkpatcher123"
    private const val KEY_ALIAS = "apkpatcher"
    private const val MIN_SDK = 26

    suspend fun patch(
        context: Context,
        inputApk: File,
        outputApk: File,
        findings: List<AnalysisResult>,
        onProgress: (String) -> Unit
    ) = withContext(Dispatchers.IO) {
        val patchable = findings.filter { it.patchable }
        if (patchable.isEmpty()) {
            throw IllegalStateException("No auto-patchable findings (boolean gates only)")
        }

        val signatures = patchable.map { it.methodSignature }.toHashSet()
        val tempDir = File(context.cacheDir, "patch_${System.currentTimeMillis()}")
        tempDir.mkdirs()
        val unsigned = File(tempDir, "unsigned.apk")

        try {
            onProgress("Rewriting dex files…")
            val patchedDex = HashMap<String, ByteArray>()

            ZipFile(inputApk).use { zip ->
                val dexEntries = zip.entries().asSequence().filter { it.name.endsWith(".dex") }.toList()
                for (entry in dexEntries) {
                    val tmp = File(tempDir, entry.name.replace('/', '_'))
                    zip.getInputStream(entry).use { input ->
                        FileOutputStream(tmp).use { output -> input.copyTo(output) }
                    }
                    try {
                        val dex = DexFileFactory.loadDexFile(tmp, Opcodes.getDefault())
                        val bytes = patchDex(dex, signatures)
                        if (bytes != null) patchedDex[entry.name] = bytes
                    } finally {
                        tmp.delete()
                    }
                }
            }

            onProgress("Repacking APK…")
            repack(inputApk, unsigned, patchedDex, tempDir)

            onProgress("Signing APK…")
            outputApk.parentFile?.mkdirs()
            signApk(context, unsigned, outputApk)
            onProgress("Patched and signed")
        } finally {
            tempDir.deleteRecursively()
        }
    }

    // ---------------------------------------------------------------------
    // Dex rewriting
    // ---------------------------------------------------------------------

    private fun patchDex(dexFile: DexBackedDexFile, signatures: Set<String>): ByteArray? {
        val typesToPatch = HashSet<String>()
        for (cls in dexFile.classes) {
            for (method in cls.methods) {
                if (method.returnType == "Z" && method.implementation != null &&
                    signatureOf(cls.type, method) in signatures
                ) {
                    typesToPatch.add(cls.type)
                    break
                }
            }
        }
        if (typesToPatch.isEmpty()) return null

        val pool = DexPool(dexFile.opcodes)
        for (cls in dexFile.classes) {
            if (cls.type in typesToPatch) {
                pool.internClass(rebuildClass(cls, signatures))
            } else {
                pool.internClass(cls)
            }
        }

        val temp = File.createTempFile("patched", ".dex")
        try {
            val store = org.jf.dexlib2.writer.io.FileDataStore(temp)
            try {
                pool.writeTo(store)
            } finally {
                store.close()
            }
            return temp.readBytes()
        } finally {
            temp.delete()
        }
    }

    private fun rebuildClass(cls: ClassDef, signatures: Set<String>): ClassDef {
        val newMethods = ArrayList<Method>()

        for (method in cls.methods) {
            val shouldPatch = method.returnType == "Z" &&
                method.implementation != null &&
                signatureOf(cls.type, method) in signatures

            if (shouldPatch) {
                val original = method.implementation!!
                val registerCount = maxOf(original.registerCount, 1)
                val newImpl = ImmutableMethodImplementation(
                    registerCount,
                    listOf(
                        ImmutableInstruction11n(Opcode.CONST_4, 0, 1),
                        ImmutableInstruction11x(Opcode.RETURN, 0)
                    ),
                    emptyList(),
                    emptyList()
                )
                newMethods.add(
                    ImmutableMethod(
                        method.definingClass,
                        method.name,
                        method.parameters,
                        method.returnType,
                        method.accessFlags,
                        method.annotations,
                        method.hiddenApiRestrictions,
                        newImpl
                    )
                )
            } else {
                newMethods.add(method)
            }
        }

        return ImmutableClassDef(
            cls.type,
            cls.accessFlags,
            cls.superclass,
            cls.interfaces.toList(),
            cls.sourceFile,
            cls.annotations,
            cls.fields,
            newMethods
        )
    }

    private fun signatureOf(classType: String, method: Method): String {
        val params = method.parameterTypes.joinToString("") { it.toString() }
        return "$classType->${method.name}($params)${method.returnType}"
    }

    // ---------------------------------------------------------------------
    // APK repacking (aligned zip writer)
    // ---------------------------------------------------------------------

    private class OutEntry(
        val name: String,
        val method: Int,
        val alignment: Int,
        val crc: Long,
        val compressedSize: Long,
        val size: Long,
        val open: () -> InputStream
    )

    private fun repack(
        inputApk: File,
        outFile: File,
        patchedDex: Map<String, ByteArray>,
        tempDir: File
    ) {
        ZipFile(inputApk).use { zip ->
            val entries = ArrayList<OutEntry>()
            var counter = 0

            for (entry in zip.entries()) {
                val name = entry.name
                if (isSignatureFile(name)) continue

                val patched = patchedDex[name]
                if (patched != null) {
                    entries.add(
                        OutEntry(
                            name, ZipEntry.STORED, 4,
                            crcOf(patched), patched.size.toLong(), patched.size.toLong()
                        ) { ByteArrayInputStream(patched) }
                    )
                    continue
                }

                if (entry.isDirectory) {
                    entries.add(
                        OutEntry(name, ZipEntry.STORED, 4, 0, 0, 0) {
                            ByteArrayInputStream(ByteArray(0))
                        }
                    )
                    continue
                }

                val forceStored = name == "resources.arsc" || name.endsWith(".so")
                if (forceStored) {
                    val alignment = if (name.endsWith(".so")) 4096 else 4
                    entries.add(
                        OutEntry(name, ZipEntry.STORED, alignment, entry.crc, entry.size, entry.size) {
                            zip.getInputStream(entry)
                        }
                    )
                } else {
                    val tmp = File(tempDir, "compressed_${counter++}")
                    val crc = CRC32()
                    var size = 0L

                    FileOutputStream(tmp).use { fos ->
                        val deflater = Deflater(Deflater.DEFAULT_COMPRESSION, true)
                        val dos = DeflaterOutputStream(fos, deflater, 64 * 1024)
                        zip.getInputStream(entry).use { input ->
                            val buf = ByteArray(64 * 1024)
                            while (true) {
                                val n = input.read(buf)
                                if (n < 0) break
                                crc.update(buf, 0, n)
                                size += n
                                dos.write(buf, 0, n)
                            }
                        }
                        dos.finish()
                        dos.flush()
                        deflater.end()
                    }

                    entries.add(
                        OutEntry(name, ZipEntry.DEFLATED, 0, crc.value, tmp.length(), size) {
                            tmp.inputStream()
                        }
                    )
                }
            }

            writeZip(outFile, entries)
        }
    }

    private fun writeZip(outFile: File, entries: List<OutEntry>) {
        outFile.parentFile?.mkdirs()

        RandomAccessFile(outFile, "rw").use { raf ->
            raf.setLength(0)

            data class CdRecord(
                val nameBytes: ByteArray,
                val method: Int,
                val crc: Long,
                val compressedSize: Long,
                val size: Long,
                val localOffset: Long
            )

            val records = ArrayList<CdRecord>()

            for (e in entries) {
                val nameBytes = e.name.toByteArray(Charsets.UTF_8)
                val localOffset = raf.filePointer

                var extra = ByteArray(0)
                if (e.alignment > 1) {
                    val base = localOffset + 30 + nameBytes.size + 6
                    val pad = ((e.alignment - (base % e.alignment)) % e.alignment).toInt()
                    extra = ByteArray(6 + pad)
                    extra[0] = 0x35
                    extra[1] = 0xD9.toByte()
                    extra[2] = 2
                    extra[3] = 0
                    extra[4] = (e.alignment and 0xFF).toByte()
                    extra[5] = ((e.alignment ushr 8) and 0xFF).toByte()
                }

                raf.writeU32(0x04034b50L)   // local file header
                raf.writeU16(20)            // version needed
                raf.writeU16(0)             // flags
                raf.writeU16(e.method)
                raf.writeU16(0)             // time
                raf.writeU16(0x21)          // date (1980-01-01)
                raf.writeU32(e.crc)
                raf.writeU32(e.compressedSize)
                raf.writeU32(e.size)
                raf.writeU16(nameBytes.size)
                raf.writeU16(extra.size)
                raf.write(nameBytes)
                raf.write(extra)

                e.open().use { input ->
                    val buf = ByteArray(64 * 1024)
                    while (true) {
                        val n = input.read(buf)
                        if (n < 0) break
                        raf.write(buf, 0, n)
                    }
                }

                records.add(CdRecord(nameBytes, e.method, e.crc, e.compressedSize, e.size, localOffset))
            }

            val cdStart = raf.filePointer
            for (r in records) {
                raf.writeU32(0x02014b50L)   // central directory header
                raf.writeU16(20)            // version made by
                raf.writeU16(20)            // version needed
                raf.writeU16(0)             // flags
                raf.writeU16(r.method)
                raf.writeU16(0)             // time
                raf.writeU16(0x21)          // date
                raf.writeU32(r.crc)
                raf.writeU32(r.compressedSize)
                raf.writeU32(r.size)
                raf.writeU16(r.nameBytes.size)
                raf.writeU16(0)             // extra len
                raf.writeU16(0)             // comment len
                raf.writeU16(0)             // disk start
                raf.writeU16(0)             // internal attrs
                raf.writeU32(0)             // external attrs
                raf.writeU32(r.localOffset)
                raf.write(r.nameBytes)
            }
            val cdSize = raf.filePointer - cdStart

            raf.writeU32(0x06054b50L)       // end of central directory
            raf.writeU16(0)                 // disk number
            raf.writeU16(0)                 // cd start disk
            raf.writeU16(records.size)
            raf.writeU16(records.size)
            raf.writeU32(cdSize)
            raf.writeU32(cdStart)
            raf.writeU16(0)                 // comment len
        }
    }

    private fun RandomAccessFile.writeU16(value: Int) {
        write(value and 0xFF)
        write((value ushr 8) and 0xFF)
    }

    private fun RandomAccessFile.writeU32(value: Long) {
        write((value and 0xFF).toInt())
        write(((value ushr 8) and 0xFF).toInt())
        write(((value ushr 16) and 0xFF).toInt())
        write(((value ushr 24) and 0xFF).toInt())
    }

    private fun isSignatureFile(name: String): Boolean {
        if (!name.startsWith("META-INF/")) return false
        val upper = name.uppercase()
        return upper.endsWith(".SF") || upper.endsWith(".RSA") || upper.endsWith(".DSA") ||
            upper.endsWith(".EC") || upper == "META-INF/MANIFEST.MF"
    }

    private fun crcOf(data: ByteArray): Long = CRC32().apply { update(data) }.value

    // ---------------------------------------------------------------------
    // Signing
    // ---------------------------------------------------------------------

    private fun signApk(context: Context, input: File, output: File) {
        val keyStore = KeyStore.getInstance("PKCS12")
        context.assets.open(KEYSTORE_ASSET).use { stream ->
            keyStore.load(stream, KEYSTORE_PASS.toCharArray())
        }

        val key = keyStore.getKey(KEY_ALIAS, KEYSTORE_PASS.toCharArray()) as PrivateKey
        val cert = keyStore.getCertificate(KEY_ALIAS) as X509Certificate

        val signerConfig = ApkSigner.SignerConfig.Builder(KEY_ALIAS, key, listOf(cert)).build()

        ApkSigner.Builder(listOf(signerConfig))
            .setInputApk(input)
            .setOutputApk(output)
            .setV1SigningEnabled(true)
            .setV2SigningEnabled(true)
            .setV3SigningEnabled(false)
            .setMinSdkVersion(MIN_SDK)
            .build()
            .sign()
    }
}

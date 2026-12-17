package com.apkpatcher.data.parser

import com.apkpatcher.data.model.AnalysisResult
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okio.Path
import okio.source
import okio.buffer
import org.jf.axml.AxmlVisitor
import org.jf.axml.AxmlReader
import org.jf.dexlib2.DexFileFactory
import org.jf.dexlib2.iface.ClassDef
import org.jf.dexlib2.iface.Method
import org.jf.dexlib2.iface.instruction.Instruction
import java.io.File
import java.util.concurrent.ConcurrentHashMap

class ApkParser {

    suspend fun parseApk(file: File): AnalysisResult = withContext(Dispatchers.IO) {
        val apkPath = file.toPath()
        val manifestData = parseManifest(apkPath)
        val dexData = parseDex(apkPath)

        AnalysisResult(
            fileName = file.name,
            packageName = manifestData.packageName,
            versionName = manifestData.versionName,
            versionCode = manifestData.versionCode,
            minSdk = manifestData.minSdk,
            targetSdk = manifestData.targetSdk,
            permissions = manifestData.permissions,
            activities = manifestData.activities,
            services = manifestData.services,
            receivers = manifestData.receivers,
            providers = manifestData.providers,
            libraries = dexData.libraries,
            interestingStrings = dexData.interestingStrings,
            dexMethodCount = dexData.methodCount
        )
    }

    private data class ManifestData(
        var packageName: String? = null,
        var versionName: String? = null,
        var versionCode: Long? = null,
        var minSdk: Int? = null,
        var targetSdk: Int? = null,
        val permissions: MutableList<String> = mutableListOf(),
        val activities: MutableList<String> = mutableListOf(),
        val services: MutableList<String> = mutableListOf(),
        val receivers: MutableList<String> = mutableListOf(),
        val providers: MutableList<String> = mutableListOf()
    )

    private data class DexData(
        val libraries: List<String>,
        val interestingStrings: List<String>,
        val methodCount: Int
    )

    private fun parseManifest(apkPath: Path): ManifestData {
        val data = ManifestData()
        try {
            apkPath.source().buffer().use { source ->
                val bytes = source.readByteArray()
                val reader = AxmlReader(bytes)
                reader.accept(object : AxmlVisitor() {
                    // Simplified - real impl would track element stack
                })
            }
        } catch (e: Exception) {
            e.printStackTrace()
        }
        return data
    }

    private fun parseDex(apkPath: Path): DexData {
        val libs = mutableSetOf<String>()
        val strings = mutableSetOf<String>()
        var methodCount = 0

        try {
            val dexFiles = DexFileFactory.loadDexFile(apkPath.toFile(), null, false)
            
            for (dexFile in dexFiles) {
                for (cls: ClassDef in dexFile.classes) {
                    val className = cls.type
                    
                    // Detect Libraries
                    if (className.contains("okhttp") || className.contains("retrofit") 
                        || className.contains("firebase") || className.contains("billing")
                        || className.contains("stripe") || className.contains("playcore")) {
                        val parts = className.split('/')
                        if (parts.size > 2) libs.add(parts[1..2].joinToString("/"))
                    }

                    for (method: Method in cls.methods) {
                        methodCount++
                        method.instructions?.forEach { instr ->
                            instr.referencedStrings?.forEach { s ->
                                if (isInterestingString(s)) strings.add(s)
                            }
                        }
                    }
                }
            }
        } catch (e: Exception) {
            e.printStackTrace()
        }
        return DexData(libs.toList(), strings.toList(), methodCount)
    }

    private fun isInterestingString(s: String): Boolean {
        return s.startsWith("http") || s.contains("api_key") || s.contains("secret") 
            || s.contains("token") || s.contains("premium") || s.contains("pro") 
            || s.contains("vip") || s.contains("license") || s.contains("purchase")
            || s.matches(".*[A-Za-z0-9_-]{20,}.*".toRegex())
    }
}

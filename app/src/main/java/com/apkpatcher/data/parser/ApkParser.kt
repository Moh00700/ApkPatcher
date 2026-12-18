package com.apkpatcher.data.parser

import com.apkpatcher.data.model.AnalysisResult
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.jf.dexlib2.DexFileFactory
import org.jf.dexlib2.Opcodes
import org.jf.dexlib2.iface.instruction.ReferenceInstruction
import org.jf.dexlib2.iface.reference.StringReference
import org.jf.dexlib2.iface.ClassDef
import org.jf.dexlib2.iface.Method
import java.io.File

class ApkParser @javax.inject.Inject constructor() {

    suspend fun parseApk(file: File): AnalysisResult = withContext(Dispatchers.IO) {
                // Skip manifest parsing - use defaults
        val manifestData = ManifestData()
        val dexData = parseDex(file)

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

    private fun parseDex(apkFile: File): DexData {
        val libs = mutableSetOf<String>()
        val strings = mutableSetOf<String>()
        var methodCount = 0

        try {
            // loadDexFile returns single DexBackedDexFile
            val dexFile = DexFileFactory.loadDexFile(apkFile, Opcodes.getDefault())
            
            for (cls: ClassDef in dexFile.classes) {
                val className = cls.type
                
                // Detect Libraries
                if (className.contains("okhttp") || className.contains("retrofit") 
                    || className.contains("firebase") || className.contains("billing")
                    || className.contains("stripe") || className.contains("playcore")) {
                    val parts = className.split('/')
                    if (parts.size > 2) libs.add(parts.subList(1, 3).joinToString("/"))
                }

                for (method: Method in cls.methods) {
                    methodCount++
                    method.implementation?.instructions?.forEach { instr ->
                        val ref = (instr as? ReferenceInstruction)?.reference
                        if (ref is StringReference && isInterestingString(ref.string)) strings.add(ref.string)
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

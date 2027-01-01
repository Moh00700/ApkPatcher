package com.apkpatcher.analyzer

import android.util.Log
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.jf.dexlib2.Opcode
import org.jf.dexlib2.builder.MutableMethodImplementation
import org.jf.dexlib2.builder.instruction.BuilderInstruction10x
import org.jf.dexlib2.builder.instruction.BuilderInstruction11x
import org.jf.dexlib2.builder.instruction.BuilderInstruction35c
import org.jf.dexlib2.iface.DexFile
import org.jf.dexlib2.iface.Method
import org.jf.dexlib2.iface.MethodImplementation
import org.jf.dexlib2.iface.instruction.ReferenceInstruction
import org.jf.dexlib2.iface.reference.MethodReference
import com.apkpatcher.patcher.NetworkSecurityConfig
import org.jf.dexlib2.immutable.reference.ImmutableMethodReference
import java.io.File
import java.util.zip.ZipFile

/**
 * Detects TLS certificate verification that breaks under a MITM proxy with
 * a user-installed CA (or after re-signing), and produces patchable
 * findings for them:
 *
 *  - OkHttp `CertificatePinner.check(...)` → body replaced with return-void.
 *  - Custom `X509TrustManager.checkServerTrusted(chain, authType)` →
 *    return-void (the classic "trust everything" TrustManager idiom).
 *  - Conscrypt/platform `TrustManagerImpl.checkServerTrusted(chain, ...)`
 *    returning `List` → body replaced with `Arrays.asList(chain)`.
 *  - `WebViewClient.onReceivedSslError(...)` overrides → body replaced with
 *    `handler.proceed(); return-void`.
 *  - `res/xml/network_security_config.xml` with `<pin-set>` or without user
 *    trust → rewritten by [com.apkpatcher.patcher.NetworkSecurityConfig].
 *
 * Unlike the premium-gate analyzer this intentionally reports library
 * classes (OkHttp/Conscrypt ship inside the APK dex): neutralizing the
 * library check fixes every call site at once.
 */
object TlsBypassScanner {

    const val PATCH_ENGINE = "nsc"

    private const val X509_TRUST_MANAGER = "Ljavax/net/ssl/X509TrustManager;"
    private const val CERT_ARRAY = "[Ljava/security/cert/X509Certificate;"
    private const val JAVA_STRING = "Ljava/lang/String;"
    private const val JAVA_LIST = "Ljava/util/List;"
    private const val WEBVIEW_CLIENT = "Landroid/webkit/WebViewClient;"
    private const val WEBVIEW = "Landroid/webkit/WebView;"
    private const val SSL_ERROR_HANDLER = "Landroid/webkit/SslErrorHandler;"
    private const val SSL_ERROR = "Landroid/webkit/SslError;"

    enum class Kind {
        CERTIFICATE_PINNER_CHECK,
        X509_TRUST_MANAGER,
        TRUST_MANAGER_LIST,
        WEBVIEW_SSL_ERROR,
        CRONET_PINNING
    }

    data class Match(
        val kind: Kind,
        val classType: String,
        val methodName: String,
        val params: List<String>,
        val returnType: String,
        val hasImplementation: Boolean
    ) {
        val signature: String =
            "$classType->$methodName(${params.joinToString("")})$returnType"
        val dottedClass: String =
            classType.replace('/', '.').removePrefix("L").removeSuffix(";")
    }

    /** All TLS-check methods declared in [dex] (hierarchy resolved per dex). */
    fun matches(dex: DexFile): List<Match> {
        val classes = try {
            dex.classes.toList()
        } catch (_: Throwable) {
            return emptyList()
        }
        val superOf = HashMap<String, String?>()
        val interfacesOf = HashMap<String, List<String>>()
        for (cls in classes) {
            superOf[cls.type] = cls.superclass
            interfacesOf[cls.type] = try {
                cls.interfaces.toList()
            } catch (_: Throwable) {
                emptyList()
            }
        }

        fun isSubtype(type: String, target: String): Boolean {
            val seen = HashSet<String>()
            val stack = ArrayDeque<String>()
            stack.add(type)
            while (stack.isNotEmpty()) {
                val current = stack.removeLast()
                if (current == target) return true
                if (!seen.add(current)) continue
                superOf[current]?.let { stack.add(it) }
                interfacesOf[current]?.forEach { stack.add(it) }
            }
            return false
        }

        fun simpleName(type: String): String =
            type.substringAfterLast('/').removeSuffix(";").substringBefore('$')

        val out = ArrayList<Match>()
        for (cls in classes) {
            val type = cls.type
            val certPinner = simpleName(type) == "CertificatePinner" ||
                isSubtype(type, "Lokhttp3/CertificatePinner;")
            val trustManager = simpleName(type) == "TrustManagerImpl" ||
                isSubtype(type, X509_TRUST_MANAGER)
            val webViewSubclass = type != WEBVIEW_CLIENT && isSubtype(type, WEBVIEW_CLIENT)
            if (!certPinner && !trustManager && !webViewSubclass) continue

            for (method in cls.methods) {
                val name = method.name
                if (name == "<init>" || name == "<clinit>") continue
                val params = method.parameterTypes.map { it.toString() }
                val ret = method.returnType.toString()
                val hasImpl = try {
                    method.implementation != null
                } catch (_: Throwable) {
                    false
                }
                val match = when {
                    certPinner && ret == "V" &&
                        (name == "check" || name.startsWith("check$")) ->
                        Match(Kind.CERTIFICATE_PINNER_CHECK, type, name, params, ret, hasImpl)
                    trustManager && name == "checkServerTrusted" &&
                        params == listOf(CERT_ARRAY, JAVA_STRING) && ret == "V" ->
                        Match(Kind.X509_TRUST_MANAGER, type, name, params, ret, hasImpl)
                    trustManager && name == "checkServerTrusted" && params.size == 3 &&
                        params[0] == CERT_ARRAY && ret == JAVA_LIST ->
                        Match(Kind.TRUST_MANAGER_LIST, type, name, params, ret, hasImpl)
                    webViewSubclass && name == "onReceivedSslError" && ret == "V" &&
                        params == listOf(WEBVIEW, SSL_ERROR_HANDLER, SSL_ERROR) ->
                        Match(Kind.WEBVIEW_SSL_ERROR, type, name, params, ret, hasImpl)
                    else -> null
                }
                if (match != null) out.add(match)
            }
        }
        // Cronet pinning: Chromium's CronetEngine.Builder.addPublicKeyPins
        // is configured from app code; there is no safe dex body to rewrite
        // (the builder chain is load-bearing), so report an advisory finding
        // anchored at each calling method.
        val cronetSeen = HashSet<String>()
        for (cls in classes) {
            for (method in cls.methods) {
                val impl = try {
                    method.implementation
                } catch (_: Throwable) {
                    null
                } ?: continue
                val callsPins = impl.instructions.any { ins ->
                    val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference
                    ref != null && ref.name == "addPublicKeyPins" &&
                        ref.definingClass.contains("CronetEngine")
                }
                if (!callsPins) continue
                val params = method.parameterTypes.map { it.toString() }
                val match = Match(
                    Kind.CRONET_PINNING, cls.type, method.name, params,
                    method.returnType.toString(), true
                )
                if (cronetSeen.add(match.signature)) out.add(match)
            }
        }
        return out
    }

    // ---------------------------------------------------------------------
    // Replacement bodies (invoked from ApkPatcher strategies)
    // ---------------------------------------------------------------------

    private fun typeWidth(type: String): Int = if (type == "J" || type == "D") 2 else 1

    /**
     * Register holding the [paramIndex]-th declared parameter: parameters
     * (and `this`) occupy the top registers, so it is the register count
     * minus the widths of this and all following parameters.
     */
    private fun paramRegister(method: Method, impl: MethodImplementation, paramIndex: Int): Int? {
        val params = method.parameterTypes.map { it.toString() }
        if (paramIndex !in params.indices) return null
        return impl.registerCount - params.drop(paramIndex).sumOf { typeWidth(it) }
    }

    /**
     * `onReceivedSslError(view, handler, error)` body becomes
     * `handler.proceed(); return-void`.
     */
    fun sslProceedBody(method: Method, impl: MethodImplementation): MethodImplementation? {
        if ((method.accessFlags and 0x8) != 0) return null // must be an instance method
        val handlerReg = paramRegister(method, impl, 1) ?: return null
        if (handlerReg !in 0..15) return null
        val proceed = ImmutableMethodReference(
            SSL_ERROR_HANDLER, "proceed", emptyList<String>(), "V"
        )
        val out = MutableMethodImplementation(impl.registerCount)
        out.addInstruction(
            BuilderInstruction35c(
                Opcode.INVOKE_VIRTUAL, 1, handlerReg, 0, 0, 0, 0, proceed
            )
        )
        out.addInstruction(BuilderInstruction10x(Opcode.RETURN_VOID))
        return out
    }

    fun isSslProceedBody(impl: MethodImplementation): Boolean {
        val instructions = try {
            impl.instructions.toList()
        } catch (_: Throwable) {
            return false
        }
        if (instructions.size != 2) return false
        if (instructions[0].opcode != Opcode.INVOKE_VIRTUAL) return false
        val ref = (instructions[0] as? ReferenceInstruction)?.reference as? MethodReference
            ?: return false
        if (ref.definingClass != SSL_ERROR_HANDLER || ref.name != "proceed") return false
        return instructions[1].opcode == Opcode.RETURN_VOID
    }

    /**
     * `checkServerTrusted(chain, ...): List` body becomes
     * `return Arrays.asList(chain)` — the peer chain, trusted as-is.
     */
    fun trustListBody(method: Method, impl: MethodImplementation): MethodImplementation? {
        val chainReg = paramRegister(method, impl, 0) ?: return null
        if (chainReg !in 0..15) return null
        val asList = ImmutableMethodReference(
            "Ljava/util/Arrays;", "asList",
            listOf("[Ljava/lang/Object;"), JAVA_LIST
        )
        val out = MutableMethodImplementation(impl.registerCount)
        out.addInstruction(
            BuilderInstruction35c(
                Opcode.INVOKE_STATIC, 1, chainReg, 0, 0, 0, 0, asList
            )
        )
        out.addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, chainReg))
        out.addInstruction(BuilderInstruction11x(Opcode.RETURN_OBJECT, chainReg))
        return out
    }

    fun isTrustListBody(impl: MethodImplementation): Boolean {
        val instructions = try {
            impl.instructions.toList()
        } catch (_: Throwable) {
            return false
        }
        if (instructions.size != 3) return false
        if (instructions[0].opcode != Opcode.INVOKE_STATIC) return false
        val ref = (instructions[0] as? ReferenceInstruction)?.reference as? MethodReference
            ?: return false
        if (ref.definingClass != "Ljava/util/Arrays;" || ref.name != "asList") return false
        if (instructions[1].opcode != Opcode.MOVE_RESULT_OBJECT) return false
        if (instructions[2].opcode != Opcode.RETURN_OBJECT) return false
        val moveReg = (instructions[1] as? org.jf.dexlib2.iface.instruction.OneRegisterInstruction)
            ?.registerA ?: return false
        val retReg = (instructions[2] as? org.jf.dexlib2.iface.instruction.OneRegisterInstruction)
            ?.registerA ?: return false
        return moveReg == retReg
    }

    // ---------------------------------------------------------------------
    // Scan → findings
    // ---------------------------------------------------------------------

    suspend fun scan(apks: List<File>): List<AnalysisResult> = withContext(Dispatchers.IO) {
        val out = LinkedHashMap<String, AnalysisResult>()
        for (apk in apks) {
            forEachDexEntry(apk, tag = "TlsBypass") { dex ->
                for (match in matches(dex)) {
                    val finding = findingFor(match, apk.name)
                    out.putIfAbsent(finding.methodSignature, finding)
                }
                false
            }
            networkConfigFinding(apk)?.let { out.putIfAbsent(it.methodSignature, it) }
        }
        out.values.toList()
    }

    private fun findingFor(match: Match, sourceApkName: String): AnalysisResult {
        // Cronet pinning is advisory only: the Builder chain that calls
        // addPublicKeyPins is load-bearing app code, not a check body.
        val patchable = match.kind != Kind.CRONET_PINNING && match.hasImplementation
        val (title, desc, hint) = when (match.kind) {
            Kind.CERTIFICATE_PINNER_CHECK -> Triple(
                "OkHttp certificate pinning check",
                "${match.dottedClass}.${match.methodName} pins the server certificate. Requests through a " +
                    "MITM proxy (user-installed CA) fail the pin check. AUTO-PATCH replaces the body with " +
                    "return-void so pinning never rejects a connection.",
                "Replace ${match.methodName}() with return-void in CertificatePinner."
            )
            Kind.X509_TRUST_MANAGER -> Triple(
                "Custom X509TrustManager verification",
                "${match.dottedClass} implements X509TrustManager.checkServerTrusted, which rejects " +
                    "user-installed CAs. AUTO-PATCH replaces the body with return-void so every chain " +
                    "is accepted.",
                "Replace checkServerTrusted(...) with return-void (trust-all)."
            )
            Kind.TRUST_MANAGER_LIST -> Triple(
                "Platform TrustManagerImpl verification",
                "${match.dottedClass}.checkServerTrusted(chain, ...) returns the verified chain as a " +
                    "List and throws on untrusted certs. AUTO-PATCH replaces the body with " +
                    "Arrays.asList(chain), trusting the peer chain unconditionally.",
                "Replace checkServerTrusted(...) with return Arrays.asList(chain)."
            )
            Kind.CRONET_PINNING -> Triple(
                "Cronet certificate pinning (addPublicKeyPins)",
                "${match.dottedClass}.${match.methodName} configures Cronet public-key pins, which " +
                    "reject MITM proxies with user-installed CAs. There is no safe body to rewrite: " +
                    "remove the addPublicKeyPins(...) call (or pass an empty pin set) in the app's " +
                    "CronetEngine.Builder setup manually.",
                "Remove the addPublicKeyPins(...) call from the CronetEngine.Builder setup."
            )
            Kind.WEBVIEW_SSL_ERROR -> Triple(
                "WebView SSL error handler",
                "${match.dottedClass}.onReceivedSslError handles SSL errors in WebView (the default " +
                    "cancels). AUTO-PATCH replaces the body with handler.proceed() so pages load " +
                    "despite certificate errors.",
                "Replace onReceivedSslError(...) with handler.proceed(); return-void."
            )
        }
        val steps = ArrayList<String>()
        steps.add("$title: ${match.signature}")
        if (patchable) {
            steps.add(
                "AUTO-PATCH: $hint The method is replaced wholesale, so pinning/trust logic inside it " +
                    "never runs."
            )
        } else if (match.kind == Kind.CRONET_PINNING) {
            steps.add(
                "Manual patch: delete the addPublicKeyPins(...) call (and any CertVerifyStatus " +
                    "handling that depends on it) from the CronetEngine.Builder setup, then rebuild " +
                    "and re-sign. Cronet's own pin verifier is native code and is not rewritten."
            )
        } else {
            steps.add(
                "This declaration has no implementation in the dex (abstract/native), so there is no " +
                    "body to rewrite; the concrete implementation elsewhere is what needs patching."
            )
        }
        if (match.kind == Kind.WEBVIEW_SSL_ERROR) {
            steps.add(
                "Note: WebViews that never reach this override (custom WebViewClient subclasses in " +
                    "libraries) keep their default cancel behavior."
            )
        }
        steps.add(
            "After patching, install the proxy CA as a user certificate and route the app through " +
                "the proxy; server-side certificate transparency or app attestation can still detect " +
                "the interception."
        )
        return AnalysisResult(
            type = AnalysisResult.Type.TLS_PINNING,
            location = "${match.dottedClass}.${match.methodName}",
            method = match.methodName,
            confidence = if (patchable) 95 else 70,
            description = "$title. $desc",
            patchHint = hint,
            className = match.dottedClass,
            classType = match.classType,
            methodSignature = match.signature,
            returnType = match.returnType,
            steps = steps,
            patchable = patchable,
            autoSelect = patchable,
            evidence = listOf(
                "kind: ${match.kind.name}",
                "signature: ${match.signature}",
                "implementation: ${if (patchable) "present (AUTO-PATCH rewrites the body)" else "none in dex"}"
            ),
            sourceApkName = sourceApkName
        )
    }

    private fun networkConfigFinding(apk: File): AnalysisResult? {
        val finding = try {
            ZipFile(apk).use { zip ->
                val entries = zip.entries()
                var found: String? = null
                while (entries.hasMoreElements()) {
                    val entry = entries.nextElement()
                    if (entry.name == NetworkSecurityConfig.ENTRY_NAME ||
                        entry.name.endsWith("/network_security_config.xml")
                    ) {
                        found = entry.name
                        break
                    }
                }
                val name = found ?: return null
                val entry = zip.getEntry(name) ?: return null
                if (entry.size <= 0L || entry.size > 1024L * 1024L) return null
                val bytes = zip.getInputStream(entry).use { it.readBytes() }
                val inspection = NetworkSecurityConfig.inspect(bytes)
                if (!inspection.needsBypass) return null
                AnalysisResult(
                    type = AnalysisResult.Type.TLS_PINNING,
                    location = name,
                    method = "network security config",
                    confidence = 92,
                    description = "network_security_config.xml pins certificates or does not trust " +
                        "user-installed CAs (${inspection.detail}). AUTO-PATCH rewrites it to drop " +
                        "<pin-set> and trust user + system CAs.",
                    patchHint = "Rewrite $name: remove <pin-set>, add <certificates src=\"user\" />.",
                    className = "network_security_config.xml",
                    classType = "",
                    methodSignature = "nsc:$name",
                    returnType = "",
                    steps = listOf(
                        "AUTO-PATCH rewrites $name (${inspection.detail}).",
                        "Install the proxy CA as a user certificate; the app now accepts it for " +
                            "HTTPS connections to any host.",
                        "If the app also pins in code (OkHttp CertificatePinner or a custom " +
                            "TrustManager), patch those findings too — the config alone does not " +
                            "disable in-code pinning."
                    ),
                    patchable = true,
                    autoSelect = true,
                    evidence = listOf(
                        "entry: $name (${bytes.size} bytes)",
                        if (inspection.binary) "format: binary AXML" else "format: plaintext XML",
                        "pin-set: ${inspection.hasPinSet}",
                        "trusts user CAs: ${inspection.trustsUser}"
                    ),
                    assetPath = name,
                    patchEngine = NetworkSecurityConfig.PATCH_ENGINE,
                    sourceApkName = apk.name
                )
            }
        } catch (t: Throwable) {
            if (t is kotlinx.coroutines.CancellationException) throw t
            Log.w("TlsBypass", "network config scan failed for ${apk.name}", t)
            null
        }
        return finding
    }
}

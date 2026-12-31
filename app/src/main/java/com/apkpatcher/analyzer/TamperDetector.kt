package com.apkpatcher.analyzer

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.jf.dexlib2.iface.ClassDef
import org.jf.dexlib2.iface.instruction.ReferenceInstruction
import org.jf.dexlib2.iface.reference.FieldReference
import org.jf.dexlib2.iface.reference.MethodReference
import org.jf.dexlib2.iface.reference.StringReference
import java.io.File
import java.util.zip.ZipFile

@kotlinx.serialization.Serializable
data class TamperRisk(
    val kind: Kind,
    val severity: Severity,
    val title: String,
    val location: String,
    val evidence: List<String>,
    val description: String,
    val recommendation: String
) {
    enum class Kind {
        SIGNATURE_CHECK,
        PLAY_INTEGRITY,
        LICENSE_CHECK,
        ROOT_CHECK,
        EMULATOR_CHECK,
        DEBUGGER_CHECK,
        HOOK_CHECK,
        PACKER,
        GOOGLE_SIGNIN,
        TLS_PINNING,
        RASP_SDK
    }

    enum class Severity { HIGH, MEDIUM, LOW }
}

/**
 * Finds checks that commonly break a re-signed APK: signature verification,
 * Play Integrity / SafetyNet, legacy LVL, native packers, root/emulator/hook
 * detection. This is advisory: the auto-patcher does not rewrite these.
 */
object TamperDetector {
    private const val MAX_RISKS = 12

    private val SIGNATURE_STRING = Regex(
        "(\\bsignature\\b|\\bsigning certificate\\b|\\bsigning cert\\b|" +
            "\\b(?:apk|app|package|signing) (?:signature|certificate)\\b|" +
            "\\b(?:sha-?256|sha-?1)\\s*(?:cert|certificate|signature|fingerprint)\\b|" +
            "\\bmessage ?digest\\b)",
        RegexOption.IGNORE_CASE
    )
    // Bare "integrity"/"attest" substrings match unrelated strings
    // ("data integrity", key attestation, ...); require a Play
    // Integrity / SafetyNet context.
    private val INTEGRITY_STRING = Regex(
        "(safetynet|recaptcha|play.?core[^\\s]*integrity|integrity[^\\s]*(manager|token|verdict|api)|device.?integrity|app.?integrity)",
        RegexOption.IGNORE_CASE
    )
    private val LICENSE_STRING = Regex(
        "(licensing|\\blvl\\b|licensechecker|licensevalidator|ilicensingservice)",
        RegexOption.IGNORE_CASE
    )
    private val ROOT_STRING = Regex(
        "(/system/app/superuser\\.apk|/system/xbin/su|/system/bin/su|/sbin/su|" +
            "/data/local/su|/data/local/bin/su|/data/local/xbin/su|/system/sd/xbin/su|" +
            "/system/bin/failsafe/su|/su/bin/su|/magisk|/sbin/\\.magisk|/data/adb/modules|" +
            "test-keys|busybox|superuser|rootbeer|rooted|daemonsu|" +
            // KernelSU / APatch / Zygisk era root stacks (specific tokens).
            "me\\.weishu\\.kernelsu|kernelsu|/data/adb/ksu|\\bapatch\\b|me\\.bmax\\.apatch|" +
            "zygisk|/data/adb/zygisk|magisk)",
        RegexOption.IGNORE_CASE
    )
    // No bare "emulator" alternative: help text and docs mention emulators
    // innocuously. Specific emulator fingerprints only.
    private val EMULATOR_STRING = Regex(
        "(goldfish|ro\\.kernel\\.qemu|sdk_gphone|generic_x86|generic_arm64|vbox86|genymotion|qemu)",
        RegexOption.IGNORE_CASE
    )
    private val HOOK_STRING = Regex(
        "(frida|xposed|substrate|lsposed|/proc/self/maps|" +
            // Frida server / D-Bus detection fingerprints: the default
            // `frida-server` listens on TCP 27042 (gadget 27043) and speaks
            // D-Bus; thread names gmain/gdbus/pool-frida are its telltales.
            "frida-server|re\\.frida\\.server|gum-js|frida-agent|linjector|" +
            "27042|27043|pool-frida|gdbus|gmain|/data/local/tmp/frida)",
        RegexOption.IGNORE_CASE
    )
    // Anti-debug via /proc/self/status TracerPid or a direct ptrace() call.
    private val TRACER_STRING = Regex(
        "(tracerpid|/proc/self/status|\\bptrace\\b)",
        RegexOption.IGNORE_CASE
    )
    private val TRACER_NAME = Regex(
        "(tracerpid|ptrace|beingtraced|istrac)",
        RegexOption.IGNORE_CASE
    )
    // Runtime self-protection (RASP) SDK names in string literals.
    private val RASP_STRING = Regex(
        "(promon|appdome|dexguard|guardsquare|talsec|freerasp|free-rasp)",
        RegexOption.IGNORE_CASE
    )
    // Packer/shell vendor names in string literals.
    private val PACKER_VENDOR_STRING = Regex(
        "(ijiami|dexprotector|secneo|legu|乐固)",
        RegexOption.IGNORE_CASE
    )

    private val SIGNATURE_NAME = Regex(
        "(?i)(^|_)(check|verify|validate|is|has|ensure|confirm|compare|assert|detect)" +
            "[a-z0-9_]*(signature|signing|certificate|cert)|" +
            "(signature|signing|certificate|cert)[a-z0-9_]*(check|verify|valid|match|mismatch|fail|invalid)"
    )
    private val INTEGRITY_NAME = Regex(
        "(integrity(manager|token|verdict|api|check|verify)|" +
            "(check|verify|request|get)([a-z0-9_]*)integrity|playintegrity|safetynet|deviceintegrity|appintegrity)",
        RegexOption.IGNORE_CASE
    )
    private val LICENSE_NAME = Regex(
        "(licensing|\\blvl\\b|licensechecker|licensevalidator|ilicensingservice)",
        RegexOption.IGNORE_CASE
    )
    private val ROOT_NAME = Regex(
        "(isrooted|checkroot|rootcheck|detectroot|issuperuser|roottools|superuser|" +
            "kernelsu|apatch|zygisk|magisk)",
        RegexOption.IGNORE_CASE
    )
    private val EMULATOR_NAME = Regex(
        "(isemulator|checkemulator|emulatorcheck|detectemulator)",
        RegexOption.IGNORE_CASE
    )
    private val DEBUGGER_NAME = Regex(
        "(debugger|antidebug|isdebug)",
        RegexOption.IGNORE_CASE
    )
    private val HOOK_NAME = Regex(
        "(frida|xposed|substrate|lsposed|hookdetect|detecthook|antihook|" +
            "antifrida|isfrida|fridadetect|checkfrida|fridac)|" +
            "(?i)(check|detect|scan|is)[a-z0-9_]*(frida|xposed|hook)" +
            "[a-z0-9_]*(port|thread|process|server|detect|check)?",
        RegexOption.IGNORE_CASE
    )

    private val PACKAGE_SIGNATURE_METHODS = setOf(
        "getPackageInfo",
        "getPackageArchiveInfo",
        "checkSignatures"
    )

    private val BUILD_FIELDS = setOf(
        "TAGS", "FINGERPRINT", "MODEL", "HARDWARE", "PRODUCT", "BRAND", "MANUFACTURER", "DEVICE"
    )

    private val PACKER_LIBS = listOf(
        "libpairipcore.so",
        "libjiagu.so",
        "libjiagu_art.so",
        "libDexHelper.so",
        "libmobisec.so",
        "libsgmain.so",
        "libsgsecuritybody.so",
        "libtup.so",
        "libnesec.so",
        "libkwscmm.so",
        "libappguard.so",
        "libmetasec_ml.so"
    )
    private val PACKER_LIB_PREFIXES = listOf(
        "libjiagu",
        "libshella",
        "libshellx",
        "libDexHelper",
        "libmobisec",
        "libsgmain",
        "libsgsecuritybody",
        "libnesec",
        "libkwscmm",
        "libappguard",
        // DexProtector / SecNeo / Ijiami / Promon / AppDome / DexGuard /
        // Talsec native components (prefix match, case-insensitive).
        "libijm",
        "libdexprotector",
        "libsecneo",
        "libpromon",
        "libappdome",
        "libdexguard",
        "libtalsec",
        "libfreerasp",
        "liblegu"
    )

    suspend fun detect(apk: File): List<TamperRisk> = detect(listOf(apk))

    /**
     * Bundle-aware scan: runs [scan] over the base APK *and every split*,
     * so native protections that live only in ABI/feature splits
     * (e.g. `libpairipcore.so` or a packer `.so` in
     * `split_config.arm64_v8a.apk`) are found even when the base APK is
     * clean. Results are de-duplicated by kind+location and capped the
     * same way as single-APK scans. A failure on one file never drops
     * the findings from the others.
     */
    suspend fun detect(apks: List<File>): List<TamperRisk> = withContext(Dispatchers.IO) {
        val risks = LinkedHashMap<String, TamperRisk>()
        for (apk in apks) {
            val perApk = try {
                scan(apk)
            } catch (t: Throwable) {
                if (t is CancellationException) throw t
                emptyList()
            }
            for (risk in perApk) {
                add(risks, risk)
            }
        }
        risks.values
            .sortedWith(compareBy<TamperRisk>({ severityRank(it.severity) }, { it.kind.name }, { it.location }))
            .take(MAX_RISKS)
    }

    private fun scan(apk: File): List<TamperRisk> {
        val risks = LinkedHashMap<String, TamperRisk>()

        // Streaming per-dex iteration (zip-bomb capped) instead of holding
        // the whole dex container in memory. Two passes — census for app
        // roots, then the scan itself — each releasing its dex before the
        // next; a dex-less split simply yields no classes and still gets
        // its native risks below.
        val classTypes = ArrayList<String>()
        forEachDexEntry(apk, tag = "TamperDetector") { dex ->
            for (cls in dex.classes) classTypes.add(cls.type)
            false
        }

        val roots = try {
            ApkAnalyzer.detectAppRoots(apk, classTypes)
        } catch (_: Throwable) {
            emptyList()
        }

        forEachDexEntry(apk, tag = "TamperDetector") { dex ->
            for (cls in dex.classes) scanClass(cls, roots, risks)
            // TLS pinning / custom trust managers (library classes included:
            // the check lives wherever OkHttp/Conscrypt/the app put it).
            for (match in TlsBypassScanner.matches(dex)) {
                add(
                    risks,
                    makeRisk(
                        TamperRisk.Kind.TLS_PINNING,
                        match.dottedClass,
                        listOf("${match.kind.name}: ${match.signature}")
                    )
                )
            }
            false
        }

        for (risk in nativeRisks(apk)) {
            add(risks, risk)
        }
        networkConfigRisk(apk)?.let { add(risks, it) }

        return risks.values
            .sortedWith(compareBy<TamperRisk>({ severityRank(it.severity) }, { it.kind.name }, { it.location }))
            .take(MAX_RISKS)
    }

    private fun scanClass(
        cls: ClassDef,
        roots: List<String>,
        risks: LinkedHashMap<String, TamperRisk>
    ) {
        val dotted = cls.type.replace('/', '.').removePrefix("L").removeSuffix(";")

        val knownKind = knownClassKind(cls.type)
        if (knownKind != null) {
            add(risks, makeRisk(knownKind, dotted, listOf("class $dotted")))
        }
        if (!ApkAnalyzer.isAppOwn(cls.type, roots)) return

        // Signature evidence is correlated PER METHOD below: a
        // getPackageInfo() call in one method plus the word "signature"
        // in another (or a signature-ish method name elsewhere in the
        // class) must not combine into a SIGNATURE_CHECK finding.
        var signatureCheck = false
        var debuggerCall = false
        var execCall = false
        var fileExistsCall = false
        var buildField = false
        var integrityRef = false
        var licenseRef = false
        var packerRef = false
        var raspRef = false
        var tracerHit = false
        var googleAuthRef = false

        val stringHits = LinkedHashSet<String>()
        val methodRefs = LinkedHashSet<String>()
        val fieldRefs = LinkedHashSet<String>()
        val methodNames = LinkedHashSet<String>()

        for (method in cls.methods) {
            val name = method.name
            val checkReturn = method.returnType == "Z" ||
                method.returnType == "Ljava/lang/Boolean;" ||
                method.returnType == "I" ||
                method.returnType == "V"
            if (SIGNATURE_NAME.containsMatchIn(name) ||
                INTEGRITY_NAME.containsMatchIn(name) ||
                LICENSE_NAME.containsMatchIn(name) ||
                ROOT_NAME.containsMatchIn(name) ||
                EMULATOR_NAME.containsMatchIn(name) ||
                DEBUGGER_NAME.containsMatchIn(name) ||
                TRACER_NAME.containsMatchIn(name) ||
                HOOK_NAME.containsMatchIn(name)
            ) {
                methodNames.add(name)
            }
            val signatureNameInCheck = checkReturn && SIGNATURE_NAME.containsMatchIn(name)

            // Per-method signature signals (see signatureCheck above).
            var mPackageInfoCall = false
            var mCheckSignaturesCall = false
            var mSignatureClassRef = false
            var mSignatureFieldRef = false
            var mSignatureString = false
            var mTracer = false

            val impl = method.implementation ?: continue
            val instructions = try {
                impl.instructions.toList()
            } catch (_: Throwable) {
                emptyList()
            }
            if (instructions.isEmpty()) continue

            for (instruction in instructions) {
                if (instruction !is ReferenceInstruction) continue
                when (val ref = instruction.reference) {
                    is StringReference -> {
                        val s = ref.string
                        if (checkReturn && SIGNATURE_STRING.containsMatchIn(s)) {
                            mSignatureString = true
                        }
                        if (checkReturn && TRACER_STRING.containsMatchIn(s)) {
                            mTracer = true
                        }
                        // No bare-"su" trigger: the two-letter string is
                        // far too ambiguous (abbreviations, UI text); the
                        // ROOT_STRING paths above are the real signal.
                        if (SIGNATURE_STRING.containsMatchIn(s) ||
                            INTEGRITY_STRING.containsMatchIn(s) ||
                            LICENSE_STRING.containsMatchIn(s) ||
                            ROOT_STRING.containsMatchIn(s) ||
                            EMULATOR_STRING.containsMatchIn(s) ||
                            TRACER_STRING.containsMatchIn(s) ||
                            RASP_STRING.containsMatchIn(s) ||
                            PACKER_VENDOR_STRING.containsMatchIn(s) ||
                            HOOK_STRING.containsMatchIn(s)
                        ) {
                            if (stringHits.size < 8) stringHits.add(s)
                        }
                    }

                    is MethodReference -> {
                        val dc = ref.definingClass
                        val n = ref.name
                        when {
                            dc == "Landroid/content/pm/PackageManager;" &&
                                n in PACKAGE_SIGNATURE_METHODS -> {
                                if (checkReturn) {
                                    if (n == "checkSignatures") mCheckSignaturesCall = true
                                    mPackageInfoCall = true
                                }
                                methodRefs.add("PackageManager.$n")
                            }
                            dc == "Landroid/content/pm/Signature;" -> {
                                if (checkReturn) mSignatureClassRef = true
                                methodRefs.add("Signature.$n")
                            }
                            dc == "Landroid/os/Debug;" &&
                                (n == "isDebuggerConnected" || n == "waitingForDebugger") -> {
                                debuggerCall = true
                                methodRefs.add("Debug.$n")
                            }
                            dc == "Ljava/lang/Runtime;" && n == "exec" -> {
                                execCall = true
                                methodRefs.add("Runtime.exec")
                            }
                            dc == "Ljava/lang/ProcessBuilder;" && n == "start" -> {
                                execCall = true
                                methodRefs.add("ProcessBuilder.start")
                            }
                            dc == "Ljava/io/File;" && n == "exists" -> {
                                fileExistsCall = true
                            }
                            dc.startsWith("Lcom/google/android/play/core/integrity/") ||
                                dc.startsWith("Lcom/google/android/gms/safetynet/") -> {
                                integrityRef = true
                                methodRefs.add(dc.substringAfterLast('/').removeSuffix(";"))
                            }
                            dc.startsWith("Lcom/google/android/vending/licensing/") -> {
                                licenseRef = true
                                methodRefs.add(dc.substringAfterLast('/').removeSuffix(";"))
                            }
                            dc.startsWith("Lcom/pairip/") -> {
                                packerRef = true
                                methodRefs.add("pairip")
                            }
                            dc.startsWith("Lcom/promon/") ||
                                dc.startsWith("Lcom/appdome/") ||
                                dc.startsWith("Lcom/guardsquare/") ||
                                dc.startsWith("Lcom/talsec/") -> {
                                raspRef = true
                                methodRefs.add(dc.substringAfterLast('/').removeSuffix(";"))
                            }
                            dc.startsWith("Lcom/dexprotector/") ||
                                dc.startsWith("Lcom/secneo/") ||
                                dc.startsWith("Lcom/tencent/StubShell/") -> {
                                packerRef = true
                                methodRefs.add(dc.substringAfterLast('/').removeSuffix(";"))
                            }
                            dc.startsWith("Lcom/google/android/gms/auth/") ||
                                dc.startsWith("Lcom/google/firebase/auth/") -> {
                                googleAuthRef = true
                                methodRefs.add(dc.substringAfterLast('/').removeSuffix(";"))
                            }
                        }
                    }

                    is FieldReference -> {
                        val dc = ref.definingClass
                        val n = ref.name
                        if (dc == "Landroid/content/pm/PackageInfo;" &&
                            (n == "signatures" || n == "signingInfo")
                        ) {
                            if (checkReturn) mSignatureFieldRef = true
                            fieldRefs.add("PackageInfo.$n")
                        }
                        if (dc == "Landroid/os/Build;" && n in BUILD_FIELDS) {
                            buildField = true
                            fieldRefs.add("Build.$n")
                        }
                        if (dc == "Landroid/content/pm/PackageManager;" &&
                            (n == "GET_SIGNATURES" || n == "GET_SIGNING_CERTIFICATES")
                        ) {
                            if (checkReturn) mSignatureFieldRef = true
                            fieldRefs.add("PackageManager.$n")
                        }
                    }
                }
            }

            // Per-method correlation: strong signature signals count on
            // their own; a bare getPackageInfo() only counts when THIS
            // method also carries signature evidence (string or name).
            if (mCheckSignaturesCall || mSignatureClassRef || mSignatureFieldRef ||
                (mPackageInfoCall && (mSignatureString || signatureNameInCheck))
            ) {
                signatureCheck = true
            }
            if (mTracer) tracerHit = true
        }

        val integrityString = stringHits.any { INTEGRITY_STRING.containsMatchIn(it) }
        val licenseString = stringHits.any { LICENSE_STRING.containsMatchIn(it) }
        val rootString = stringHits.any { ROOT_STRING.containsMatchIn(it) }
        val emulatorString = stringHits.any { EMULATOR_STRING.containsMatchIn(it) }
        val hookString = stringHits.any { HOOK_STRING.containsMatchIn(it) }
        val raspString = stringHits.any { RASP_STRING.containsMatchIn(it) }
        val packerVendorString = stringHits.any { PACKER_VENDOR_STRING.containsMatchIn(it) }

        val integrityName = methodNames.any { INTEGRITY_NAME.containsMatchIn(it) }
        val licenseName = methodNames.any { LICENSE_NAME.containsMatchIn(it) }
        val rootName = methodNames.any { ROOT_NAME.containsMatchIn(it) }
        val emulatorName = methodNames.any { EMULATOR_NAME.containsMatchIn(it) }
        val debuggerName = methodNames.any { DEBUGGER_NAME.containsMatchIn(it) }
        val tracerName = methodNames.any { TRACER_NAME.containsMatchIn(it) }
        val hookName = methodNames.any { HOOK_NAME.containsMatchIn(it) }

        val evidence = ArrayList<String>()
        stringHits.take(3).forEach { evidence.add("string \"${it.take(70)}\"") }
        methodRefs.take(3).forEach { evidence.add(it) }
        fieldRefs.take(2).forEach { evidence.add(it) }
        methodNames.take(2).forEach { evidence.add("method $it") }
        if (evidence.isEmpty()) evidence.add("class $dotted")

        if (signatureCheck) {
            add(risks, makeRisk(TamperRisk.Kind.SIGNATURE_CHECK, dotted, evidence))
        }

        if (integrityRef || integrityString || integrityName) {
            add(risks, makeRisk(TamperRisk.Kind.PLAY_INTEGRITY, dotted, evidence))
        }

        if (licenseRef || licenseString || licenseName) {
            add(risks, makeRisk(TamperRisk.Kind.LICENSE_CHECK, dotted, evidence))
        }

        if (packerRef || packerVendorString) {
            add(risks, makeRisk(TamperRisk.Kind.PACKER, dotted, evidence))
        }

        if (raspRef || raspString) {
            add(risks, makeRisk(TamperRisk.Kind.RASP_SDK, dotted, evidence))
        }

        if (googleAuthRef) {
            add(risks, makeRisk(TamperRisk.Kind.GOOGLE_SIGNIN, dotted, evidence))
        }

        val rootCheck = rootString || rootName ||
            (execCall && rootString) ||
            (buildField && stringHits.any { it.contains("test-keys", ignoreCase = true) })
        if (rootCheck) {
            add(risks, makeRisk(TamperRisk.Kind.ROOT_CHECK, dotted, evidence))
        }

        if (emulatorString || emulatorName || (buildField && emulatorString)) {
            add(risks, makeRisk(TamperRisk.Kind.EMULATOR_CHECK, dotted, evidence))
        }

        if (debuggerCall || debuggerName || tracerHit || tracerName) {
            add(risks, makeRisk(TamperRisk.Kind.DEBUGGER_CHECK, dotted, evidence))
        }

        if (hookString || hookName || (fileExistsCall && hookString)) {
            add(risks, makeRisk(TamperRisk.Kind.HOOK_CHECK, dotted, evidence))
        }
    }

    private fun knownClassKind(classType: String): TamperRisk.Kind? = when {
        classType.startsWith("Lcom/google/android/play/core/integrity/") ->
            TamperRisk.Kind.PLAY_INTEGRITY
        classType.startsWith("Lcom/google/android/gms/safetynet/") ->
            TamperRisk.Kind.PLAY_INTEGRITY
        classType.startsWith("Lcom/google/android/vending/licensing/") ->
            TamperRisk.Kind.LICENSE_CHECK
        classType.startsWith("Lcom/pairip/") -> TamperRisk.Kind.PACKER
        // Modern RASP / app-shielding SDKs.
        classType.startsWith("Lcom/promon/") -> TamperRisk.Kind.RASP_SDK
        classType.startsWith("Lcom/appdome/") -> TamperRisk.Kind.RASP_SDK
        classType.startsWith("Lcom/guardsquare/") -> TamperRisk.Kind.RASP_SDK
        classType.startsWith("Lcom/talsec/") -> TamperRisk.Kind.RASP_SDK
        classType.startsWith("Lcom/dexprotector/") -> TamperRisk.Kind.PACKER
        classType.startsWith("Lcom/secneo/") -> TamperRisk.Kind.PACKER
        classType.startsWith("Lcom/tencent/StubShell/") -> TamperRisk.Kind.PACKER
        classType.startsWith("Lcom/google/android/gms/auth/api/signin/") ->
            TamperRisk.Kind.GOOGLE_SIGNIN
        classType.startsWith("Lcom/google/firebase/auth/") ->
            TamperRisk.Kind.GOOGLE_SIGNIN
        classType.startsWith("Lcom/scottyab/rootbeer/") -> TamperRisk.Kind.ROOT_CHECK
        else -> null
    }

    private fun nativeRisks(apk: File): List<TamperRisk> {
        val packerHits = ArrayList<String>()
        val certHits = ArrayList<String>()
        try {
            ZipFile(apk).use { zip ->
                val entries = zip.entries()
                while (entries.hasMoreElements()) {
                    val entry = entries.nextElement()
                    if (entry.isDirectory) continue
                    val name = entry.name
                    // Native signing-certificate pins shipped as data
                    // (e.g. assets/check/cer.json + cer.cer checked by
                    // libcer/libchk): re-signing breaks these even when no
                    // dex signature check exists.
                    if (name.startsWith("assets/check/") && certHits.size < 8) {
                        certHits.add(name)
                        continue
                    }
                    if (!name.startsWith("lib/")) continue
                    val base = name.substringAfterLast('/')
                    if (base.equals("libcer.so", ignoreCase = true) ||
                        base.equals("libchk.so", ignoreCase = true)
                    ) {
                        if (certHits.size < 8) certHits.add(name)
                    } else if (
                        PACKER_LIBS.any { base.equals(it, ignoreCase = true) } ||
                        PACKER_LIB_PREFIXES.any { base.startsWith(it, ignoreCase = true) } ||
                        base.contains("armor", ignoreCase = true)
                    ) {
                        if (packerHits.size < 8) packerHits.add(name)
                    }
                }
            }
        } catch (_: Throwable) {
            return emptyList()
        }
        return listOfNotNull(
            if (packerHits.isEmpty()) {
                null
            } else {
                makeRisk(TamperRisk.Kind.PACKER, "lib/", packerHits)
            },
            if (certHits.isEmpty()) {
                null
            } else {
                makeRisk(TamperRisk.Kind.SIGNATURE_CHECK, certHits.first(), certHits)
            }
        )
    }

    /** HIGH risk when the bundled network security config pins certs or ignores user CAs. */
    private fun networkConfigRisk(apk: File): TamperRisk? {
        return try {
            ZipFile(apk).use { zip ->
                val entries = zip.entries()
                var risk: TamperRisk? = null
                while (entries.hasMoreElements()) {
                    val entry = entries.nextElement()
                    if (entry.isDirectory) continue
                    if (entry.name != com.apkpatcher.patcher.NetworkSecurityConfig.ENTRY_NAME &&
                        !entry.name.endsWith("/network_security_config.xml")
                    ) {
                        continue
                    }
                    if (entry.size <= 0L || entry.size > 1024L * 1024L) continue
                    val bytes = zip.getInputStream(entry).use { it.readBytes() }
                    val inspection =
                        com.apkpatcher.patcher.NetworkSecurityConfig.inspect(bytes)
                    if (inspection.needsBypass) {
                        risk = makeRisk(
                            TamperRisk.Kind.TLS_PINNING,
                            entry.name,
                            listOf(
                                "pin-set: ${inspection.hasPinSet}",
                                "trusts user CAs: ${inspection.trustsUser}"
                            )
                        )
                    }
                    break
                }
                risk
            }
        } catch (_: Throwable) {
            null
        }
    }

    private fun add(risks: LinkedHashMap<String, TamperRisk>, risk: TamperRisk) {
        val key = "${risk.kind}:${risk.location}"
        if (!risks.containsKey(key)) {
            risks[key] = risk
        }
    }

    private fun makeRisk(
        kind: TamperRisk.Kind,
        location: String,
        evidence: List<String>
    ): TamperRisk {
        val severity = when (kind) {
            TamperRisk.Kind.SIGNATURE_CHECK,
            TamperRisk.Kind.PLAY_INTEGRITY,
            TamperRisk.Kind.LICENSE_CHECK,
            TamperRisk.Kind.TLS_PINNING,
            TamperRisk.Kind.RASP_SDK,
            TamperRisk.Kind.PACKER -> TamperRisk.Severity.HIGH
            TamperRisk.Kind.ROOT_CHECK,
            TamperRisk.Kind.DEBUGGER_CHECK,
            TamperRisk.Kind.GOOGLE_SIGNIN,
            TamperRisk.Kind.HOOK_CHECK -> TamperRisk.Severity.MEDIUM
            TamperRisk.Kind.EMULATOR_CHECK -> TamperRisk.Severity.LOW
        }
        val title = when (kind) {
            TamperRisk.Kind.SIGNATURE_CHECK -> "APK signature check"
            TamperRisk.Kind.PLAY_INTEGRITY -> "Play Integrity / SafetyNet"
            TamperRisk.Kind.LICENSE_CHECK -> "Legacy license verification"
            TamperRisk.Kind.ROOT_CHECK -> "Root detection"
            TamperRisk.Kind.EMULATOR_CHECK -> "Emulator detection"
            TamperRisk.Kind.DEBUGGER_CHECK -> "Debugger detection"
            TamperRisk.Kind.HOOK_CHECK -> "Hook / Frida detection"
            TamperRisk.Kind.PACKER -> "Native packer / anti-tamper"
            TamperRisk.Kind.GOOGLE_SIGNIN -> "Google sign-in (breaks after re-signing)"
            TamperRisk.Kind.TLS_PINNING -> "TLS certificate pinning / custom trust manager"
            TamperRisk.Kind.RASP_SDK -> "RASP / app-shielding SDK"
        }
        val description = when (kind) {
            TamperRisk.Kind.SIGNATURE_CHECK ->
                "This code compares the APK signing certificate. The auto-patcher re-signs with a test key, so the check can fail and block the app."
            TamperRisk.Kind.PLAY_INTEGRITY ->
                "The app requests a Google-signed integrity verdict. A patched and re-signed APK normally fails device or app integrity."
            TamperRisk.Kind.LICENSE_CHECK ->
                "The app uses Google Play Licensing (LVL) or a similar license validator. Re-signing breaks the license response."
            TamperRisk.Kind.ROOT_CHECK ->
                "Looks for su binaries, Magisk, KernelSU, APatch, Zygisk, test-keys or root packages. A rooted test device may be rejected even if the patch is correct."
            TamperRisk.Kind.EMULATOR_CHECK ->
                "Looks for emulator fingerprints or QEMU properties. Test the patched APK on a physical device."
            TamperRisk.Kind.DEBUGGER_CHECK ->
                "Checks whether a debugger is attached (Debug.isDebuggerConnected, TracerPid in /proc/self/status, or ptrace). Detach debuggers while testing the patched build."
            TamperRisk.Kind.HOOK_CHECK ->
                "Looks for Frida (server port 27042/gadget 27043, D-Bus handshake, gum/gmain/gdbus threads), Xposed/LSPosed, Substrate or suspicious memory maps. Hooking tools may make the app refuse to run."
            TamperRisk.Kind.PACKER ->
                "A native hardening library protects the dex and may verify integrity at startup. Surgical dex patching often produces an APK that will not launch."
            TamperRisk.Kind.GOOGLE_SIGNIN ->
                "This app offers Google sign-in. Google issues sign-in tokens only for the developer's original signing certificate, so after ApkPatcher re-signs the APK, Google login will fail (usually DEVELOPER_ERROR) even though the patch itself is fine."
            TamperRisk.Kind.TLS_PINNING ->
                "The app verifies TLS certificates beyond the system trust store (OkHttp CertificatePinner, a custom X509TrustManager, a WebView SSL-error handler, or <pin-set> in network_security_config.xml). A proxy with a user-installed CA will be rejected until the check is bypassed."
            TamperRisk.Kind.RASP_SDK ->
                "A runtime self-protection SDK (Promon SHIELD, AppDome, DexGuard/Guardsquare, Talsec FreeRASP, ...) monitors integrity, hooks and debugging at runtime and can kill or cripple a re-signed or instrumented app even when static patches look clean."
        }
        val recommendation = when (kind) {
            TamperRisk.Kind.SIGNATURE_CHECK ->
                "Patch the check to return success or remove the signature comparison, then rebuild and re-sign. Server-side checks cannot be bypassed locally."
            TamperRisk.Kind.PLAY_INTEGRITY ->
                "Local dex patching usually cannot produce a valid verdict. Expect server-side re-lock; test the feature after patching."
            TamperRisk.Kind.LICENSE_CHECK ->
                "Force the license validator to allow, or remove the LVL dependency. Server-side license checks may still re-lock the feature."
            TamperRisk.Kind.ROOT_CHECK ->
                "Test on a non-rooted device or hide root. This warning is about the test environment, not the patch itself."
            TamperRisk.Kind.EMULATOR_CHECK ->
                "Use a physical device for verification."
            TamperRisk.Kind.DEBUGGER_CHECK ->
                "Disconnect the debugger and relaunch the patched app."
            TamperRisk.Kind.HOOK_CHECK ->
                "Remove hooking tools during verification; the app may also detect the patched environment."
            TamperRisk.Kind.PACKER ->
                "Unpack or patch the native protection first. The dex auto-patcher may not be sufficient for this app."
            TamperRisk.Kind.GOOGLE_SIGNIN ->
                "Continue as guest or use email/another login in the patched app. Local premium patches still work in guest mode; account and server features need the original, unmodified app."
            TamperRisk.Kind.TLS_PINNING ->
                "Apply the AUTO-PATCH TLS bypass findings (CertificatePinner/custom TrustManager neutralized, WebView handler.proceed(), network security config rewritten to trust user CAs), install the proxy CA as a user certificate, and re-test."
            TamperRisk.Kind.RASP_SDK ->
                "Generate the Frida tamper-bypass script below (vendor hooks plus generic root/debugger/hook hiding) and run the app under Frida; expect native checks to need per-build tuning. Static patching alone often cannot satisfy RASP."
        }
        return TamperRisk(kind, severity, title, location, evidence.take(6), description, recommendation)
    }

    private fun severityRank(severity: TamperRisk.Severity): Int = when (severity) {
        TamperRisk.Severity.HIGH -> 0
        TamperRisk.Severity.MEDIUM -> 1
        TamperRisk.Severity.LOW -> 2
    }
}

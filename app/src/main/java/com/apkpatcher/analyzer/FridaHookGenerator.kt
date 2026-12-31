package com.apkpatcher.analyzer

/**
 * Generates a Frida Java hook script for a manual finding, as a runtime
 * alternative to patching when a gate cannot be rewritten statically
 * (server-driven entitlements, native checks reached from Java, ...).
 * The generated hook replaces the gated method's implementation with a
 * fixed success value chosen from the finding's return type.
 */
object FridaHookGenerator {

    private val EXPIRY_NAME = Regex("(?i)(expir|valid.?until|valid.?to|end.?date)")

    fun generate(result: AnalysisResult): String {
        val className = dottedClass(result)
        val methodName = result.method.ifBlank { signatureMethodName(result.methodSignature) }
        val paramTypes = parseParamTypes(result.methodSignature)
        val overload = paramTypes?.let { types ->
            "\n        .overload(" + types.joinToString(", ") { "\"$it\"" } + ")"
        }.orEmpty()
        val args = paramTypes?.indices?.joinToString(", ") { "a$it" }.orEmpty()
        val body = returnStatement(result)

        return buildString {
            appendLine("// ApkPatcher Frida hook for ${result.location}")
            appendLine("// ${result.type} · ${result.confidence}% confidence — for manual runtime hooking on a device you own.")
            appendLine("Java.perform(function () {")
            appendLine("  var clazz = Java.use(\"$className\");")
            // Bracket access, not dot notation: R8-obfuscated names may
            // contain '-' or be JS keywords (in/do/for/...), which are
            // invalid (or worse, silently wrong) after a dot.
            appendLine("  clazz[\"${jsStringContent(methodName)}\"]$overload.implementation = function ($args) {")
            appendLine(body)
            appendLine("  };")
            appendLine("});")
        }
    }

    /**
     * Combined Frida bypass script for every detected tamper risk (root /
     * emulator / debugger / Frida-detection / signature / TLS-pinning /
     * packer / RASP-SDK), as shown in the tamper card. Sections are emitted
     * only for kinds (or vendor keywords) actually detected, and every hook
     * is wrapped so one missing class cannot kill the whole script.
     * Server-side verdicts (Play Integrity, LVL) are comment-only: a local
     * hook cannot forge them.
     */
    fun forTamperRisks(risks: List<TamperRisk>): String {
        fun haystack(risk: TamperRisk): String =
            (risk.title + " " + risk.location + " " + risk.evidence.joinToString(" ") +
                " " + risk.description).lowercase()

        val kinds = risks.map { it.kind }.toSet()
        val allText = risks.joinToString("\n") { haystack(it) }

        val emittedSections = HashSet<String>()
        fun vendorSection(keyword: String, js: String): String =
            if (allText.contains(keyword) && emittedSections.add(js)) js else ""

        return buildString {
            appendLine("// ApkPatcher Frida tamper-bypass script")
            appendLine("// Generated for ${risks.size} detected tamper risk(s) — run on a device/app you own:")
            appendLine("//   frida -U -f <package> -l tamper-bypass.js   (spawn, catches early checks)")
            for (risk in risks) {
                appendLine("//   - [${risk.severity.name}] ${risk.title} @ ${risk.location}")
                for (line in risk.evidence.take(3)) {
                    appendLine("//       evidence: ${line.replace('\n', ' ').take(120)}")
                }
            }
            appendLine("function apExport(moduleName, symbol) {")
            appendLine("  try { return Module.findExportByName(moduleName, symbol); } catch (e) {}")
            appendLine("  try { return Module.getExportByName(moduleName, symbol); } catch (e) { return null; }")
            appendLine("}")
            appendLine("Java.perform(function () {")
            appendLine("  console.log(\"[*] ApkPatcher tamper bypass loaded\");")

            if (TamperRisk.Kind.SIGNATURE_CHECK in kinds) {
                appendLine(signatureSection)
            }
            if (TamperRisk.Kind.ROOT_CHECK in kinds) {
                appendLine(rootSection)
                appendLine(vendorSection("kernelsu", "  // KernelSU detected: also hide /data/adb/ksu and the 'ksud' daemon path (covered by the File filter above).\n"))
                appendLine(vendorSection("apatch", "  // APatch detected: also hide /data/adb/ap and the APatch manager package (covered by the File filter above).\n"))
                appendLine(vendorSection("zygisk", "  // Zygisk detected: hiding module paths is not enough — Zygisk itself must be hidden with a dedicated module (e.g. Shamiko).\n"))
            }
            if (TamperRisk.Kind.EMULATOR_CHECK in kinds) {
                appendLine(emulatorSection)
            }
            if (TamperRisk.Kind.DEBUGGER_CHECK in kinds) {
                appendLine(debuggerSection)
            }
            if (TamperRisk.Kind.HOOK_CHECK in kinds) {
                appendLine(hookSection)
            }
            if (TamperRisk.Kind.TLS_PINNING in kinds) {
                appendLine(tlsSection)
            }
            // Server-verdict checks: honest comment-only sections.
            if (TamperRisk.Kind.PLAY_INTEGRITY in kinds) {
                appendLine("  // Play Integrity / SafetyNet: verdicts are signed by Google servers and cannot be forged locally; expect server re-lock.\n")
            }
            if (TamperRisk.Kind.LICENSE_CHECK in kinds) {
                appendLine("  // Play Licensing (LVL): responses are signed; hook the app's LicenseChecker/LicenseValidator allow-path instead of forging the response.\n")
            }
            if (TamperRisk.Kind.GOOGLE_SIGNIN in kinds) {
                appendLine("  // Google sign-in tokens are bound to the original signing certificate; after re-signing expect DEVELOPER_ERROR regardless of hooks.\n")
            }

            // Packer / RASP vendor scaffolds (keyword-driven).
            if (TamperRisk.Kind.PACKER in kinds || TamperRisk.Kind.RASP_SDK in kinds) {
                appendLine(vendorSection("talsec", talsecSection))
                appendLine(vendorSection("freerasp", talsecSection))
                appendLine(vendorSection("promon", promonSection))
                appendLine(vendorSection("appdome", appdomeSection))
                appendLine(vendorSection("dexguard", dexguardSection))
                appendLine(vendorSection("guardsquare", dexguardSection))
                appendLine(vendorSection("dexprotector", dexprotectorSection))
                appendLine(vendorSection("secneo", secneoSection))
                appendLine(vendorSection("ijiami", ijiamiSection))
                appendLine(vendorSection("legu", leguSection))
                appendLine(vendorSection("乐固", leguSection))
                appendLine(vendorSection("stub", leguSection))
                for (risk in risks.filter {
                    it.kind == TamperRisk.Kind.PACKER || it.kind == TamperRisk.Kind.RASP_SDK
                }) {
                    appendLine("  // ${risk.title} @ ${risk.location} — hook its init entry point after identifying it in evidence above\n")
                }
            }

            if (risks.isEmpty()) {
                appendLine("  // No tamper risks detected in this scan.\n")
            }
            appendLine("});")
        }
    }

    private val signatureSection = """
      // --- APK signature check bypass ---
      // Set ORIGINAL_SIGNATURE_HEX to the hex DER of the original signing
      // certificate (keytool -printcert -jarfile app.apk) for a full spoof;
      // empty = log-only.
      var ORIGINAL_SIGNATURE_HEX = "";
      function apHexToBytes(hex) {
        var arr = [];
        for (var i = 0; i + 1 < hex.length; i += 2) { var b = parseInt(hex.substr(i, 2), 16); arr.push(b > 127 ? b - 256 : b); }
        return Java.array("byte", arr);
      }
      try {
        var Signature = Java.use("android.content.pm.Signature");
        var APM = Java.use("android.app.ApplicationPackageManager");
        APM.getPackageInfo.overload("java.lang.String", "int").implementation = function (name, flags) {
          var pkg = this.getPackageInfo(name, flags);
          if (ORIGINAL_SIGNATURE_HEX.length > 0) {
            try { pkg.signatures[0] = Signature.${'$'}new(apHexToBytes(ORIGINAL_SIGNATURE_HEX)); } catch (e) {}
          }
          return pkg;
        };
      } catch (e) { console.log("[!] signature hook: " + e); }
    """.trimIndent()

    private val rootSection = """
      // --- Root detection bypass (su / Magisk / KernelSU / APatch / Zygisk) ---
      var ROOT_PATHS = ["su", "magisk", "kernelsu", "apatch", "zygisk", "superuser", "daemonsu", "busybox", "/data/adb", "ksu", "ksud"];
      try {
        var File = Java.use("java.io.File");
        var origExists = File.exists.overload().implementation;
        File.exists.implementation = function () {
          var path = this.getAbsolutePath().toLowerCase();
          for (var i = 0; i < ROOT_PATHS.length; i++) {
            var tok = ROOT_PATHS[i];
            // "su" alone matches too much (e.g. "result"); require path-y hits for it.
            var hit = tok === "su" ? (path.indexOf("/su") >= 0 || path === "su") : (path.indexOf(tok) >= 0);
            if (hit) return false;
          }
          return origExists.call(this);
        };
      } catch (e) { console.log("[!] root File hook: " + e); }
      try {
        var RootBeer = Java.use("com.scottyab.rootbeer.RootBeer");
        RootBeer.isRooted.implementation = function () { return false; };
        RootBeer.isRootedWithoutBusyBoxCheck.implementation = function () { return false; };
      } catch (e) { /* RootBeer not bundled */ }
      try {
        var Props = Java.use("android.os.SystemProperties");
        Props.get.overload("java.lang.String").implementation = function (key) {
          var v = this.get(key);
          if (key && key.indexOf("test-keys") >= 0) return "release-keys";
          return v;
        };
      } catch (e) {}
    """.trimIndent()

    private val emulatorSection = """
      // --- Emulator detection bypass (Build fingerprint spoof) ---
      try {
        var Build = Java.use("android.os.Build");
        Build.FINGERPRINT.value = "google/redfin/redfin:14/UD1A.231105.004/10754055:user/release-keys";
        Build.MODEL.value = "Pixel 8";
        Build.MANUFACTURER.value = "Google";
        Build.BRAND.value = "google";
        Build.DEVICE.value = "redfin";
        Build.PRODUCT.value = "redfin";
        Build.HARDWARE.value = "redfin";
      } catch (e) { console.log("[!] Build spoof: " + e); }
    """.trimIndent()

    private val debuggerSection = """
      // --- Anti-debug bypass (Debug checks + native ptrace) ---
      try {
        var Debug = Java.use("android.os.Debug");
        Debug.isDebuggerConnected.implementation = function () { return false; };
        Debug.waitingForDebugger.implementation = function () { return false; };
      } catch (e) { console.log("[!] Debug hook: " + e); }
      try {
        var ptraceAddr = apExport("libc.so", "ptrace");
        if (ptraceAddr) {
          Interceptor.replace(ptraceAddr, new NativeCallback(function (request, pid, addr, data) {
            return 0; // PTRACE_TRACEME "succeeds" -> app thinks it is not traced
          }, "long", ["int", "int", "pointer", "pointer"]));
          console.log("[*] hooked ptrace -> always 0");
        }
      } catch (e) { console.log("[!] ptrace hook: " + e); }
      // Note: TracerPid in /proc/self/status and timing checks cannot be hidden
      // from JS alone — combine with a rooted device hide module (Shamiko-class)
      // or patch the reader method statically.
    """.trimIndent()

    private val hookSection = """
      // --- Anti-Frida-detection bypass ---
      // 1) Hide "frida" from libc string scans over memory/maps.
      try {
        ["strstr", "strcasestr"].forEach(function (name) {
          var addr = apExport("libc.so", name);
          if (!addr) return;
          Interceptor.attach(addr, {
            onEnter: function (args) {
              try { this.needle = args[1].readCString().toLowerCase(); } catch (e) { this.needle = ""; }
            },
            onLeave: function (retval) {
              if (this.needle && this.needle.indexOf("frida") >= 0) retval.replace(ptr(0));
            }
          });
        });
      } catch (e) { console.log("[!] strstr hook: " + e); }
      // 2) Block probes of the default Frida ports (27042 server / 27043 gadget).
      try {
        var connectAddr = apExport("libc.so", "connect");
        if (connectAddr) {
          Interceptor.attach(connectAddr, {
            onEnter: function (args) {
              try {
                if (args[1].readU16() === 2) { // AF_INET
                  var port = (args[1].add(2).readU8() << 8) | args[1].add(3).readU8();
                  if (port === 27042 || port === 27043) this.block = true;
                }
              } catch (e) {}
            },
            onLeave: function (retval) { if (this.block) retval.replace(-1); }
          });
        }
      } catch (e) { console.log("[!] connect hook: " + e); }
      // 3) Thread names (gmain/gdbus/pool-frida), /proc/self/maps lines and the
      //    D-Bus handshake cannot be fully hidden from JS. Prefer a renamed
      //    frida-server/gadget (custom name + port) on the test device.
    """.trimIndent()

    private val tlsSection = """
      // --- TLS pinning bypass (OkHttp CertificatePinner) ---
      try {
        var Pinner = Java.use("okhttp3.CertificatePinner");
        Pinner.check.overload("java.lang.String", "java.util.List").implementation = function () {};
        try {
          Pinner.check.overload("java.lang.String", "java.security.cert.Certificate[]").implementation = function () {};
        } catch (e) {}
        console.log("[*] CertificatePinner.check neutralized");
      } catch (e) { console.log("[*] no OkHttp CertificatePinner here: " + e); }
      // Custom X509TrustManager / Conscrypt TrustManagerImpl checks are
      // patched statically by the TLS_PINNING AUTO-PATCH findings instead.
    """.trimIndent()

    private val talsecSection = """
      // --- Talsec FreeRASP ---
      // Try to neuter the SDK entry points if present (names vary by version).
      try {
        var Talsec = Java.use("com.talsec.security.Talsec");
        ["run", "start"].forEach(function (m) {
          try { Talsec[m].implementation = function () {}; } catch (e) {}
        });
      } catch (e) { console.log("[*] Talsec entry not found (version-specific name?): " + e); }
    """.trimIndent()

    private val promonSection = """
      // --- Promon SHIELD ---
      // SHIELD has no public Java entry point to stub; its checks are the
      // generic root/debugger/hook/signature ones covered above. Hook the
      // concrete check class from the evidence location after inspecting it.
    """.trimIndent()

    private val appdomeSection = """
      // --- AppDome ---
      // AppDome traces/hooks are mostly native. Combine this script with the
      // generic sections above and identify its Java bridge from the evidence.
    """.trimIndent()

    private val dexguardSection = """
      // --- DexGuard (Guardsquare) ---
      // DexGuard validation is largely native/obfuscated; there is no stable
      // public hook point. The generic sections above cover its usual checks.
    """.trimIndent()

    private val dexprotectorSection = """
      // --- DexProtector ---
      // DexProtector packs + virtualizes code: the real classes are not loaded
      // until its loader runs. Unpack first (or spawn-gate this script), then
      // re-run the generic sections against the unpacked dex.
    """.trimIndent()

    private val secneoSection = """
      // --- SecNeo ---
      // SecNeo (libDexHelper) needs unpacking before Java hooks can see real
      // classes; apply this script after the shell hands off to the real app.
    """.trimIndent()

    private val ijiamiSection = """
      // --- Ijiami ---
      // Ijiami-packed apps load real dex after the native shell unpacks it;
      // attach/spawn timing matters — see the generic sections above.
    """.trimIndent()

    private val leguSection = """
      // --- Tencent Legu (乐固) ---
      // Legu packs the dex behind its StubShell loader; unpack before hooking
      // (or hook Application.attach to re-apply this script post-unpack).
    """.trimIndent()

    private fun returnStatement(result: AnalysisResult): String = when {
        result.returnType == "V" ->
            "        // Original body is skipped.\n        return;"
        result.returnType == "Z" ->
            "        return true;"
        result.returnType == "Ljava/lang/Boolean;" ->
            "        return Java.use(\"java.lang.Boolean\").TRUE.value;"
        result.returnType == "I" ->
            "        return 1;"
        result.returnType == "J" ->
            if (EXPIRY_NAME.containsMatchIn(result.method)) {
                "        return 4102444799000; // far-future expiry (2099-12-31)"
            } else {
                "        return 0;"
            }
        result.returnType == "Ljava/lang/String;" -> when (result.type) {
            AnalysisResult.Type.INSTALL_SOURCE ->
                "        return \"com.android.vending\";"
            AnalysisResult.Type.PROMOTED_CONTENT ->
                "        return \"0\";"
            AnalysisResult.Type.TAMPER_CHECK ->
                "        // Signature-hash helpers need the original digest; replace this return value with it.\n        return \"\";"
            else ->
                "        return \"\";"
        }
        // Sealed tiers: the premium constant is a singleton field on the
        // declaring subclass (e.g. MemberStatus$Patron.INSTANCE), not a
        // field of the sealed return type itself.
        result.enumDeclaringClass != null && result.enumFieldName != null &&
            result.returnType.startsWith("L") ->
            "        return Java.use(\"${dottedType(result.enumDeclaringClass)}\")[\"${jsStringContent(result.enumFieldName)}\"].value;"
        result.enumConstant != null && result.returnType.startsWith("L") ->
            "        return Java.use(\"${dottedType(result.returnType)}\")[\"${jsStringContent(result.enumConstant)}\"].value;"
        else ->
            "        return null;"
    }

    private fun dottedClass(result: AnalysisResult): String {
        if (result.classType.isNotBlank()) return dottedType(result.classType)
        if (result.className.isNotBlank()) return result.className
        val owner = result.methodSignature.substringBefore("->", "")
        return dottedType(owner)
    }

    private fun dottedType(internalType: String): String =
        internalType.removePrefix("L").removeSuffix(";").replace('/', '.')

    /** Escapes a value for embedding inside a double-quoted JS string literal. */
    private fun jsStringContent(value: String): String = buildString {
        for (ch in value) {
            when (ch) {
                '\\' -> append("\\\\")
                '"' -> append("\\\"")
                '\n' -> append("\\n")
                '\r' -> append("\\r")
                '\t' -> append("\\t")
                else -> append(ch)
            }
        }
    }

    private fun signatureMethodName(signature: String): String {
        val afterArrow = signature.substringAfter("->", signature)
        return afterArrow.substringBefore("(", afterArrow)
    }

    /**
     * Parses the parameter descriptors out of a method signature like
     * `Lcom/example/Gate;->check(Ljava/lang/String;I)Z` into Java type names
     * for a Frida `.overload(...)` call. Returns null when the signature does
     * not parse (the hook then omits the overload selector).
     */
    internal fun parseParamTypes(signature: String): List<String>? {
        val open = signature.indexOf('(')
        val close = signature.indexOf(')', open)
        if (open < 0 || close < 0) return null
        val params = signature.substring(open + 1, close)
        val out = ArrayList<String>()
        var i = 0
        while (i < params.length) {
            var dims = 0
            while (i < params.length && params[i] == '[') {
                dims++
                i++
            }
            if (i >= params.length) return null
            val base: String = when (params[i]) {
                'L' -> {
                    val end = params.indexOf(';', i)
                    if (end < 0) return null
                    val name = params.substring(i + 1, end).replace('/', '.')
                    i = end + 1
                    name
                }
                'Z' -> { i++; "boolean" }
                'B' -> { i++; "byte" }
                'C' -> { i++; "char" }
                'S' -> { i++; "short" }
                'I' -> { i++; "int" }
                'J' -> { i++; "long" }
                'F' -> { i++; "float" }
                'D' -> { i++; "double" }
                else -> return null
            }
            out.add(base + "[]".repeat(dims))
        }
        return out
    }

}

package com.apkpatcher.analyzer

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.util.Locale
import java.util.zip.ZipFile

/**
 * Scans JavaScript / web assets inside an APK for premium, VIP, Pro, subscription
 * and paywall gates. Covers Cordova / Ionic / Capacitor (`assets/www/`) and
 * React Native bundles (`assets/index.android.bundle`, plain JS or Hermes bytecode).
 *
 * Plain-JS gate findings are auto-patchable by JsGatePatcher; Hermes bytecode and
 * purchase-SDK findings carry manual edit steps only.
 */
object AssetGateScanner {
    private const val MAX_FILES = 80
    private const val MAX_FILE_BYTES = 12L * 1024 * 1024
    private const val MAX_FINDINGS = 12
    private const val MAX_PER_FILE = 4
    private const val MAX_SNIPPET = 150
    private const val MAX_TOKEN_MATCHES = 120
    private const val MAX_ENCRYPTED_ASSETS = 3
    private const val MAX_ENCRYPTED_BYTES = 2L * 1024 * 1024

    private val ENCRYPTED_PREMIUM_NAME = Regex(
        "(?i)(premium|vip|subscri|licen[cs]|entitle|purchas|paywall|iap|\\bpro\\b|pro[-_.])"
    )
    private val ENCRYPTED_EXT = Regex("(?i)\\.(enc|encrypted|aes|sec|dat|bin|blob)$")

    private val GATE_TOKEN = Regex(
        "(?i)\\b(isPremium|isPro|isVip|isSubscribed|isPurchased|isPaid|isLicensed|" +
            "isProUser|isPremiumUser|isVipUser|isProMember|isPremiumMember|" +
            "hasPremium|hasPro|hasSubscription|hasEntitlement|hasPurchased|" +
            "premiumUser|proUser|vipUser|premiumUnlocked|proUnlocked|" +
            "subscriptionActive|entitlementActive|premiumActive|isEntitled|" +
            "isPremiumActive|isSubscriptionActive|userIsPremium|userIsPro)\\b"
    )

    private val SDK_TOKEN = Regex(
        "(?i)(react-native-iap|react-native-purchases|Purchases\\.configure|" +
            "cordova-plugin-purchase|InAppPurchase\\.|in-app-purchase|" +
            "purchases-js|Purchases\\.getOfferings|RevenueCat|StoreKit|" +
            "com\\.android\\.billingclient)"
    )

    private val BILLING_HINT = Regex(
        "(?i)(Purchases\\.|react-native-iap|react-native-purchases|cordova-plugin-purchase|" +
            "InAppPurchase|getProducts|getSubscriptions|purchasePackage|purchaseProduct|" +
            "buyProduct|restorePurchases|StoreKit|billingclient|requestPurchase|" +
            "getOfferings|purchaseUpdatedListener)"
    )
    private val PREF_HINT = Regex(
        "(?i)(localStorage|sessionStorage|AsyncStorage|CapacitorStorage|" +
            "@capacitor/preferences|Preferences\\.|getItem\\(|getBoolean\\(|" +
            "SharedPreferences|UserDefaults)"
    )
    private val NETWORK_HINT = Regex(
        "(?i)(fetch\\(|axios|XMLHttpRequest|https?://|/verify|/validate|" +
            "verifyReceipt|validateReceipt|receipt|entitlements?|/api/)"
    )
    private val UNLOCK_HINT = Regex(
        "(?i)(unlock|paywall|upgrade|trial|premium|\\bpro\\b|\\bvip\\b|" +
            "subscri|purchase|licen[cs]e|entitlement)"
    )
    private val FALSE_HINT = Regex(
        "(?i)(=\\s*false|false\\s*;|!\\s*[A-Za-z_$]|return\\s+false|===?\\s*false|" +
            "!==?\\s*true|==\\s*null)"
    )
    private val VENDOR_FILE = Regex(
        "(?i)(jquery|angular|react-dom|react\\.production|react\\.development|" +
            "vue\\.|phaser|pixi|three\\.|bootstrap|ionic\\.bundle|lodash|moment|" +
            "chart\\.|firebase|amplitude|sentry|mixpanel|segment|onesignal|" +
            "howler|createjs|matter|p5\\.|d3\\.|aframe|babylon|cordova\\.js|" +
            "require\\.js|webpack)"
    )

    suspend fun scan(apk: File): List<AnalysisResult> = withContext(Dispatchers.IO) {
        val findings = ArrayList<AnalysisResult>()
        try {
            ZipFile(apk).use { zip ->
                val candidates = ArrayList<Pair<String, Long>>()
                val entries = zip.entries()
                while (entries.hasMoreElements()) {
                    val entry = entries.nextElement()
                    if (entry.isDirectory || !isCandidate(entry.name)) continue
                    if (entry.size > MAX_FILE_BYTES) continue
                    candidates.add(entry.name to entry.size)
                }
                candidates.sortWith(
                    compareBy<Pair<String, Long>>({ priority(it.first) }, { it.second })
                )

                var scanned = 0
                for ((name, _) in candidates) {
                    if (scanned >= MAX_FILES) break
                    val entry = zip.getEntry(name) ?: continue
                    val bytes = try {
                        zip.getInputStream(entry).use { readLimited(it, MAX_FILE_BYTES) }
                    } catch (_: Throwable) {
                        null
                    } ?: continue
                    scanned++

                    val hermes = isHermes(bytes)
                    val text = if (hermes) {
                        String(bytes, Charsets.ISO_8859_1)
                    } else {
                        String(bytes, Charsets.UTF_8)
                    }
                    if (!hermes && !looksTextual(text)) continue

                    for (hit in fileHits(name, text, hermes)) {
                        findings.add(toResult(hit))
                    }
                }

                findings.addAll(encryptedAssetFindings(zip))
            }
        } catch (_: Throwable) {
            // Asset scanning is best-effort and must never fail a scan.
        }
        findings
            .sortedWith(compareByDescending<AnalysisResult> { it.confidence })
            .take(MAX_FINDINGS)
    }

    private fun encryptedAssetFindings(zip: ZipFile): List<AnalysisResult> {
        val out = ArrayList<AnalysisResult>()
        try {
            val entries = zip.entries()
            var inspected = 0
            while (entries.hasMoreElements() &&
                out.size < MAX_ENCRYPTED_ASSETS && inspected < 5000
            ) {
                inspected++
                val entry = entries.nextElement()
                if (entry.isDirectory) continue
                val name = entry.name
                if (!name.startsWith("assets/")) continue
                val lower = name.lowercase(Locale.US)
                if (lower.contains("/vendor/") || lower.contains("/node_modules/")) continue
                if (!ENCRYPTED_EXT.containsMatchIn(lower)) continue
                if (!ENCRYPTED_PREMIUM_NAME.containsMatchIn(lower)) continue
                if (entry.size <= 0 || entry.size > MAX_ENCRYPTED_BYTES) continue

                val head = try {
                    zip.getInputStream(entry).use { input ->
                        val buf = ByteArray(minOf(entry.size, 256L).toInt())
                        var off = 0
                        while (off < buf.size) {
                            val n = input.read(buf, off, buf.size - off)
                            if (n < 0) break
                            off += n
                        }
                        buf.copyOf(off)
                    }
                } catch (_: Throwable) {
                    continue
                }
                if (!looksEncrypted(head, lower)) continue
                out.add(encryptedAssetResult(name, entry.size, head))
            }
        } catch (_: Throwable) {
            // Encrypted-asset detection is best-effort.
        }
        return out
    }

    private fun looksEncrypted(head: ByteArray, lowerName: String): Boolean {
        if (head.isEmpty()) return false
        if (lowerName.endsWith(".enc") || lowerName.endsWith(".encrypted") ||
            lowerName.endsWith(".aes") || lowerName.endsWith(".sec")
        ) return true
        var printable = 0
        for (b in head) {
            val c = b.toInt() and 0xFF
            if (c == 9 || c == 10 || c == 13 || c in 32..126) printable++
        }
        return printable * 10 < head.size * 7
    }

    private fun encryptedAssetResult(path: String, size: Long, head: ByteArray): AnalysisResult {
        val file = path.substringAfterLast('/')
        val hex = head.take(12).joinToString(" ") {
            ((it.toInt() and 0xFF) + 0x100).toString(16).substring(1)
        }
        val steps = listOf(
            "Extract the APK and copy $path to your working folder.",
            "This file looks encrypted/binary ($size bytes). It may store premium entitlements or a remote-config cache.",
            "Find the reader: search the dex for the file name \"$file\" and for javax.crypto/Cipher, SecretKeySpec, MessageDigest or Base64.",
            "Decrypt the payload offline using the embedded key/IV, or hook the reader method so the parsed premium boolean is forced true.",
            "If the app verifies a signature/checksum over this file, update or bypass that verification too.",
            "Repack and re-sign, uninstall the original, then install and verify the premium feature."
        )
        return AnalysisResult(
            type = AnalysisResult.Type.ENCRYPTED_CONFIG,
            location = path,
            method = file,
            confidence = 58,
            description = "Asset \"$path\" has an encrypted/binary entitlement-style name and payload. It is data, not code, so the dex auto-patcher cannot rewrite it; decrypt it or hook the reader.",
            patchHint = "Decrypt \"$path\" with the app key, or hook the method that parses it and force the premium boolean true.",
            className = "Asset",
            methodSignature = "asset:encrypted:$path",
            steps = steps,
            patchable = false,
            evidence = listOf("asset: $path ($size bytes)", "header: $hex")
        )
    }

    private data class Hit(
        val path: String,
        val offset: Int,
        val line: Int?,
        val token: String,
        val snippet: String,
        val type: AnalysisResult.Type,
        val confidence: Int,
        val hermes: Boolean,
        val sdk: Boolean
    )

    private fun isCandidate(path: String): Boolean {
        if (!path.startsWith("assets/")) return false
        val lower = path.lowercase(Locale.US)
        if (lower.contains("/vendor/") || lower.contains("/node_modules/")) return false
        val base = lower.substringAfterLast('/')
        if (VENDOR_FILE.containsMatchIn(base)) return false
        return lower == "assets/index.android.bundle" ||
            lower.endsWith(".bundle") ||
            lower.endsWith(".jsbundle") ||
            lower.endsWith(".js") ||
            lower.endsWith(".mjs") ||
            lower.endsWith(".cjs")
    }

    private fun priority(path: String): Int {
        val lower = path.lowercase(Locale.US)
        return when {
            lower == "assets/index.android.bundle" -> 0
            lower.endsWith(".bundle") || lower.endsWith(".jsbundle") -> 1
            lower.startsWith("assets/www/") -> 2
            else -> 3
        }
    }

    private fun isHermes(bytes: ByteArray): Boolean =
        bytes.size >= 4 &&
            bytes[0] == 0xC6.toByte() &&
            bytes[1] == 0x1F.toByte() &&
            bytes[2] == 0xBC.toByte() &&
            bytes[3] == 0x03.toByte()

    private fun looksTextual(text: String): Boolean {
        if (text.isEmpty()) return false
        val sample = minOf(text.length, 4096)
        var bad = 0
        for (i in 0 until sample) {
            val c = text[i]
            if (c != '\n' && c != '\r' && c != '\t' && Character.isISOControl(c)) bad++
        }
        return bad * 10 <= sample
    }

    private fun readLimited(input: InputStream, max: Long): ByteArray? {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(16 * 1024)
        var total = 0L
        while (true) {
            val read = input.read(buf)
            if (read < 0) break
            total += read
            if (total > max) return null
            out.write(buf, 0, read)
        }
        return out.toByteArray()
    }

    private fun fileHits(path: String, text: String, hermes: Boolean): List<Hit> {
        val best = LinkedHashMap<String, Hit>()
        var seen = 0

        for (match in GATE_TOKEN.findAll(text)) {
            if (++seen > MAX_TOKEN_MATCHES) break
            val token = match.value
            val key = token.lowercase(Locale.US)
            val start = match.range.first
            val end = match.range.last + 1
            val snippet = contextWindow(text, start, end)
            val wide = clean(
                text.substring(maxOf(0, start - 180), minOf(text.length, end + 180))
            )
            val (type, confidence) = classify(wide)

            val previous = best[key]
            if (previous == null || confidence > previous.confidence) {
                best[key] = Hit(
                    path = path,
                    offset = start,
                    line = null,
                    token = token,
                    snippet = snippet,
                    type = type,
                    confidence = confidence,
                    hermes = hermes,
                    sdk = false
                )
            }
        }

        if (best.size < MAX_PER_FILE) {
            val sdk = SDK_TOKEN.find(text)
            if (sdk != null) {
                val start = sdk.range.first
                val end = sdk.range.last + 1
                val snippet = contextWindow(text, start, end)
                val wide = clean(
                    text.substring(maxOf(0, start - 180), minOf(text.length, end + 180))
                )
                val type = when {
                    PREF_HINT.containsMatchIn(wide) -> AnalysisResult.Type.PREF_GATE
                    NETWORK_HINT.containsMatchIn(wide) -> AnalysisResult.Type.NETWORK_VERIFY
                    else -> AnalysisResult.Type.BILLING_GATE
                }
                val key = "sdk:" + sdk.value.lowercase(Locale.US).trim()
                best.putIfAbsent(
                    key,
                    Hit(
                        path = path,
                        offset = start,
                        line = null,
                        token = sdk.value.trim(),
                        snippet = snippet,
                        type = type,
                        confidence = 55,
                        hermes = hermes,
                        sdk = true
                    )
                )
            }
        }

        val selected = best.values
            .sortedWith(compareByDescending<Hit> { it.confidence }.thenBy { it.offset })
            .take(MAX_PER_FILE)

        return assignLines(text, selected)
    }

    private fun classify(window: String): Pair<AnalysisResult.Type, Int> {
        var confidence = 50
        val type = when {
            BILLING_HINT.containsMatchIn(window) -> {
                confidence += 20
                AnalysisResult.Type.BILLING_GATE
            }
            PREF_HINT.containsMatchIn(window) -> {
                confidence += 14
                AnalysisResult.Type.PREF_GATE
            }
            NETWORK_HINT.containsMatchIn(window) -> {
                confidence += 12
                AnalysisResult.Type.NETWORK_VERIFY
            }
            else -> AnalysisResult.Type.WEB_GATE
        }
        if (UNLOCK_HINT.containsMatchIn(window)) confidence += 8
        if (window.contains("if") || window.contains("?")) confidence += 5
        if (FALSE_HINT.containsMatchIn(window)) confidence += 4
        return type to minOf(90, confidence)
    }

    private fun assignLines(text: String, hits: List<Hit>): List<Hit> {
        val ordered = hits.sortedBy { it.offset }
        val lines = IntArray(ordered.size)
        var line = 1
        var cursor = 0
        ordered.forEachIndexed { index, hit ->
            var p = cursor
            val limit = minOf(hit.offset, text.length)
            while (p < limit) {
                if (text[p] == '\n') line++
                p++
            }
            cursor = p
            lines[index] = line
        }
        return ordered.mapIndexed { index, hit -> hit.copy(line = lines[index]) }
    }

    private fun contextWindow(text: String, start: Int, end: Int): String {
        val from = maxOf(0, start - 70)
        val to = minOf(text.length, end + 70)
        val cleaned = clean(text.substring(from, to))
        return if (cleaned.length > MAX_SNIPPET) cleaned.take(MAX_SNIPPET) + "…" else cleaned
    }

    private fun clean(raw: String): String {
        val sb = StringBuilder(raw.length)
        var lastSpace = false
        for (c in raw) {
            val ch = if (Character.isISOControl(c)) ' ' else c
            if (ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r') {
                if (!lastSpace) sb.append(' ')
                lastSpace = true
            } else {
                sb.append(ch)
                lastSpace = false
            }
        }
        return sb.toString().trim()
    }

    private fun toResult(hit: Hit): AnalysisResult {
        val location = if (hit.hermes) {
            "${hit.path} (Hermes) @ 0x${hit.offset.toString(16)}"
        } else {
            "${hit.path}:${hit.line ?: 1}"
        }
        val signature = if (hit.hermes) {
            "asset:${hit.path}@${hit.offset.toString(16)}:${hit.token}"
        } else {
            "asset:${hit.path}:${hit.line ?: 1}:${hit.token}"
        }
        val where = if (hit.hermes) {
            "${hit.path} (Hermes bytecode, offset 0x${hit.offset.toString(16)})"
        } else {
            "${hit.path} line ${hit.line ?: 1}"
        }

        val description = when {
            hit.sdk ->
                "JavaScript includes an in-app purchase SDK (${hit.token}). The entitlement decision is in the web/JS bundle, so the dex auto-patcher cannot change it."
            hit.type == AnalysisResult.Type.BILLING_GATE ->
                "JavaScript bundle reads a Play/App Store purchase state near \"${hit.token}\". The gate lives in the JS asset, not in dex, so it must be edited manually."
            hit.type == AnalysisResult.Type.PREF_GATE ->
                "JavaScript reads a stored premium flag (\"${hit.token}\") from local storage or preferences. Editing the asset can force the gate open."
            hit.type == AnalysisResult.Type.NETWORK_VERIFY ->
                "JavaScript verifies entitlement against a server near \"${hit.token}\". A server-side check may re-lock the feature after patching."
            hit.hermes ->
                "Hermes bytecode references \"${hit.token}\". This is a JS gate compiled to Hermes; patch the bytecode manually (or rebuild from JS source)."
            else ->
                "JavaScript gate \"${hit.token}\" controls premium/VIP/Pro access. Manual asset edit is required — dex auto-patching cannot reach it."
        }

        val hint = when {
            hit.sdk ->
                "Manual edit: find the entitlement flag set after purchase/restore near \"${hit.token}\" and force it true."
            hit.hermes ->
                "Manual edit: disassemble with hbctool, patch the branch/constant for \"${hit.token}\", reassemble."
            else ->
                "Auto-rewrite: boolean guards/assignments for \"${hit.token}\" are flipped when patched; otherwise edit manually."
        }

        val steps = buildSteps(hit, where)
        val auto = !hit.hermes && !hit.sdk

        val evidence = ArrayList<String>(2)
        evidence.add("match: ${hit.token}")
        evidence.add("context: ${hit.snippet}")

        return AnalysisResult(
            type = hit.type,
            location = location,
            method = hit.token,
            line = if (hit.hermes) null else hit.line,
            confidence = hit.confidence,
            description = description,
            patchHint = hint,
            className = "JavaScript",
            classType = "",
            methodSignature = signature,
            returnType = "",
            steps = steps,
            patchable = auto,
            callerCount = 0,
            evidence = evidence,
            assetPath = hit.path,
            assetToken = hit.token
        )
    }

    private fun buildSteps(hit: Hit, where: String): List<String> {
        val steps = mutableListOf<String>()
        if (hit.hermes) {
            steps += "This bundle is Hermes bytecode (magic c6 1f bc 03), not plain JavaScript."
            steps += "Extract it: unzip the APK and locate ${hit.path}."
            steps += "Disassemble with hbctool (hbctool disasm ${hit.path} out/) and search for \"${hit.token}\" or the context shown in evidence."
            steps += "Find the function that sets or checks \"${hit.token}\" and patch the branch/constant to grant access, then reassemble with hbctool asm out/ ${hit.path}.new."
            steps += "Replace the file in the APK (keep the entry name and compression), re-sign with apksigner and install after uninstalling the original."
            steps += "Dex findings can still be auto-patched separately; this Hermes gate is manual only."
            return steps
        }

        steps += "Extract the APK: apktool d app.apk (or unzip app.apk)."
        steps += "Open $where and search for \"${hit.token}\" (the snippet in Evidence shows the exact context)."
        when {
            hit.sdk ->
                steps += "This bundle ships an in-app purchase SDK. Find the entitlement flag or purchase/restore handler near \"${hit.token}\" and force it to true."
            hit.type == AnalysisResult.Type.BILLING_GATE ->
                steps += "Locate the purchase/entitlement handler near \"${hit.token}\". Skip the purchase-state check or set the premium flag to true after restorePurchases/initialization."
            hit.type == AnalysisResult.Type.PREF_GATE ->
                steps += "Change the stored preference read (localStorage/AsyncStorage) or override the flag so \"${hit.token}\" always evaluates to true."
            hit.type == AnalysisResult.Type.NETWORK_VERIFY ->
                steps += "The app verifies entitlement with a server. Change the response handling so \"${hit.token}\" becomes true even when the server denies it; expect server-side re-checks."
            else ->
                steps += "Change the guard that uses \"${hit.token}\" so the premium branch always runs (e.g. force the condition to true or set the flag to true)."
        }
        steps += "Edit the file in place (keep the same path inside the APK), then rebuild with apktool b or re-zip preserving the original entries."
        steps += "Re-sign the APK (apksigner sign) and install after uninstalling the original (signatures differ)."
        steps += "Launch the app and verify the premium/VIP/Pro feature. If names are minified, use the snippet above to locate the code."
        return steps
    }
}

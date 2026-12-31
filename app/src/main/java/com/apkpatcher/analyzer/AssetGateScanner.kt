package com.apkpatcher.analyzer

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.Locale
import java.util.zip.ZipFile

/**
 * Scans JavaScript / web assets inside an APK for premium, VIP, Pro, subscription
 * and paywall gates. Covers Cordova / Ionic / Capacitor (`assets/www/`) and
 * React Native bundles (`assets/index.android.bundle`, plain JS or Hermes bytecode).
 *
 * Plain-JS gate findings are auto-patchable by JsGatePatcher. Hermes bundles are
 * parsed with [HermesBytecode] so findings come from the real string table (id,
 * kind, storage offset, neighbouring strings) and carry version-specific HASM
 * patch guidance plus walker-verified in-place plans (direct string-xref
 * candidates first, then a caller-site proximity heuristic fallback when the
 * xref function itself has no safe LoadConstFalse plan).
 */
object AssetGateScanner {
    private const val MAX_FILES = 80
    private const val MAX_FILE_BYTES = 12L * 1024 * 1024
    private const val MAX_HERMES_BYTES = 32L * 1024 * 1024
    private const val MAX_FINDINGS = 12
    private const val MAX_PER_FILE = 4
    private const val MAX_SNIPPET = 150
    private const val MAX_TOKEN_MATCHES = 120
    private const val MAX_ENCRYPTED_ASSETS = 3
    private const val MAX_ENCRYPTED_BYTES = 2L * 1024 * 1024
    private const val MAX_ENCRYPTED_INSPECT_BYTES = 64 * 1024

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

    /**
     * Lua-specific gate identifiers: game scripts in LÖVE / Cocos2d-x / Solar2D
     * commonly use snake_case flags (is_premium, has_pro) in addition to the
     * camelCase forms already matched by [GATE_TOKEN].
     */
    private val LUA_GATE_TOKEN = Regex(
        "(?i)\\b(is_?premium|is_?pro|is_?vip|is_?subscribed|is_?purchased|" +
            "is_?paid|is_?licensed|is_?entitled|is_?adfree|is_?ad_?free|" +
            "is_?full_?version|is_?trial|is_?trial_?active|" +
            "is_?pro_?user|is_?premium_?user|is_?vip_?user|is_?pro_?member|" +
            "is_?premium_?member|is_?subscriber|has_?premium|has_?pro|" +
            "has_?vip|has_?subscription|has_?entitlement|has_?purchased|" +
            "premium_?user|pro_?user|vip_?user|premium_?unlocked|pro_?unlocked|" +
            "is_?premium_?unlocked|is_?pro_?unlocked|subscription_?active|" +
            "entitlement_?active|premium_?active|is_?premium_?active|" +
            "is_?subscription_?active|user_?is_?premium|user_?is_?pro|" +
            "remove_?ads|remove_?adverts|no_?ads|ad_?free|premium_?enabled|" +
            "premium_?purchased|has_?no_?ads|vip_?enabled|pro_?enabled)\\b"
    )

    /** In-app purchase SDK markers used by Lua game engines. */
    private val LUA_SDK_TOKEN = Regex(
        "(?i)(sdkbox|plugin\\.iap|plugin\\.purchases|require\\s*\\(?\\s*[\"']iap[\"']|" +
            "require\\s*\\(?\\s*[\"']store[\"']|iap\\.init|iap\\.purchase|" +
            "IAP\\.|StoreKit|InAppPurchase|lua_iap|billingclient)"
    )

    private val BILLING_HINT = Regex(
        "(?i)(Purchases\\.|react-native-iap|react-native-purchases|cordova-plugin-purchase|" +
            "InAppPurchase|getProducts|getSubscriptions|purchasePackage|purchaseProduct|" +
            "buyProduct|restorePurchases|StoreKit|billingclient|requestPurchase|" +
            "getOfferings|purchaseUpdatedListener|sdkbox|plugin\\.iap|iap\\.purchase|" +
            "iap\\.restore|purchase_?callback|store_?purchase)"
    )
    private val PREF_HINT = Regex(
        "(?i)(localStorage|sessionStorage|AsyncStorage|CapacitorStorage|" +
            "@capacitor/preferences|Preferences\\.|getItem\\(|getBoolean\\(|" +
            "SharedPreferences|UserDefaults|cc\\.UserDefault|UserDefault:get|love\\.filesystem)"
    )
    private val NETWORK_HINT = Regex(
        "(?i)(fetch\\(|axios|XMLHttpRequest|https?://|/verify|/validate|" +
            "verifyReceipt|validateReceipt|receipt|entitlements?|/api/|" +
            "http\\.request|network\\.request|socket\\.http)"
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

    private data class AssetData(
        val bytes: ByteArray,
        val hermes: Boolean
    )

    private data class HermesInfo(
        val version: Int,
        val layoutClass: String,
        val stringId: Int,
        val stringOffset: Int,
        val isIdentifier: Boolean,
        val isUtf16: Boolean,
        val functionCount: Int,
        val stringCount: Int,
        val hasDebugInfo: Boolean,
        val truncated: Boolean,
        val segmentId: Int,
        /** Ranked candidate functions containing this string id as a 32-bit operand. */
        val candidateFunctions: List<Int> = emptyList(),
        /** Labels like "#12 isPremiumChecker" (name resolved when available). */
        val candidateLabels: List<String> = emptyList(),
        /** Labels with bytecode offset and hit count, e.g. "#12 foo @0x1a2b0 (2 hits)". */
        val candidateDetails: List<String> = emptyList(),
        /** Candidate functions from the weaker 16-bit operand scan. */
        val candidate16Functions: List<Int> = emptyList(),
        val candidate16Labels: List<String> = emptyList(),
        val candidate16Details: List<String> = emptyList(),
        /** Walker-verified patchable gate function for AUTO-PATCH, when present. */
        val patchableFunctionIndex: Int? = null,
        val patchSiteOffset: Int? = null,
        /** GatePatchMode name (SINGLE/MULTI/BODY_REPLACE) for the AUTO-PATCH plan. */
        val patchMode: String? = null,
        /** "direct" for a string-xref function, "proximity" for a nearby caller heuristic candidate. */
        val patchSource: String? = null,
        val proximityAnchorFunction: Int? = null,
        val proximityDistance: Int? = null,
        /** Nearby functions with walker-verified gate plans (caller-site proximity heuristic). */
        val proximityFunctions: List<Int> = emptyList(),
        val proximityLabels: List<String> = emptyList(),
        val proximityDetails: List<String> = emptyList()
    )

    suspend fun scan(apk: File): List<AnalysisResult> = withContext(Dispatchers.IO) {
        val scanJob = currentCoroutineContext()[kotlinx.coroutines.Job]
        val findings = ArrayList<AnalysisResult>()
        try {
            ZipFile(apk).use { zip ->
                val candidates = ArrayList<Pair<String, Long>>()
                val entries = zip.entries()
                while (entries.hasMoreElements()) {
                    val entry = entries.nextElement()
                    if (entry.isDirectory || !isCandidate(entry.name)) continue
                    if (entry.size > MAX_HERMES_BYTES) continue
                    candidates.add(entry.name to entry.size)
                }
                candidates.sortWith(
                    compareBy<Pair<String, Long>>({ priority(it.first) }, { it.second })
                )

                var scanned = 0
                for ((name, _) in candidates) {
                    currentCoroutineContext().ensureActive()
                    if (scanned >= MAX_FILES) break
                    val asset = readAsset(zip, name) ?: continue
                    scanned++

                    if (asset.hermes) {
                        val bundle = HermesBytecode.parse(asset.bytes)
                        if (bundle != null) {
                            for (hit in hermesStringHits(name, bundle, asset.bytes, isActive = { scanJob?.isActive != false })) {
                                findings.add(toResult(hit))
                            }
                        } else {
                            for (hit in rawHermesHits(name, asset.bytes)) {
                                findings.add(toResult(hit))
                            }
                        }
                    } else {
                        val text = String(asset.bytes, Charsets.UTF_8)
                        if (!looksTextual(text)) continue
                        val lua = isLuaScriptName(name)
                        for (hit in fileHits(name, text, false, lua)) {
                            findings.add(toResult(hit))
                        }
                    }
                }

                findings.addAll(encryptedAssetFindings(zip))
            }
        } catch (t: CancellationException) {
            throw t
        } catch (_: Throwable) {
            // Asset scanning is best-effort and must never fail a scan.
        }
        findings
            .sortedWith(compareByDescending<AnalysisResult> { it.confidence })
            .take(MAX_FINDINGS)
    }

    /**
     * Reads one asset once. Sniffs the first 8 bytes so Hermes bundles may use a
     * larger (bounded) size limit than plain JS without loading huge text files.
     */
    private fun readAsset(zip: ZipFile, name: String): AssetData? {
        val entry = zip.getEntry(name) ?: return null
        return try {
            zip.getInputStream(entry).use { input ->
                val head = ByteArray(8)
                var headLen = 0
                while (headLen < head.size) {
                    val n = input.read(head, headLen, head.size - headLen)
                    if (n < 0) break
                    headLen += n
                }
                if (headLen <= 0) return null
                val hermes = HermesBytecode.looksLike(head, headLen)
                val limit = if (hermes) MAX_HERMES_BYTES else MAX_FILE_BYTES
                if (entry.size > limit) return null

                val initial = when {
                    entry.size in 1L..(1L shl 20) -> entry.size.toInt()
                    else -> 64 * 1024
                }
                val out = ByteArrayOutputStream(initial)
                out.write(head, 0, headLen)
                val buf = ByteArray(16 * 1024)
                var total = headLen.toLong()
                while (true) {
                    val n = input.read(buf)
                    if (n < 0) break
                    total += n
                    if (total > limit) return null
                    out.write(buf, 0, n)
                }
                AssetData(out.toByteArray(), hermes)
            }
        } catch (t: CancellationException) {
            throw t
        } catch (_: Throwable) {
            null
        }
    }

    // ---------------------------------------------------------------------
    // Hermes bytecode string-table scan
    // ---------------------------------------------------------------------

    private fun hermesStringHits(
        path: String,
        bundle: HermesBytecode.Bundle,
        bytes: ByteArray,
        isActive: () -> Boolean = { true }
    ): List<Hit> {
        val best = LinkedHashMap<String, Hit>()
        val strings = bundle.strings
        for (index in strings.indices) {
            val entry = strings[index]
            val value = entry.value
            var seen = 0
            for (match in GATE_TOKEN.findAll(value)) {
                if (++seen > 4) break
                val token = match.value
                val key = token.lowercase(Locale.US)
                val context = hermesContext(strings, index)
                val (type, confidence) = classify(context)
                val adjusted = minOf(92, confidence + if (entry.isIdentifier) 6 else 4)
                val previous = best[key]
                if (previous == null || adjusted > previous.confidence) {
                    best[key] = hermesHit(
                        path = path,
                        bundle = bundle,
                        entry = entry,
                        token = token,
                        context = context,
                        type = type,
                        confidence = adjusted,
                        sdk = false
                    )
                }
            }

            if (best.size < MAX_PER_FILE) {
                val sdk = SDK_TOKEN.find(value)
                if (sdk != null) {
                    val token = sdk.value.trim()
                    val key = "sdk:" + token.lowercase(Locale.US)
                    if (!best.containsKey(key)) {
                        val context = hermesContext(strings, index)
                        val type = when {
                            PREF_HINT.containsMatchIn(context) -> AnalysisResult.Type.PREF_GATE
                            NETWORK_HINT.containsMatchIn(context) -> AnalysisResult.Type.NETWORK_VERIFY
                            else -> AnalysisResult.Type.BILLING_GATE
                        }
                        best[key] = hermesHit(
                            path = path,
                            bundle = bundle,
                            entry = entry,
                            token = token,
                            context = context,
                            type = type,
                            confidence = 61,
                            sdk = true
                        )
                    }
                }
            }
        }
        val selected = best.values
            .sortedWith(
                compareByDescending<Hit> { it.confidence }
                    .thenBy { it.hermesInfo?.stringId ?: it.offset }
            )
            .take(MAX_PER_FILE)

        val stringIds = selected.mapNotNull { it.hermesInfo?.stringId }.toSet()
        if (stringIds.isEmpty()) return selected
        val xrefs = HermesBytecode.findStringXrefDetails(
            bytes, bundle, stringIds, isActive = isActive
        )
        val xrefs16 = HermesBytecode.findStringXrefDetails16(
            bytes, bundle, stringIds, isActive = isActive
        )
        if (xrefs.isEmpty() && xrefs16.isEmpty()) return selected
        val nameByStringId = HashMap<Int, String>()
        for (entry in bundle.strings) nameByStringId[entry.id] = entry.value
        val nameIdByFunction = HashMap<Int, Int>()
        for (fn in bundle.functions) nameIdByFunction[fn.index] = fn.nameStringId
        fun label(functionIndex: Int): String {
            val name = nameIdByFunction[functionIndex]?.let { nameByStringId[it] }
            return if (name.isNullOrBlank()) "#$functionIndex" else "#$functionIndex $name"
        }
        fun detail(x: HermesBytecode.StringXref): String {
            val suffix = if (x.hitCount == 1) "hit" else "hits"
            return "${label(x.functionIndex)} @0x${x.functionOffset.toString(16)} " +
                "size 0x${x.functionSize.toString(16)}, " +
                "(${x.hitCount} $suffix, first operand @0x${x.firstHitOffset.toString(16)})"
        }
        fun nearbyDetail(nearby: HermesBytecode.NearbyGate): String {
            val site = nearby.plan.sites.first()
            return "${label(nearby.functionIndex)} (distance ${nearby.indexDistance} from " +
                "${label(nearby.anchorFunctionIndex)}, ${nearby.plan.mode.name}, " +
                "first patch site @0x${site.toString(16)})"
        }
        val enriched = ArrayList<Hit>(selected.size)
        for (hit in selected) {
            val info = hit.hermesInfo
            val candidates = info?.let { xrefs[it.stringId] }.orEmpty()
            val candidates16 = info?.let { xrefs16[it.stringId] }.orEmpty()
            if (info == null || (candidates.isEmpty() && candidates16.isEmpty())) {
                enriched.add(hit)
                continue
            }
            enriched.add(
                hit.copy(
                    hermesInfo = info.copy(
                        candidateFunctions = candidates.map { it.functionIndex },
                        candidateLabels = candidates.map { label(it.functionIndex) },
                        candidateDetails = candidates.map { detail(it) },
                        candidate16Functions = candidates16.map { it.functionIndex },
                        candidate16Labels = candidates16.map { label(it.functionIndex) },
                        candidate16Details = candidates16.map { detail(it) }
                    )
                )
            )
        }

        // Direct walker-verified patch plans win over the proximity heuristic.
        val claimedPatchFunctions = HashSet<Int>()
        val directPass = ArrayList<Hit>(enriched.size)
        for (hit in enriched) {
            val info = hit.hermesInfo
            // 32-bit xref candidates first, then 16-bit-only candidates
            // (GetByIdShort/LoadConstString getters with no LoadConstFalse,
            // patchable via the xref BODY_REPLACE plan).
            val directCandidates = (info?.candidateFunctions.orEmpty() +
                info?.candidate16Functions.orEmpty()).distinct()
            if (info == null || directCandidates.isEmpty()) {
                directPass.add(hit)
                continue
            }
            var patchFunction: Int? = null
            var patchSite: Int? = null
            var patchMode: String? = null
            for (cand in directCandidates) {
                val plan = HermesBytecode.gatePatchPlan(bytes, bundle, cand) ?: continue
                patchFunction = cand
                patchSite = plan.sites.first()
                patchMode = plan.mode.name
                break
            }
            val chosen = patchFunction
            if (chosen == null) {
                directPass.add(hit)
            } else {
                claimedPatchFunctions.add(chosen)
                directPass.add(
                    hit.copy(
                        hermesInfo = info.copy(
                            patchableFunctionIndex = chosen,
                            patchSiteOffset = patchSite,
                            patchMode = patchMode,
                            patchSource = "direct"
                        )
                    )
                )
            }
        }

        // If a gate string only appears in a non-patchable accessor/helper,
        // fall back to nearby functions with a walker-verified gate plan.
        val proximityPass = ArrayList<Hit>(directPass.size)
        for (hit in directPass) {
            val info = hit.hermesInfo
            val anchors = (info?.candidateFunctions.orEmpty() +
                info?.candidate16Functions.orEmpty()).distinct()
            if (info == null || info.patchableFunctionIndex != null || anchors.isEmpty()) {
                proximityPass.add(hit)
                continue
            }
            val nearby = HermesBytecode.findNearbyGateCandidates(
                bytes = bytes,
                bundle = bundle,
                anchorFunctionIndices = anchors,
                maxDistance = 4,
                maxResults = 8,
                isActive = isActive
            )
            val available = nearby
                .filter { it.functionIndex !in claimedPatchFunctions }
                .take(4)
            if (available.isEmpty()) {
                proximityPass.add(hit)
                continue
            }
            val chosen = available.first()
            claimedPatchFunctions.add(chosen.functionIndex)
            proximityPass.add(
                hit.copy(
                    hermesInfo = info.copy(
                        patchableFunctionIndex = chosen.functionIndex,
                        patchSiteOffset = chosen.plan.sites.first(),
                        patchMode = chosen.plan.mode.name,
                        patchSource = "proximity",
                        proximityAnchorFunction = chosen.anchorFunctionIndex,
                        proximityDistance = chosen.indexDistance,
                        proximityFunctions = available.map { it.functionIndex },
                        proximityLabels = available.map { label(it.functionIndex) },
                        proximityDetails = available.map { nearbyDetail(it) }
                    )
                )
            )
        }
        return proximityPass
    }

    private fun hermesContext(strings: List<HermesBytecode.Entry>, index: Int): String {
        val sb = StringBuilder()
        sb.append(clean(strings[index].value).take(120))
        val from = maxOf(0, index - 2)
        val to = minOf(strings.lastIndex, index + 2)
        for (i in from..to) {
            if (i == index) continue
            val neighbour = clean(strings[i].value)
            if (neighbour.isEmpty()) continue
            sb.append(" | ")
            sb.append(neighbour.take(48))
        }
        return sb.toString()
    }

    private fun hermesHit(
        path: String,
        bundle: HermesBytecode.Bundle,
        entry: HermesBytecode.Entry,
        token: String,
        context: String,
        type: AnalysisResult.Type,
        confidence: Int,
        sdk: Boolean
    ): Hit {
        val header = bundle.header
        val cleaned = clean(context)
        val snippet = if (cleaned.length > MAX_SNIPPET) {
            cleaned.take(MAX_SNIPPET) + "…"
        } else {
            cleaned
        }
        return Hit(
            path = path,
            offset = entry.storageOffset,
            line = null,
            token = token,
            snippet = snippet,
            type = type,
            confidence = confidence,
            hermes = true,
            sdk = sdk,
            hermesInfo = HermesInfo(
                version = header.version,
                layoutClass = header.layoutClass,
                stringId = entry.id,
                stringOffset = entry.storageOffset,
                isIdentifier = entry.isIdentifier,
                isUtf16 = entry.isUtf16,
                functionCount = header.functionCount,
                stringCount = header.stringCount,
                hasDebugInfo = header.hasDebugInfo,
                truncated = bundle.truncated || entry.truncated,
                segmentId = header.segmentId
            )
        )
    }

    /**
     * Last-resort scan when the HBC header or string table could not be parsed
     * (delta form, unknown layout, or truncated bundle). Results are still
     * manual-only and clearly marked as a raw byte fallback.
     */
    private fun rawHermesHits(path: String, bytes: ByteArray): List<Hit> {
        val text = String(bytes, Charsets.ISO_8859_1)
        return fileHits(path, text, hermes = true).map {
            it.copy(
                type = AnalysisResult.Type.HERMES_GATE,
                confidence = maxOf(40, it.confidence - 6)
            )
        }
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

                val probe = try {
                    zip.getInputStream(entry).use { input ->
                        val buf = ByteArray(minOf(entry.size, MAX_ENCRYPTED_INSPECT_BYTES.toLong()).toInt())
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
                if (!looksEncrypted(probe.copyOf(minOf(probe.size, 256)), lower) &&
                    !looksBase64Payload(probe)
                ) continue
                out.add(encryptedAssetResult(name, entry.size, probe))
            }
        } catch (_: Throwable) {
            // Encrypted-asset detection is best-effort.
        }
        return out
    }

    private fun looksBase64Payload(bytes: ByteArray): Boolean {
        if (bytes.size < 16) return false
        var base64ish = 0
        for (b in bytes) {
            val c = b.toInt() and 0xFF
            if (c in 0x30..0x39 || c in 0x41..0x5A || c in 0x61..0x7A ||
                c == '+'.code || c == '/'.code || c == '='.code ||
                c == '\n'.code || c == '\r'.code || c == '\t'.code || c == ' '.code
            ) {
                base64ish++
            }
        }
        return base64ish * 10 >= bytes.size * 9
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

    private fun encryptedAssetResult(path: String, size: Long, bytes: ByteArray): AnalysisResult {
        val file = path.substringAfterLast('/')
        val head = bytes.copyOf(minOf(bytes.size, 12))
        val hex = head.joinToString(" ") {
            ((it.toInt() and 0xFF) + 0x100).toString(16).substring(1)
        }
        val inspection = EncryptedAssetInspector.inspect(bytes, path, size)
        val steps = ArrayList<String>()
        steps.add("Extract the APK and copy $path to your working folder.")
        steps.add("This file looks encrypted/binary ($size bytes). Inspector: ${inspection.summary}.")
        when {
            inspection.base64 -> steps.add(
                "The payload is Base64 text. Decode it with `base64 -d $file > $file.decoded` " +
                    "(or CyberChef From_Base64), then inspect the decoded bytes."
            )
            inspection.xorKey != null -> {
                val key = inspection.xorKey
                steps.add(
                    "The header decodes with single-byte XOR key 0x${key.toString(16).padStart(2, '0')}. " +
                        "Test: `python3 -c \"import pathlib; d=pathlib.Path('$file').read_bytes(); " +
                        "print(bytes(b^$key for b in d)[:200])\"`."
                )
            }
            inspection.blockCipher -> steps.add(
                "The payload is $size bytes (a multiple of 16), so it may be AES-CBC/ECB. " +
                    "Locate the key/IV or password in dex/native code, decrypt with CyberChef or OpenSSL, " +
                    "then replace the asset at the same path."
            )
            else -> steps.add(
                "Decrypt the payload offline using the embedded key/IV, or hook the reader method so the " +
                    "parsed premium boolean is forced true."
            )
        }
        steps.add("Find the reader: search the dex for the file name \"$file\" and for javax.crypto/Cipher, SecretKeySpec, MessageDigest or Base64.")
        steps.add("If the app verifies a signature/checksum over this file, update or bypass that verification too.")
        steps.add("Repack and re-sign, uninstall the original, then install and verify the premium feature.")

        val evidence = ArrayList<String>()
        evidence.add("asset: $path ($size bytes)")
        evidence.add("inspector: ${inspection.summary}")
        evidence.add("header: $hex")
        inspection.notes.forEach { evidence.add("inspector: $it") }

        return AnalysisResult(
            type = AnalysisResult.Type.ENCRYPTED_CONFIG,
            location = path,
            method = file,
            confidence = 58,
            description = "Asset \"$path\" has an encrypted/binary entitlement-style name and payload. " +
                "Inspector: ${inspection.summary}. It is data, not code, so the dex auto-patcher cannot " +
                "rewrite it; decrypt it or hook the reader.",
            patchHint = "Decrypt \"$path\" with the app key, or hook the method that parses it and force the premium boolean true.",
            className = "Asset",
            methodSignature = "asset:encrypted:$path",
            steps = steps,
            patchable = false,
            evidence = evidence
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
        val sdk: Boolean,
        val hermesInfo: HermesInfo? = null,
        val lua: Boolean = false
    )

    private fun isLuaScriptName(path: String): Boolean =
        path.lowercase(Locale.US).endsWith(".lua")

    private fun isCandidate(path: String): Boolean {
        if (!path.startsWith("assets/")) return false
        val lower = path.lowercase(Locale.US)
        if (lower.endsWith(".lua") && AppProfiler.isVlcLuaHelper(lower)) return false
        if (lower.contains("/vendor/") || lower.contains("/node_modules/")) return false
        val base = lower.substringAfterLast('/')
        if (VENDOR_FILE.containsMatchIn(base)) return false
        return lower == "assets/index.android.bundle" ||
            lower.endsWith(".bundle") ||
            lower.endsWith(".jsbundle") ||
            lower.endsWith(".hbc") ||
            lower.endsWith(".js") ||
            lower.endsWith(".mjs") ||
            lower.endsWith(".cjs") ||
            lower.endsWith(".lua")
    }

    private fun priority(path: String): Int {
        val lower = path.lowercase(Locale.US)
        return when {
            lower == "assets/index.android.bundle" -> 0
            lower.endsWith(".bundle") || lower.endsWith(".jsbundle") -> 1
            lower.startsWith("assets/www/") -> 2
            lower.endsWith(".lua") -> 3
            else -> 4
        }
    }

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

    private fun fileHits(
        path: String,
        text: String,
        hermes: Boolean,
        lua: Boolean = false
    ): List<Hit> {
        val best = LinkedHashMap<String, Hit>()
        var seen = 0
        val gateRegex = if (lua) LUA_GATE_TOKEN else GATE_TOKEN

        for (match in gateRegex.findAll(text)) {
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
                    sdk = false,
                    lua = lua
                )
            }
        }

        if (best.size < MAX_PER_FILE) {
            val sdk = (if (lua) LUA_SDK_TOKEN else SDK_TOKEN).find(text)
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
                        sdk = true,
                        lua = lua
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
        val info = hit.hermesInfo
        if (info != null) return hermesResult(hit, info)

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
        val lang = if (hit.lua) "Lua script" else "JavaScript"

        val description = when {
            hit.sdk ->
                "$lang includes an in-app purchase SDK (${hit.token}). The SDK entitlement flow is manual-only; force the premium flag it sets to true."
            hit.type == AnalysisResult.Type.BILLING_GATE ->
                "$lang reads a Play/App Store purchase state near \"${hit.token}\". The gate lives in the script asset: local boolean guards/assignments can be auto-rewritten, otherwise edit manually."
            hit.type == AnalysisResult.Type.PREF_GATE ->
                "$lang reads a stored premium flag (\"${hit.token}\") from local storage or preferences. Editing the asset can force the gate open."
            hit.type == AnalysisResult.Type.NETWORK_VERIFY ->
                "$lang verifies entitlement against a server near \"${hit.token}\". A server-side check may re-lock the feature after patching."
            hit.hermes ->
                "Hermes bytecode references \"${hit.token}\". This is a JS gate compiled to Hermes; patch the bytecode manually (or rebuild from JS source)."
            else ->
                "$lang gate \"${hit.token}\" controls premium/VIP/Pro access. Local boolean guards/assignments can be auto-rewritten; complex logic needs a manual edit."
        }

        val hint = when {
            hit.sdk ->
                "Manual edit: find the entitlement flag set after purchase/restore near \"${hit.token}\" and force it true."
            hit.hermes ->
                "Manual edit: confirm the HBC version with hermes-decomp info/hbc-file-parser, disassemble with a matching tool, patch the branch/constant for \"${hit.token}\", reassemble and re-sign."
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
            className = if (hit.lua) "Lua" else "JavaScript",
            classType = "",
            methodSignature = signature,
            returnType = "",
            steps = steps,
            patchable = auto,
            autoSelect = auto,
            callerCount = 0,
            evidence = evidence,
            assetPath = hit.path,
            assetToken = hit.token,
            patchEngine = if (auto && hit.lua) LuaGatePatcher.PATCH_ENGINE else null
        )
    }

    private fun hermesResult(hit: Hit, info: HermesInfo): AnalysisResult {
        val kind = if (info.isIdentifier) "Identifier" else "String"
        val location = "${hit.path} (Hermes v${info.version} · string #${info.stringId})"
        val subtype = when (hit.type) {
            AnalysisResult.Type.BILLING_GATE -> "billing/purchase gate"
            AnalysisResult.Type.PREF_GATE -> "stored-preference gate"
            AnalysisResult.Type.NETWORK_VERIFY -> "network entitlement check"
            else -> "premium/entitlement gate"
        }
        val proximity = info.patchSource == "proximity"
        val description = buildString {
            append("Hermes v${info.version} string #${info.stringId} ($kind) \"${hit.token}\" is a $subtype in ${hit.path}.")
            if (hit.snippet.isNotBlank()) {
                append(" Nearby strings: ${hit.snippet.take(140)}.")
            }
            if (info.patchableFunctionIndex != null) {
                if (proximity) {
                    append(" AUTO-PATCH (caller-site proximity heuristic) can patch nearby function " +
                        "#${info.patchableFunctionIndex} (${patchModeLabel(info)} walker-verified, " +
                        "distance ${info.proximityDistance ?: 0} from xref #${info.proximityAnchorFunction ?: -1}) " +
                        "in place; verify in HASM if it did not change the gate.")
                } else {
                    append(" AUTO-PATCH can patch candidate function #${info.patchableFunctionIndex} " +
                        "(${patchModeLabel(info)} walker-verified) in place.")
                }
            } else {
                append(" App logic is compiled HBC bytecode, not plain JS or dex, so the auto-patcher cannot rewrite it (manual HASM patch below).")
            }
        }
        val hint = if (info.patchableFunctionIndex != null) {
            if (proximity) {
                "AUTO-PATCH (proximity heuristic) ${patchModeVerb(info)} in nearby function " +
                    "#${info.patchableFunctionIndex} (first LoadConstFalse at " +
                    "0x${(info.patchSiteOffset ?: 0).toString(16)}; anchor string xref " +
                    "#${info.proximityAnchorFunction ?: -1}) — confirm in HASM if the gate does not change."
            } else {
                "AUTO-PATCH ${patchModeVerb(info)} in function #${info.patchableFunctionIndex} " +
                    "(first LoadConstFalse at 0x${(info.patchSiteOffset ?: 0).toString(16)}) — no reassembly needed."
            }
        } else if (info.version <= 98) {
            "Guided Hermes patch: disassemble with hbctool/hermes-decomp, edit string #${info.stringId} xref to force the gate branch or return true, reassemble and re-sign."
        } else {
            "Guided Hermes v${info.version} patch: use hermes-decomp to disassemble and emit HASM for string #${info.stringId}, patch the gate, reassemble and re-sign."
        }
        val steps = buildHermesSteps(hit, info)
        val evidence = ArrayList<String>()
        evidence.add(
            "match: \"${hit.token}\" · string #${info.stringId} $kind @ 0x${info.stringOffset.toString(16)}"
        )
        evidence.add(
            "hermes: v${info.version} · layout ${info.layoutClass} · ${info.stringCount} strings · " +
                "${info.functionCount} functions · debug info ${if (info.hasDebugInfo) "present" else "absent"}"
        )
        if (info.candidateFunctions.isNotEmpty()) {
            val labels = when {
                info.candidateDetails.isNotEmpty() -> info.candidateDetails
                info.candidateLabels.isNotEmpty() -> info.candidateLabels
                else -> info.candidateFunctions.map { "#$it" }
            }
            evidence.add(
                "candidate functions (32-bit operand scan): " +
                    labels.joinToString("; ") +
                    " — verify in disassembly"
            )
        }
        if (info.candidate16Functions.isNotEmpty()) {
            val labels16 = when {
                info.candidate16Details.isNotEmpty() -> info.candidate16Details
                info.candidate16Labels.isNotEmpty() -> info.candidate16Labels
                else -> info.candidate16Functions.map { "#$it" }
            }
            evidence.add(
                "candidate functions (16-bit operand scan, weaker hints): " +
                    labels16.joinToString("; ") +
                    " — verify in disassembly"
            )
        }
        if (info.proximityFunctions.isNotEmpty()) {
            val labels = when {
                info.proximityDetails.isNotEmpty() -> info.proximityDetails
                info.proximityLabels.isNotEmpty() -> info.proximityLabels
                else -> info.proximityFunctions.map { "#$it" }
            }
            evidence.add(
                "nearby caller-site candidates (proximity heuristic, not direct xrefs; verify in disassembly): " +
                    labels.joinToString("; ")
            )
        }
        if (info.patchableFunctionIndex != null) {
            val origin = if (proximity) {
                "proximity heuristic from #${info.proximityAnchorFunction ?: -1}, distance ${info.proximityDistance ?: 0}"
            } else {
                "direct string xref"
            }
            evidence.add(
                "hermes patch: ${patchModeLabel(info)} at 0x${(info.patchSiteOffset ?: 0).toString(16)} " +
                    "in function #${info.patchableFunctionIndex} (walker-verified; $origin)"
            )
        }
        if (hit.snippet.isNotBlank()) evidence.add("context: ${hit.snippet.take(180)}")
        if (hit.sdk) evidence.add("sdk: in-app purchase SDK string")
        if (info.truncated) {
            evidence.add("note: string-table scan was truncated by the safety cap; verify full strings with desktop tools")
        }
        if (info.segmentId > 0) {
            evidence.add("note: segmented bundle (segmentID ${info.segmentId}); string IDs are segment-local")
        }

        return AnalysisResult(
            type = AnalysisResult.Type.HERMES_GATE,
            location = location,
            method = hit.token,
            line = null,
            confidence = hit.confidence,
            description = description,
            patchHint = hint,
            className = "Hermes Bytecode",
            classType = "",
            methodSignature = "asset:${hit.path}:hbc:${info.stringId}:${hit.token}",
            returnType = "",
            steps = steps,
            patchable = info.patchableFunctionIndex != null,
            autoSelect = info.patchableFunctionIndex != null,
            callerCount = 0,
            evidence = evidence,
            assetPath = hit.path,
            assetToken = if (info.patchableFunctionIndex != null) {
                "${info.patchableFunctionIndex}"
            } else {
                hit.token
            },
            patchEngine = if (info.patchableFunctionIndex != null) HermesBytecode.PATCH_ENGINE else null
        )
    }

    private fun patchModeLabel(info: HermesInfo): String = when (info.patchMode) {
        "BODY_REPLACE" -> "getter body replacement (LoadConstTrue;Ret)"
        "MULTI" -> "multi-site LoadConstFalse flips"
        "SINGLE" -> "single LoadConstFalse flip"
        "JUMP_FLIP" -> "conditional jump flip (JmpFalse/JmpTrue)"
        else -> "LoadConstFalse patch"
    }

    private fun patchModeVerb(info: HermesInfo): String = when (info.patchMode) {
        "BODY_REPLACE" -> "replaces the pure getter body with LoadConstTrue;Ret"
        "MULTI" -> "flips every LoadConstFalse in the getter to LoadConstTrue in place"
        "SINGLE" -> "flips the single LoadConstFalse to LoadConstTrue in place (same-size edit)"
        "JUMP_FLIP" -> "flips the conditional jump opcode in place (same-size edit)"
        else -> "patches the walker-verified LoadConstFalse in place"
    }

    private fun buildHermesSteps(hit: Hit, info: HermesInfo): List<String> {
        val steps = ArrayList<String>()
        val subtype = when (hit.type) {
            AnalysisResult.Type.BILLING_GATE -> "the purchase/entitlement check"
            AnalysisResult.Type.PREF_GATE -> "the stored-preference flag"
            AnalysisResult.Type.NETWORK_VERIFY -> "the receipt/server verification result"
            else -> "the premium flag"
        }
        steps.add(
            "Work on a copy you own. Extract the bundle: unzip app.apk '${hit.path}' -d hermes && cd hermes"
        )
        steps.add(
            "Confirm the header: hermes-decomp info '${hit.path}' (or hbc-file-parser '${hit.path}'). " +
                "This is Hermes v${info.version}, layout ${info.layoutClass}, ${info.stringCount} strings and ${info.functionCount} functions."
        )
        if (info.patchableFunctionIndex != null) {
            val origin = if (info.patchSource == "proximity") {
                "caller-site proximity heuristic: nearest safe function to gate-string xref " +
                    "#${info.proximityAnchorFunction ?: -1}, distance ${info.proximityDistance ?: 0}"
            } else {
                "direct string-xref candidate"
            }
            steps.add(
                "AUTO-PATCH (when this finding is selected, $origin): ${patchModeVerb(info)} in function " +
                    "#${info.patchableFunctionIndex} (first LoadConstFalse at file offset " +
                    "0x${(info.patchSiteOffset ?: 0).toString(16)}) — no HASM reassembly needed. " +
                    "If it picks the wrong gate, confirm in disassembly and use the manual steps below."
            )
        }
        if (info.version <= 96) {
            val toolNote = if (info.version <= 76) {
                "hbctool disasm '${hit.path}' hasm_out with the classic hbctool"
            } else {
                "an hbctool build that supports HBC ${info.version} (recent hbctool-cli covers many newer versions, old hbctool stops at 76) or hermes-decomp disasm/emit-hasm"
            }
            steps.add(
                "Disassemble: hbc-disassembler '${hit.path}' bundle.hasm. For editable HASM use $toolNote."
            )
        } else {
            steps.add(
                "Disassemble: hermes-decomp disasm '${hit.path}' --output bundle.hasm, then create editable HASM for " +
                    "the target function: hermes-decomp emit-hasm '${hit.path}' --function 0 -o func.hasm (use the real function index)."
            )
        }
        steps.add(
            "Search the disassembly for string #${info.stringId} \"${hit.token}\" (GetById/PutById/LoadConstString xref) " +
                "and locate $subtype."
        )
        if (info.candidateFunctions.isNotEmpty()) {
            val labels = when {
                info.candidateDetails.isNotEmpty() -> info.candidateDetails
                info.candidateLabels.isNotEmpty() -> info.candidateLabels
                else -> info.candidateFunctions.map { "#$it" }
            }
            steps.add(
                "Byte-scan candidates: " +
                    labels.joinToString("; ") +
                    ". These functions contain this string id as a 32-bit operand; start the HASM review there."
            )
            val first = info.candidateFunctions.first()
            steps.add(
                "Emit editable HASM for the top candidate: hermes-decomp emit-hasm '${hit.path}' " +
                    "--function $first -o func_$first.hasm " +
                    "(or use the matching function section in hbctool)."
            )
        }
        if (info.candidate16Functions.isNotEmpty()) {
            val labels16 = when {
                info.candidate16Details.isNotEmpty() -> info.candidate16Details
                info.candidate16Labels.isNotEmpty() -> info.candidate16Labels
                else -> info.candidate16Functions.map { "#$it" }
            }
            val emitHint = if (info.candidateFunctions.isEmpty()) {
                " Emit HASM for one with hermes-decomp emit-hasm '${hit.path}' --function <index> -o func.hasm."
            } else {
                ""
            }
            steps.add(
                "16-bit operand candidates (weaker byte-scan hints, verify in disassembly): " +
                    labels16.joinToString("; ") + "." + emitHint
            )
        }
        if (info.proximityFunctions.isNotEmpty()) {
            val labels = when {
                info.proximityDetails.isNotEmpty() -> info.proximityDetails
                info.proximityLabels.isNotEmpty() -> info.proximityLabels
                else -> info.proximityFunctions.map { "#$it" }
            }
            steps.add(
                "Nearby caller-site candidates (proximity heuristic, not direct string xrefs): " +
                    labels.joinToString("; ") +
                    ". These have walker-verified LoadConstFalse plans; confirm the caller/gate relationship in disassembly."
            )
        }
        if (info.version <= 98) {
            steps.add(
                "Edit the HASM to force the gate: replace the conditional branch with an unconditional jump, or make " +
                    "the gate function return true (LoadConstTrue; Ret). Reassemble: hbctool asm hasm_out '${hit.path}.patched' " +
                    "(for HBC 97/98 you can also use hermes-decomp asm/patch-function)."
            )
        } else {
            val targetFunction = info.candidateFunctions.firstOrNull() ?: 0
            steps.add(
                "Edit the emitted HASM to force the gate: replace the conditional branch or make the gate function " +
                    "return true (LoadConstTrue; Ret). Reassemble: hermes-decomp asm '${hit.path}' " +
                    "func_$targetFunction.hasm --function $targetFunction -o '${hit.path}.patched' " +
                    "(or hermes-decomp patch-function), then verify with hermes-decomp asm-check."
            )
        }
        steps.add(
            "Replace the bundle inside a copy of the APK preserving the entry path and compression, re-sign with " +
                "apksigner, uninstall the original (signatures differ), install the patched APK and verify the premium feature."
        )
        if (hit.sdk) {
            steps.add(
                "This string belongs to an in-app purchase SDK. Patch the entitlement/restore handler or the flag it sets " +
                    "after purchase so the premium state stays true."
            )
        }
        if (info.hasDebugInfo) {
            steps.add(
                "Debug info is present; use it to locate the function faster, but do not rely on source maps if the bundle was rebuilt."
            )
        }
        if (info.segmentId > 0) {
            steps.add(
                "The bundle is segmented (segmentID ${info.segmentId}); patch the segment that owns string #${info.stringId} " +
                    "and keep segment IDs consistent if you rebuild."
            )
        }
        if (info.truncated) {
            steps.add(
                "The in-app string scan hit a safety cap. Verify string #${info.stringId} on desktop with hermes-decomp/hbctool before patching."
            )
        }
        return steps
    }

    private fun buildSteps(hit: Hit, where: String): List<String> {
        val steps = mutableListOf<String>()
        if (hit.hermes) {
            steps += "This bundle is Hermes bytecode (magic c6 1f bc 03), but its header/string table could not be fully parsed (delta form, unsupported layout or truncated file)."
            steps += "Extract it and confirm the version on desktop: unzip app.apk '${hit.path}' -d hermes && hermes-decomp info 'hermes/${hit.path}' (or hbc-file-parser)."
            steps += "Disassemble with a tool matching that HBC version: hbc-disassembler for inspection, hermes-decomp disasm/emit-hasm or hbctool disasm for editable HASM."
            steps += "Search the disassembly for \"${hit.token}\" and the raw offset 0x${hit.offset.toString(16)}, then force the gate branch or return true in HASM."
            steps += "Reassemble the bundle, replace ${hit.path} in the APK, re-sign with apksigner, uninstall the original, install and verify."
            steps += "Dex findings can still be auto-patched separately; this Hermes gate is manual only."
            return steps
        }

        steps += "Extract the APK: apktool d app.apk (or unzip app.apk)."
        steps += "Open $where and search for \"${hit.token}\" (the snippet in Evidence shows the exact context)."
        if (hit.lua) {
            steps += "This is a plain Lua script (LÖVE / Cocos2d-x / Solar2D). AUTO-PATCH rewrites simple Lua boolean guards/assignments for \"${hit.token}\" in place; keep a copy for manual edits if the gate is more complex (for example derived from a store receipt)."
        } else if (!hit.sdk) {
            steps += "AUTO-PATCH can rewrite simple local boolean guards/assignments for \"${hit.token}\" in place; use the manual steps below only when the gate is more complex."
        }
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

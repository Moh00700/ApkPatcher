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

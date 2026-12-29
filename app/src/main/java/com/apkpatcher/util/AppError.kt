package com.apkpatcher.util

/**
 * Sealed error types for user-visible failures. Each error carries the
 * exact message shown in the UI ([userMessage]) plus the underlying
 * cause text for diagnostics ([causeMessage]), instead of bare strings
 * assembled ad hoc at each call site.
 */
sealed interface AppError {
    val userMessage: String
    val causeMessage: String?
        get() = null

    data class ImportError(
        override val userMessage: String,
        override val causeMessage: String? = null
    ) : AppError

    data class ScanError(
        override val userMessage: String,
        override val causeMessage: String? = null
    ) : AppError

    data class PatchError(
        override val userMessage: String,
        override val causeMessage: String? = null
    ) : AppError

    data class ExportError(
        override val userMessage: String,
        override val causeMessage: String? = null
    ) : AppError

    data class UnknownError(
        override val userMessage: String,
        override val causeMessage: String? = null
    ) : AppError

    /** The memory watchdog stopped a scan before the process was killed. */
    data object MemoryPressureError : AppError {
        override val userMessage: String =
            "Scan stopped early: device memory pressure (watchdog). " +
                "Partial findings are kept — try a smaller bundle or free RAM first."
    }
}

object AppErrors {
    enum class Kind { IMPORT, SCAN, PATCH, EXPORT }

    fun fromThrowable(t: Throwable, kind: Kind): AppError {
        val message = t.message ?: t.toString()
        val cause = t.toString()
        return when (kind) {
            Kind.IMPORT -> AppError.ImportError(message, cause)
            Kind.SCAN -> AppError.ScanError(message, cause)
            Kind.PATCH -> AppError.PatchError(message, cause)
            Kind.EXPORT -> AppError.ExportError(message, cause)
        }
    }
}

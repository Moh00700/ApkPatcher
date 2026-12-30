package com.apkpatcher.util

import kotlinx.coroutines.CancellationException

/**
 * Runs [block] swallowing ordinary failures (returns null) but ALWAYS
 * rethrowing [CancellationException]. Prefer this over bare
 * `runCatching { }` in coroutine code: runCatching catches
 * CancellationException too, which silently breaks structured
 * cancellation (jobs appear to complete normally after cancel()).
 * Analyzer per-method guards that tolerate corrupt dex data keep
 * their local catches; this helper is for VM/service-level wrappers.
 */
suspend fun <T> ignoringFailure(block: suspend () -> T): T? {
    try {
        return block()
    } catch (t: CancellationException) {
        throw t
    } catch (_: Throwable) {
        return null
    }
}

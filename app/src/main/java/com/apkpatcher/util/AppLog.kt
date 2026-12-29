package com.apkpatcher.util

import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Structured in-app logging: timestamped entries with level, tag,
 * message and string attributes, kept in a bounded in-memory ring
 * buffer and forwarded to logcat. The buffer is included in the
 * diagnostics export so bug reports carry the recent event trail
 * (scan start/finish, cache hits, watchdog trips, patch outcomes)
 * without needing a device logcat grab.
 */
object AppLog {
    enum class Level { DEBUG, INFO, WARN, ERROR }

    data class Entry(
        val timestampMs: Long,
        val level: Level,
        val tag: String,
        val message: String,
        val attributes: Map<String, String> = emptyMap()
    )

    private const val MAX_ENTRIES = 200
    private val lock = Any()
    private val entries = ArrayDeque<Entry>()

    fun log(
        level: Level,
        tag: String,
        message: String,
        attributes: Map<String, String> = emptyMap()
    ) {
        val entry = Entry(System.currentTimeMillis(), level, tag, message, attributes)
        synchronized(lock) {
            entries.addLast(entry)
            while (entries.size > MAX_ENTRIES) entries.removeFirst()
        }
        try {
            when (level) {
                Level.DEBUG -> android.util.Log.d(tag, formatLine(entry))
                Level.INFO -> android.util.Log.i(tag, formatLine(entry))
                Level.WARN -> android.util.Log.w(tag, formatLine(entry))
                Level.ERROR -> android.util.Log.e(tag, formatLine(entry))
            }
        } catch (_: Throwable) {
            // Unit tests run against android stubs; the ring buffer above
            // is the source of truth either way.
        }
    }

    fun debug(tag: String, message: String, attributes: Map<String, String> = emptyMap()) =
        log(Level.DEBUG, tag, message, attributes)

    fun info(tag: String, message: String, attributes: Map<String, String> = emptyMap()) =
        log(Level.INFO, tag, message, attributes)

    fun warn(tag: String, message: String, attributes: Map<String, String> = emptyMap()) =
        log(Level.WARN, tag, message, attributes)

    fun error(tag: String, message: String, attributes: Map<String, String> = emptyMap()) =
        log(Level.ERROR, tag, message, attributes)

    fun recent(limit: Int = MAX_ENTRIES): List<Entry> = synchronized(lock) {
        entries.takeLast(limit.coerceIn(0, MAX_ENTRIES))
    }

    fun clear() {
        synchronized(lock) { entries.clear() }
    }

    private fun formatLine(entry: Entry): String {
        val attrs = entry.attributes.entries.joinToString(" ") { "${it.key}=${it.value}" }
        return if (attrs.isEmpty()) entry.message else "${entry.message} {$attrs}"
    }

    /** One line per entry, oldest first — embedded in diagnostics exports. */
    fun exportText(limit: Int = 100): String {
        val stamp = SimpleDateFormat("HH:mm:ss", Locale.US)
        return recent(limit).joinToString("\n") { entry ->
            val time = stamp.format(Date(entry.timestampMs))
            "$time [${entry.level.name}] ${entry.tag}: ${formatLine(entry)}"
        }
    }
}

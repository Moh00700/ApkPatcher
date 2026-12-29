package com.apkpatcher.util

import kotlinx.serialization.decodeFromString
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

/**
 * Single kotlinx.serialization configuration for everything persisted
 * as JSON (scan history, session snapshots, patch reports, package
 * memory, the rescan cache).
 *
 * Compatibility with Gson-era payloads already on device:
 *  - field names are the Kotlin property names, same as Gson wrote;
 *  - enums encode as their constant names, same as Gson;
 *  - [ignoreUnknownKeys] tolerates fields added/removed across versions;
 *  - missing fields fall back to Kotlin defaults (every stored model
 *    declares defaults for its newer fields);
 *  - [explicitNulls] is off so nulls are omitted, like Gson's defaults.
 */
object AppJson {
    val json: Json = Json {
        ignoreUnknownKeys = true
        explicitNulls = false
        encodeDefaults = true
    }

    inline fun <reified T> encode(value: T): String = json.encodeToString(value)

    inline fun <reified T> decodeOrNull(text: String?): T? =
        try {
            text?.let { json.decodeFromString<T>(it) }
        } catch (_: Throwable) {
            null
        }
}

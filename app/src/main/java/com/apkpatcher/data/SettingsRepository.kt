package com.apkpatcher.data

import android.content.Context
import android.content.SharedPreferences
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.floatPreferencesKey
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map

private val Context.settingsDataStore: DataStore<Preferences> by preferencesDataStore(
    name = "apkpatcher_settings"
)

/**
 * Typed DataStore keys for every user setting. Key names intentionally
 * match the legacy SharedPreferences keys so migration is a value copy.
 */
object SettingsKeys {
    val AUTO_SELECT = booleanPreferencesKey("auto_select_all")
    val LEARN_PER_PACKAGE = booleanPreferencesKey("learn_per_package")
    val PACKAGE_MEMORY = stringPreferencesKey("package_memory_v1")
    val SPOOF_INSTALL_SOURCE = booleanPreferencesKey("spoof_install_source")
    val SPOOF_SIGNATURE = booleanPreferencesKey("spoof_signature")
    val SAVE_HISTORY = booleanPreferencesKey("save_history")
    val THEME_MODE = stringPreferencesKey("theme_mode")
    val THEME_STYLE = stringPreferencesKey("theme_style")
    val DYNAMIC_COLOR = booleanPreferencesKey("dynamic_color")
    val TEXT_SIZE_PERCENT = intPreferencesKey("text_size_percent")
    val CONFETTI = booleanPreferencesKey("confetti_enabled")
    val BACKGROUND_EFFECT = stringPreferencesKey("background_effect")
    val PARTICLE_SIZE = floatPreferencesKey("particle_size_scale")
    val PARTICLE_GLOW = floatPreferencesKey("particle_glow_scale")
    val BATTERY_AWARE_PARTICLES = booleanPreferencesKey("battery_aware_particles")
    val SMOOTH_MOTION = booleanPreferencesKey("smooth_motion")
    val AMBIENT_TOUCH_MODE = stringPreferencesKey("ambient_touch_mode")
    val ONBOARDING_SEEN = booleanPreferencesKey("onboarding_seen_v1")
    val DEBUGGABLE_BACKUP = booleanPreferencesKey("debuggable_backup")
    val HAPTICS = booleanPreferencesKey("haptics_enabled")
    val INCLUDE_THIRD_PARTY = booleanPreferencesKey("include_third_party")
    val INSTALLER_TARGET = stringPreferencesKey("installer_target_package")
    val KEYSTORE_LABEL = stringPreferencesKey("keystore_file_label")
    val CHECK_UPDATES_ON_LAUNCH = booleanPreferencesKey("check_updates_on_launch")
    val USER_PRESETS = stringPreferencesKey("user_presets_json")
    val MIGRATED_FROM_LEGACY = booleanPreferencesKey("migrated_from_legacy_prefs")
}

/** Immutable snapshot of all typed settings (defaults applied). */
data class TypedSettings(
    val autoSelectAll: Boolean = true,
    val spoofInstallSource: Boolean = false,
    val spoofSignature: Boolean = false,
    val installerTarget: String = "com.android.vending",
    val saveHistory: Boolean = true,
    val learnPerPackage: Boolean = true,
    val packageMemoryJson: String? = null,
    val confettiEnabled: Boolean = false,
    val backgroundEffect: String? = null,
    val particleSizeScale: Float = 1f,
    val particleGlowScale: Float = 1f,
    val batteryAwareParticles: Boolean = true,
    val smoothMotion: Boolean = false,
    val ambientTouchMode: String? = null,
    val onboardingSeen: Boolean = false,
    val debuggableBackup: Boolean = false,
    val hapticsEnabled: Boolean = true,
    val includeThirdParty: Boolean = false,
    val themeMode: String? = null,
    val themeStyle: String? = null,
    val dynamicColor: Boolean = false,
    val textSizePercent: Int = 100,
    val keystoreLabel: String? = null,
    val checkUpdatesOnLaunch: Boolean = false,
    val userPresetsJson: String? = null
)

/**
 * Typed settings persistence on Preferences DataStore. The repository
 * is the only writer/reader of settings values; the ViewModel mirrors
 * the snapshot into Compose state so the UI stays synchronous.
 */
class SettingsRepository(context: Context) {
    private val dataStore = context.settingsDataStore

    /**
     * Continuous settings stream: every DataStore write re-emits a fresh
     * snapshot, so the UI never needs a manual mirror step after writes.
     */
    fun observe(): Flow<TypedSettings> = dataStore.data.map { snapshotFrom(it) }

    suspend fun snapshot(): TypedSettings = observe().first()

    private fun snapshotFrom(prefs: Preferences): TypedSettings {
        return TypedSettings(
            autoSelectAll = prefs[SettingsKeys.AUTO_SELECT] ?: true,
            spoofInstallSource = prefs[SettingsKeys.SPOOF_INSTALL_SOURCE] ?: false,
            spoofSignature = prefs[SettingsKeys.SPOOF_SIGNATURE] ?: false,
            installerTarget = prefs[SettingsKeys.INSTALLER_TARGET]
                ?.trim()?.takeIf { it.isNotEmpty() } ?: "com.android.vending",
            saveHistory = prefs[SettingsKeys.SAVE_HISTORY] ?: true,
            learnPerPackage = prefs[SettingsKeys.LEARN_PER_PACKAGE] ?: true,
            packageMemoryJson = prefs[SettingsKeys.PACKAGE_MEMORY],
            confettiEnabled = prefs[SettingsKeys.CONFETTI] ?: false,
            backgroundEffect = prefs[SettingsKeys.BACKGROUND_EFFECT],
            particleSizeScale = (prefs[SettingsKeys.PARTICLE_SIZE] ?: 1f).coerceIn(0.5f, 2f),
            particleGlowScale = (prefs[SettingsKeys.PARTICLE_GLOW] ?: 1f).coerceIn(0f, 2f),
            batteryAwareParticles = prefs[SettingsKeys.BATTERY_AWARE_PARTICLES] ?: true,
            smoothMotion = prefs[SettingsKeys.SMOOTH_MOTION] ?: false,
            ambientTouchMode = prefs[SettingsKeys.AMBIENT_TOUCH_MODE],
            onboardingSeen = prefs[SettingsKeys.ONBOARDING_SEEN] ?: false,
            debuggableBackup = prefs[SettingsKeys.DEBUGGABLE_BACKUP] ?: false,
            hapticsEnabled = prefs[SettingsKeys.HAPTICS] ?: true,
            includeThirdParty = prefs[SettingsKeys.INCLUDE_THIRD_PARTY] ?: false,
            themeMode = prefs[SettingsKeys.THEME_MODE],
            themeStyle = prefs[SettingsKeys.THEME_STYLE],
            dynamicColor = prefs[SettingsKeys.DYNAMIC_COLOR] ?: false,
            textSizePercent = (prefs[SettingsKeys.TEXT_SIZE_PERCENT] ?: 100).coerceIn(80, 130),
            keystoreLabel = prefs[SettingsKeys.KEYSTORE_LABEL],
            checkUpdatesOnLaunch = prefs[SettingsKeys.CHECK_UPDATES_ON_LAUNCH] ?: false,
            userPresetsJson = prefs[SettingsKeys.USER_PRESETS]
        )
    }

    suspend fun <T> set(key: Preferences.Key<T>, value: T) {
        dataStore.edit { it[key] = value }
    }

    suspend fun remove(key: Preferences.Key<*>) {
        dataStore.edit { it.remove(key) }
    }

    suspend fun clearAll() {
        dataStore.edit { it.clear() }
    }

    /**
     * One-time migration from the legacy SharedPreferences file: copies
     * typed values across and marks completion so a later settings
     * reset (which clears both stores) cannot resurrect old values.
     */
    suspend fun migrateLegacyIfNeeded(legacy: SharedPreferences) {
        val current = dataStore.data.first()
        if (current[SettingsKeys.MIGRATED_FROM_LEGACY] == true) return
        val legacyValues = legacy.all
        dataStore.edit { editable ->
            for ((name, value) in legacyValues) {
                when (value) {
                    is Boolean -> editable[booleanPreferencesKey(name)] = value
                    is String -> editable[stringPreferencesKey(name)] = value
                    is Float -> editable[floatPreferencesKey(name)] = value
                    is Int -> editable[androidx.datastore.preferences.core.intPreferencesKey(name)] = value
                    is Long -> editable[androidx.datastore.preferences.core.longPreferencesKey(name)] = value
                }
            }
            editable[SettingsKeys.MIGRATED_FROM_LEGACY] = true
        }
    }
}

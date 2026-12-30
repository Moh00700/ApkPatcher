package com.apkpatcher

import android.annotation.SuppressLint
import android.app.Notification
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat

/**
 * Keep-alive foreground service for long scans and patches.
 *
 * The actual work stays in [ScannerViewModel] coroutines; this service
 * only holds foreground priority (so Android does not kill the cached
 * process mid-scan when the user switches apps) and posts a progress
 * notification whose text the ViewModel updates via [setStatus].
 * Started from the foreground at job start, stopped when the last
 * active job finishes.
 */
class ScanForegroundService : Service() {

    private val handler = Handler(Looper.getMainLooper())
    private var lastText: String? = null
    private var polling = false

    private val poller = object : Runnable {
        override fun run() {
            val text = statusText
            if (text != lastText) {
                lastText = text
                notifyNow(text)
            }
            if (polling) handler.postDelayed(this, POLL_MS)
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (statusText == DEFAULT_STATUS) {
            setStatus(this, R.string.notification_status_working)
        }
        val notification = buildNotification(statusText)
        val type = FOREGROUND_TYPE_DATA_SYNC
        ServiceCompat.startForeground(this, NOTIFICATION_ID, notification, type)
        if (!polling) {
            polling = true
            handler.post(poller)
        }
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        polling = false
        handler.removeCallbacks(poller)
        super.onDestroy()
    }

    private fun notifyNow(text: String) {
        val manager = getSystemService(NotificationManager::class.java) ?: return
        manager.notify(NOTIFICATION_ID, buildNotification(text))
    }

    private fun buildNotification(text: String): Notification {
        val channelId = ensureChannel()
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java).addFlags(
                Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            ),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        return NotificationCompat.Builder(this, channelId)
            .setSmallIcon(R.drawable.ic_stat_scan)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(text)
            .setContentIntent(openIntent)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setCategory(NotificationCompat.CATEGORY_PROGRESS)
            .setProgress(0, 0, true)
            .build()
    }

    private fun ensureChannel(): String {
        val manager = getSystemService(NotificationManager::class.java)
        if (manager != null) {
            val channel = android.app.NotificationChannel(
                CHANNEL_ID,
                getString(R.string.notification_channel_name),
                android.app.NotificationManager.IMPORTANCE_LOW
            ).apply { description = getString(R.string.notification_channel_desc) }
            manager.createNotificationChannel(channel)
        }
        return CHANNEL_ID
    }

    companion object {
        const val CHANNEL_ID = "scan_progress"
        private const val NOTIFICATION_ID = 4201
        private const val POLL_MS = 700L
        // Inlined value of ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
        // (API 29); ServiceCompat ignores it below API 29 so minSdk 26 stays safe.
        private const val FOREGROUND_TYPE_DATA_SYNC = 1

        private const val DEFAULT_STATUS = "Working…"

        @Volatile
        var statusText: String = DEFAULT_STATUS
            private set

        /** Sets a localized fallback status before the ViewModel posts progress. */
        fun setStatus(context: Context, textRes: Int) {
            statusText = context.getString(textRes)
        }

        fun start(context: Context) {
            runCatching {
                ContextCompat.startForegroundService(
                    context,
                    Intent(context, ScanForegroundService::class.java)
                )
            }
        }

        // stopService matches the explicit component, not Intent object
        // identity; AGP 8.9's ImplicitSamInstance check false-positives here.
        @SuppressLint("ImplicitSamInstance")
        fun stop(context: Context) {
            runCatching {
                context.stopService(Intent(context, ScanForegroundService::class.java))
            }
        }

        fun setStatus(text: String) {
            statusText = text
        }
    }
}

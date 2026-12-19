package com.polemarxos.aspida.update

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import androidx.core.app.NotificationCompat
import com.polemarxos.aspida.MainActivity
import com.polemarxos.aspida.R
import com.polemarxos.aspida.engine.Store

/**
 * While protection runs, Aspida looks for a new version twice a day and shows one notification
 * per new version (tapping it opens the app, which offers the update).
 */
object UpdateNotifier {
    private const val CHANNEL = "updates"
    private const val ID = 7
    private const val EVERY = 12 * 60 * 60 * 1000L

    suspend fun checkIfDue(ctx: Context) {
        if (!Store.checkUpdates) return
        val now = System.currentTimeMillis()
        if (now - Store.updateCheckedAt < EVERY) return
        Store.updateCheckedAt = now
        val u = runCatching { Updater.check() }.getOrNull() ?: return
        if (u.version == Store.updateNotified) return
        Store.updateNotified = u.version
        show(ctx, u.version)
    }

    private fun show(ctx: Context, version: String) {
        val nm = ctx.getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(CHANNEL, "Updates", NotificationManager.IMPORTANCE_DEFAULT))
        val open = PendingIntent.getActivity(
            ctx, 3, Intent(ctx, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val n = NotificationCompat.Builder(ctx, CHANNEL)
            .setSmallIcon(R.drawable.ic_stat_shield)
            .setContentTitle("Aspida $version is available")
            .setContentText("Tap to update")
            .setContentIntent(open)
            .setAutoCancel(true)
            .build()
        runCatching { nm.notify(ID, n) }
    }
}

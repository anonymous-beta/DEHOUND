package ng.anonymousbeta.dehound.updates

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import ng.anonymousbeta.dehound.MainActivity

object UpdateNotifications {

    private const val CHANNEL_ID = "dehound_updates"
    private const val NOTIFICATION_ID = 7101

    fun showUpdateAvailable(
        context: Context,
        release: ReleaseInfo
    ) {
        createChannel(context)

        val destination = release.releaseUrl.ifBlank {
            "https://github.com/anonymous-beta/DEHOUND/releases"
        }

        val intent = Intent(Intent.ACTION_VIEW, Uri.parse(destination)).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }

        val pendingIntent = PendingIntent.getActivity(
            context,
            NOTIFICATION_ID,
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val notification = NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.stat_sys_download_done)
            .setContentTitle("DEHOUND update available")
            .setContentText("Version ${release.version} is ready to review.")
            .setStyle(
                NotificationCompat.BigTextStyle()
                    .bigText(
                        "DEHOUND ${release.version} is available. " +
                            "Open the official GitHub release page to review its notes " +
                            "and download the APK."
                    )
            )
            .setContentIntent(pendingIntent)
            .setAutoCancel(true)
            .setPriority(NotificationCompat.PRIORITY_DEFAULT)
            .build()

        try {
            NotificationManagerCompat.from(context).notify(
                NOTIFICATION_ID,
                notification
            )
        } catch (_: SecurityException) {
            // Android 13+ may block notifications until permission is granted.
        }
    }

    private fun createChannel(context: Context) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return

        val channel = NotificationChannel(
            CHANNEL_ID,
            "DEHOUND updates",
            NotificationManager.IMPORTANCE_DEFAULT
        ).apply {
            description = "Notifications when a newer DEHOUND release is published."
        }

        val manager = context.getSystemService(
            Context.NOTIFICATION_SERVICE
        ) as NotificationManager

        manager.createNotificationChannel(channel)
    }
}
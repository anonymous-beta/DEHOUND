package ng.anonymousbeta.dehound.updates

import android.content.Context
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters

class UpdateWorker(
    appContext: Context,
    workerParams: WorkerParameters
) : CoroutineWorker(appContext, workerParams) {

    override suspend fun doWork(): Result {
        return try {
            val release = UpdateService().checkLatestRelease()

            if (release.updateAvailable) {
                UpdateNotifications.showUpdateAvailable(
                    context = applicationContext,
                    release = release
                )
            }

            Result.success()
        } catch (exception: Exception) {
            if (runAttemptCount < 3) {
                Result.retry()
            } else {
                Result.failure()
            }
        }
    }
}
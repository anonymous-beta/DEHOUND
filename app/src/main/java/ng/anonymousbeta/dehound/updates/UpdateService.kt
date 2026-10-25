package ng.anonymousbeta.dehound.updates

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

data class ReleaseInfo(
    val version: String,
    val releaseName: String,
    val releaseUrl: String,
    val apkUrl: String?,
    val notes: String,
    val updateAvailable: Boolean
)

class UpdateService {

    suspend fun checkLatestRelease(): ReleaseInfo = withContext(Dispatchers.IO) {
        val connection = (URL(RELEASES_API).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = 10_000
            readTimeout = 12_000
            setRequestProperty("Accept", "application/vnd.github+json")
            setRequestProperty("User-Agent", "DEHOUND-Android")
            setRequestProperty("X-GitHub-Api-Version", "2022-11-28")
        }

        try {
            val status = connection.responseCode

            if (status !in 200..299) {
                throw IllegalStateException("GitHub returned HTTP $status")
            }

            val body = connection.inputStream.bufferedReader().use { reader ->
                reader.readText()
            }

            val json = JSONObject(body)
            val tag = json.optString("tag_name", "").trim()
            val name = json.optString("name", tag).ifBlank { tag }
            val htmlUrl = json.optString("html_url", RELEASES_PAGE)
            val notes = json.optString("body", "").trim()

            if (tag.isBlank()) {
                throw IllegalStateException("The latest GitHub release has no tag name.")
            }

            val assets = json.optJSONArray("assets")
            var apkUrl: String? = null

            if (assets != null) {
                for (index in 0 until assets.length()) {
                    val asset = assets.optJSONObject(index) ?: continue
                    val assetName = asset.optString("name", "")
                    val downloadUrl = asset.optString("browser_download_url", "")

                    if (
                        assetName.endsWith(".apk", ignoreCase = true) &&
                        downloadUrl.startsWith(
                            "https://github.com/anonymous-beta/DEHOUND/releases/download/"
                        )
                    ) {
                        apkUrl = downloadUrl
                        break
                    }
                }
            }

            ReleaseInfo(
                version = tag,
                releaseName = name,
                releaseUrl = if (
                    htmlUrl.startsWith("https://github.com/anonymous-beta/DEHOUND/releases/")
                ) htmlUrl else RELEASES_PAGE,
                apkUrl = apkUrl,
                notes = notes,
                updateAvailable = isNewer(tag, CURRENT_VERSION)
            )
        } finally {
            connection.disconnect()
        }
    }

    private fun isNewer(remote: String, current: String): Boolean {
        val remoteParts = versionParts(remote)
        val currentParts = versionParts(current)

        if (remoteParts.isEmpty() || currentParts.isEmpty()) {
            return remote.removePrefix("v") != current.removePrefix("v")
        }

        val count = maxOf(remoteParts.size, currentParts.size)

        for (index in 0 until count) {
            val r = remoteParts.getOrElse(index) { 0 }
            val c = currentParts.getOrElse(index) { 0 }

            if (r > c) return true
            if (r < c) return false
        }

        return false
    }

    private fun versionParts(value: String): List<Int> {
        val cleaned = value.trim().removePrefix("v").removePrefix("V")
        val match = Regex("""^\d+(?:\.\d+){0,3}""").find(cleaned) ?: return emptyList()

        return match.value.split(".").mapNotNull { it.toIntOrNull() }
    }

    private companion object {
        const val CURRENT_VERSION = "1.0.0"
        const val RELEASES_API =
            "https://api.github.com/repos/anonymous-beta/DEHOUND/releases/latest"
        const val RELEASES_PAGE =
            "https://github.com/anonymous-beta/DEHOUND/releases"
    }
}
package ng.anonymousbeta.dehound.updates

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.IOException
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
        connectTimeout = CONNECT_TIMEOUT_MS
        readTimeout = READ_TIMEOUT_MS
        instanceFollowRedirects = true

        setRequestProperty("Accept", "application/vnd.github+json")
        setRequestProperty("User-Agent", "DEHOUND-Android")
        setRequestProperty("X-GitHub-Api-Version", "2022-11-28")
    }

    try {
        val status = connection.responseCode

        if (status == HttpURLConnection.HTTP_NOT_FOUND) {
            throw IOException(
                "No published GitHub release was found. " +
                    "Publish a release for DEHOUND and upload its APK first."
            )
        }

        if (status == HttpURLConnection.HTTP_FORBIDDEN ||
            status == HttpURLConnection.HTTP_UNAUTHORIZED
        ) {
            throw IOException(
                "GitHub temporarily refused the update request. " +
                    "Please wait a moment and try again."
            )
        }

        if (status !in 200..299) {
            throw IOException("GitHub returned HTTP $status while checking for updates.")
        }

        val body = connection.inputStream.bufferedReader().use { it.readText() }

        if (body.isBlank()) {
            throw IOException("GitHub returned an empty release response.")
        }

        val json = try {
            JSONObject(body)
        } catch (exception: Exception) {
            throw IOException("The GitHub release response could not be read.", exception)
        }

        val tag = json.optString("tag_name", "").trim()

        if (tag.isBlank()) {
            throw IOException("The latest GitHub release has no version tag.")
        }

        val releaseName = json.optString("name", "").trim()
            .ifBlank { tag }

        val notes = json.optString("body", "").trim()

        val suppliedReleaseUrl = json.optString("html_url", "").trim()
        val releaseUrl = if (
            suppliedReleaseUrl.startsWith(RELEASES_DOWNLOAD_PREFIX) ||
            suppliedReleaseUrl.startsWith(RELEASES_PAGE_PREFIX)
        ) {
            suppliedReleaseUrl
        } else {
            RELEASES_PAGE
        }

        val apkUrl = findApkUrl(json)

        ReleaseInfo(
            version = tag,
            releaseName = releaseName,
            releaseUrl = releaseUrl,
            apkUrl = apkUrl,
            notes = notes,
            updateAvailable = isNewerVersion(tag, CURRENT_VERSION)
        )
    } finally {
        connection.disconnect()
    }
}

private fun findApkUrl(release: JSONObject): String? {
    val assets = release.optJSONArray("assets") ?: return null

    for (index in 0 until assets.length()) {
        val asset = assets.optJSONObject(index) ?: continue
        val assetName = asset.optString("name", "").trim()
        val downloadUrl = asset.optString("browser_download_url", "").trim()

        val isApk = assetName.endsWith(".apk", ignoreCase = true)
        val isTrustedDownload = downloadUrl.startsWith(RELEASES_DOWNLOAD_PREFIX)

        if (isApk && isTrustedDownload) {
            return downloadUrl
        }
    }

    return null
}

private fun isNewerVersion(remoteVersion: String, currentVersion: String): Boolean {
    val remote = parseVersion(remoteVersion)
    val current = parseVersion(currentVersion)

    if (remote == null || current == null) {
        // Do not report a false update when a tag is not a numeric version.
        return false
    }

    val maxParts = maxOf(remote.numbers.size, current.numbers.size)

    for (index in 0 until maxParts) {
        val remotePart = remote.numbers.getOrElse(index) { 0 }
        val currentPart = current.numbers.getOrElse(index) { 0 }

        if (remotePart > currentPart) return true
        if (remotePart < currentPart) return false
    }

    // The numeric versions match. A stable release is newer than
    // a prerelease of that same version.
    if (remote.isPrerelease != current.isPrerelease) {
        return !remote.isPrerelease
    }

    return false
}

private fun parseVersion(value: String): ParsedVersion? {
    val cleaned = value.trim()
        .removePrefix("v")
        .removePrefix("V")
        .removePrefix("release-")
        .removePrefix("RELEASE-")

    val match = VERSION_REGEX.find(cleaned) ?: return null
    val numericVersion = match.groupValues[1]
    val suffix = match.groupValues.getOrElse(2) { "" }

    val parts = numericVersion.split(".").map { part ->
        part.toIntOrNull() ?: return null
    }

    if (parts.isEmpty()) return null

    return ParsedVersion(
        numbers = parts,
        isPrerelease = suffix.isNotBlank()
    )
}

private data class ParsedVersion(
    val numbers: List<Int>,
    val isPrerelease: Boolean
)

private companion object {
    const val CURRENT_VERSION = "1.0.0"

    const val CONNECT_TIMEOUT_MS = 10_000
    const val READ_TIMEOUT_MS = 12_000

    const val RELEASES_API =
        "https://api.github.com/repos/anonymous-beta/DEHOUND/releases/latest"

    const val RELEASES_PAGE =
        "https://github.com/anonymous-beta/DEHOUND/releases"

    const val RELEASES_PAGE_PREFIX =
        "https://github.com/anonymous-beta/DEHOUND/releases/"

    const val RELEASES_DOWNLOAD_PREFIX =
        "https://github.com/anonymous-beta/DEHOUND/releases/download/"

    val VERSION_REGEX = Regex(
        """^(\d+(?:\.\d+){0,3})(?:[-+]([0-9A-Za-z.-]+))?$"""
    )
}

}
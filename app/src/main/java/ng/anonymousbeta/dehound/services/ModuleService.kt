package ng.anonymousbeta.dehound.services

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.URI
import java.net.URL
import java.net.URLEncoder
import java.util.Locale

/**
 * DEHOUND native module service.
 *
 * Reports only results actually obtained. Features without a
 * configured intelligence provider are explicitly marked as
 * unavailable rather than returning fabricated intelligence.
 */
class ModuleService {

    suspend fun run(
        module: String,
        input: String
    ): String = withContext(Dispatchers.IO) {
        when (module.lowercase(Locale.ROOT)) {
            "ip" -> lookupPublicIp()
            "page" -> inspectPage(input)
            "username" -> searchUsername(input)
            "threat" -> inspectThreatIndicator(input)
            "email" -> explainEmailLookup()
            "phone" -> explainPhoneLookup()
            "research" -> {
                require(input.isNotBlank()) {
                    "Enter a search query first."
                }
                "Use the Web Research option to open a browser search."
            }
            else -> throw IllegalArgumentException(
                "Unknown DEHOUND module: $module"
            )
        }
    }

    private fun lookupPublicIp(): String {
        val response = httpGet(
            url = "https://api.ipify.org",
            accept = "text/plain"
        )

        val address = response.trim()

        require(address.matches(Regex("""[0-9a-fA-F:.]+"""))) {
            "The IP provider returned an unexpected response."
        }

        return """
            PUBLIC IP LOOKUP

            Public IP: $address

            Source: api.ipify.org

            This is the public address visible to the provider.
            It may belong to a VPN, proxy, carrier gateway, or router.
        """.trimIndent()
    }

    private fun inspectPage(input: String): String {
        require(input.isNotBlank()) {
            "Enter an HTTPS page URL."
        }

        val uri = try {
            URI(input.trim()).normalize()
        } catch (_: Exception) {
            throw IllegalArgumentException("The URL is invalid.")
        }

        require(uri.scheme.equals("https", ignoreCase = true)) {
            "Only HTTPS URLs are supported."
        }

        require(uri.host != null) {
            "The URL must include a valid hostname."
        }

        require(uri.userInfo == null) {
            "URLs containing embedded credentials are not allowed."
        }

        val host = uri.host.lowercase(Locale.ROOT)

        require(!isLocalOrPrivateHost(host)) {
            "Local and private network hosts are not supported."
        }

        val connection = (URL(uri.toASCIIString())
            .openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = 8000
            readTimeout = 10000
            instanceFollowRedirects = false

            setRequestProperty(
                "User-Agent",
                "DEHOUND-Android/1.0"
            )

            setRequestProperty(
                "Accept",
                "text/html,application/xhtml+xml"
            )
        }

        try {
            val status = connection.responseCode
            val contentType = connection.contentType.orEmpty()
            val finalUrl = connection.url.toString()

            if (status in 300..399) {
                return """
                    PAGE INSPECTOR

                    URL: $uri
                    HTTP status: $status
                    Content type: $contentType

                    The server returned a redirect.
                    It was not followed automatically.
                """.trimIndent()
            }

            if (status !in 200..299) {
                return """
                    PAGE INSPECTOR

                    URL: $uri
                    HTTP status: $status

                    The server did not return a successful response.
                """.trimIndent()
            }

            if (!contentType.contains("text/html", ignoreCase = true)) {
                return """
                    PAGE INSPECTOR

                    URL: $finalUrl
                    HTTP status: $status
                    Content type: $contentType

                    The response is not an HTML page.
                    HTML metadata was not extracted.
                """.trimIndent()
            }

            val html = connection.inputStream
                .bufferedReader(Charsets.UTF_8)
                .use { reader ->
                    val output = StringBuilder()
                    val buffer = CharArray(2048)
                    val limit = 256 * 1024
                    var total = 0

                    while (total < limit) {
                        val count = reader.read(
                            buffer,
                            0,
                            minOf(buffer.size, limit - total)
                        )

                        if (count <= 0) break

                        output.append(buffer, 0, count)
                        total += count
                    }

                    output.toString()
                }

            val multilineOptions = setOf(
                RegexOption.IGNORE_CASE,
                RegexOption.DOT_MATCHES_ALL
            )

            val title = extractHtmlValue(
                html,
                Regex(
                    """<title\b[^>]*>(.*?)</title\s*>""",
                    multilineOptions
                )
            )

            val description = extractHtmlValue(
                html,
                Regex(
                    """<meta\b[^>]*name\s*=\s*["']description["'][^>]*content\s*=\s*["'](.*?)["'][^>]*>""",
                    multilineOptions
                )
            ).ifBlank {
                extractHtmlValue(
                    html,
                    Regex(
                        """<meta\b[^>]*content\s*=\s*["'](.*?)["'][^>]*name\s*=\s*["']description["'][^>]*>""",
                        multilineOptions
                    )
                )
            }

            return """
                PAGE INSPECTOR

                URL: $finalUrl
                HTTP status: $status
                Content type: $contentType
                Page title: ${title.ifBlank { "Not found" }}
                Description: ${description.ifBlank { "Not found" }}

                Note: Metadata is supplied by the website and is
                not a security verdict.
            """.trimIndent()
        } finally {
            connection.disconnect()
        }
    }

    private fun searchUsername(input: String): String {
        val username = input.trim()

        require(username.isNotBlank()) {
            "Enter a username."
        }

        require(username.length <= 100) {
            "Username is too long."
        }

        require(username.matches(Regex("""[A-Za-z0-9._-]+"""))) {
            "Use letters, numbers, dots, underscores, or hyphens."
        }

        val encoded = URLEncoder.encode(
            username,
            Charsets.UTF_8.name()
        )

        return """
            USERNAME RESEARCH

            Username: $username

            Candidate public profile URLs:

            GitHub:
            https://github.com/$encoded

            Reddit:
            https://www.reddit.com/user/$encoded/

            Instagram:
            https://www.instagram.com/$encoded/

            X:
            https://x.com/$encoded

            These links are candidates only. DEHOUND has not
            verified whether the accounts exist or whether they
            belong to the same person.
        """.trimIndent()
    }

    private fun inspectThreatIndicator(input: String): String {
        val indicator = input.trim()

        require(indicator.isNotBlank()) {
            "Enter a URL, domain, or IP address."
        }

        require(indicator.length <= 2048) {
            "The indicator is too long."
        }

        require(!indicator.any { it.isWhitespace() }) {
            "Enter one indicator at a time."
        }

        val parsed = runCatching {
            URI(
                if (indicator.contains("://")) {
                    indicator
                } else {
                    "https://$indicator"
                }
            )
        }.getOrNull()

        require(
            parsed != null &&
                parsed.host != null &&
                parsed.userInfo == null &&
                parsed.scheme in listOf("http", "https")
        ) {
            "Enter a valid domain, HTTP(S) URL, or IP indicator."
        }

        return """
            THREAT INDICATOR

            Indicator: $indicator

            Status: NOT CHECKED

            No threat-intelligence provider is configured in this
            native build. No malicious or safe verdict can be
            established from the indicator format alone.

            To enable live reputation checks, connect a trusted
            threat-intelligence provider through a secured backend.
        """.trimIndent()
    }

    private fun explainEmailLookup(): String {
        return """
            EMAIL OSINT

            Status: PROVIDER NOT CONFIGURED

            Email breach status, deliverability, ownership, and
            account associations have not been checked.

            Configure an authorized intelligence provider through
            a secured backend before enabling live email lookups.
        """.trimIndent()
    }

    private fun explainPhoneLookup(): String {
        return """
            PHONE INTELLIGENCE

            Status: PROVIDER NOT CONFIGURED

            The subscriber, owner, current carrier, and location
            of this number have not been identified.

            Configure a lawful intelligence provider through
            a secured backend before enabling live phone lookups.
        """.trimIndent()
    }

    private fun httpGet(
        url: String,
        accept: String
    ): String {
        val connection = URL(url)
            .openConnection() as HttpURLConnection

        connection.requestMethod = "GET"
        connection.connectTimeout = 8000
        connection.readTimeout = 10000

        connection.setRequestProperty("Accept", accept)

        try {
            val status = connection.responseCode

            if (status !in 200..299) {
                throw IllegalStateException(
                    "The service returned HTTP $status."
                )
            }

            return BufferedReader(
                InputStreamReader(
                    connection.inputStream,
                    Charsets.UTF_8
                )
            ).use { it.readText() }
        } finally {
            connection.disconnect()
        }
    }

    private fun extractHtmlValue(
        html: String,
        regex: Regex
    ): String {
        val raw = regex.find(html)
            ?.groupValues
            ?.getOrNull(1)
            .orEmpty()

        return raw
            .replace(Regex("""<[^>]+>"""), " ")
            .replace("&amp;", "&")
            .replace("&quot;", "\"")
            .replace("&#39;", "'")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace(Regex("""\s+"""), " ")
            .trim()
            .take(500)
    }

    private fun isLocalOrPrivateHost(host: String): Boolean {
        if (
            host == "localhost" ||
            host.endsWith(".localhost") ||
            host.endsWith(".local") ||
            host == "0.0.0.0" ||
            host == "::1" ||
            host == "[::1]"
        ) {
            return true
        }

        val parts = host.split(".")

        if (parts.size == 4) {
            val octets = parts.mapNotNull { it.toIntOrNull() }

            if (octets.size == 4 && octets.all { it in 0..255 }) {
                val a = octets[0]
                val b = octets[1]

                if (
                    a == 10 ||
                    a == 127 ||
                    a == 0 ||
                    (a == 169 && b == 254) ||
                    (a == 172 && b in 16..31) ||
                    (a == 192 && b == 168)
                ) {
                    return true
                }
            }
        }

        return false
    }
}
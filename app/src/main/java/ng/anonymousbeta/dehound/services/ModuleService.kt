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
 * Uses public endpoints only where the operation is supported.
 * Does not pretend that an indicator has been verified when
 * no intelligence provider is configured.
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

        require(
            address.matches(Regex("""[0-9a-fA-F:.]+"""))
        ) {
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

                    URL: ${uri}
                    HTTP status: $status
                    Content type: $contentType

                    The server returned a redirect.
                    It was not followed automatically.
                """.trimIndent()
            }

            if (status !in 200..299) {
                return """
                    PAGE INSPECTOR

                    URL: ${uri}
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

            val html = connection.inputStream.bufferedReader(
                Charsets.UTF_8
            ).use { reader ->
                val output = StringBuilder()
                val buffer = CharArray(2048)
                var total = 0
                val limit = 256 * 1024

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

            val title = extractHtmlValue(
                html,
                Regex(
                    """<title\b[^>]*>(.*?)</title\s*>""",
                    RegexOption.IGNORE_CASE or
                        RegexOption.DOT_MATCHES_ALL
                )
            )

            val description = extractHtmlValue(
                html,
                Regex(
                    """<meta\b[^>]*name\s*=\s*["']description["'][^>]*content\s*=\s*["'](.*?)["'][^>]*>""",
                    RegexOption.IGNORE_CASE or
                        RegexOption.DOT_MATCHES_ALL
                )
            ).ifBlank {
                extractHtmlValue(
                    html,
                    Regex(
                        """<meta\b[^>]*content\s*=\s*["'](.*?)["'][^>]*name\s*=\s*["']description["'][^>]*>""",
                        RegexOption.IGNORE_CASE or
                            RegexOption.DOT_MATCHES_ALL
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

            Public profile search links:

            GitHub:
            https://github.com/$encoded

            Reddit:
            https://www.reddit.com/user/$encoded/

            Instagram:
            https://www.instagram.com/$encoded/

            X:
            https://x.com/$encoded

            These are candidate profile URLs only.
            DEHOUND has not verified that any account exists
            or that any profile belongs to a particular person.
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

            No threat-intelligence provider is configured in
            this native build yet. No malicious or safe verdict
            can be established from the indicator format alone.

            Next step: Connect a trusted threat-intelligence
            provider through a secured backend service.
        """.trimIndent()
    }

    private fun explainEmailLookup(): String {
        return """
            EMAIL OSINT

            No email intelligence provider is configured.

            DEHOUND has not checked this address for breaches,
            deliverability, ownership, or account associations.

            Configure an authorized provider through a secured
            backend before enabling live email intelligence.
        """.trimIndent()
    }

    private fun explainPhoneLookup(): String {
        return """
            PHONE INTELLIGENCE

            No phone intelligence provider is configured.

            DEHOUND has not identified the subscriber, owner,
            current carrier, or location of this number.

            Configure a lawful provider through a secured
            backend before enabling live phone lookups.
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

        // Avoid direct IPv4 private, loopback and link-local targets.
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
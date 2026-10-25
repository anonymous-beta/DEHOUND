package ng.anonymousbeta.dehound.services

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import org.json.JSONTokener
import java.net.HttpURLConnection
import java.net.URI
import java.net.URL
import java.net.URLEncoder
import java.net.UnknownHostException
import java.net.SocketTimeoutException
import java.util.Locale
import javax.net.ssl.SSLException

/**
 * DEHOUND native intelligence service.
 *
 * Calls the existing public provider endpoints and displays their
 * actual responses. It does not invent intelligence results.
 *
 * Important: these public endpoint URLs are not API credentials.
 * Providers may change availability, schemas, quotas, or access rules.
 */
class ModuleService {

    suspend fun run(
        module: String,
        input: String
    ): String = withContext(Dispatchers.IO) {
        when (module.lowercase(Locale.ROOT)) {
            "email" -> lookupEmail(input)
            "phone" -> lookupPhone(input)
            "threat" -> scanThreat(input)
            "ip" -> lookupPublicIp()
            "page" -> inspectPage(input)
            "username" -> searchUsername(input)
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

    // ---------------------------------------------------------
    // EMAIL OSINT
    // Existing web frontend: POST /scan/ with {"email":"..."}
    // ---------------------------------------------------------

    private fun lookupEmail(input: String): String {
        val email = input.trim()

        require(
            email.matches(
                Regex("""^[^\s@]+@[^\s@]+\.[^\s@]+$""")
            )
        ) {
            "Enter a valid email address, such as name@example.com."
        }

        val response = request(
            url = EMAIL_API,
            method = "POST",
            jsonBody = JSONObject().put("email", email)
        )

        return formatProviderReport(
            title = "EMAIL INTELLIGENCE",
            response = response
        )
    }

    // ---------------------------------------------------------
    // THREAT SCANNER
    // Existing web frontend: POST /api/scan
    // ---------------------------------------------------------

    private fun scanThreat(input: String): String {
        val indicator = input.trim()

        require(indicator.isNotBlank()) {
            "Enter a domain, IP address, or supported URL."
        }

        require(indicator.length <= 2048) {
            "The indicator is too long."
        }

        require(!indicator.any { it.isWhitespace() }) {
            "Enter one indicator at a time."
        }

        val response = request(
            url = THREAT_API,
            method = "POST",
            jsonBody = JSONObject()
                .put("target", indicator)
                .put("indicator", indicator)
        )

        return formatProviderReport(
            title = "THREAT SCAN",
            response = response
        )
    }

    // ---------------------------------------------------------
    // NIGERIAN PHONE LOOKUP
    // Existing web frontend: GET /api/resolve?number=...
    // ---------------------------------------------------------

    private fun lookupPhone(input: String): String {
        val number = normalizeNigerianPhone(input)
            ?: throw IllegalArgumentException(
                "Enter a Nigerian mobile number such as " +
                    "08012345678 or +2348012345678."
            )

        val encoded = URLEncoder.encode(
            number,
            Charsets.UTF_8.name()
        )

        val response = request(
            url = PHONE_API + encoded,
            method = "GET"
        )

        return formatProviderReport(
            title = "NIGERIAN PHONE LOOKUP",
            response = response
        )
    }

    // ---------------------------------------------------------
    // PUBLIC IP
    // ---------------------------------------------------------

    private fun lookupPublicIp(): String {
        val response = request(
            url = IP_API,
            method = "GET"
        )

        val parsed = parseJsonOrText(response.body)

        val address = when (parsed) {
            is JSONObject -> parsed.optString(
                "ip",
                parsed.optString("ip_address", "")
            )

            is String -> parsed.trim().trim('"')
            else -> ""
        }

        require(
            address.matches(Regex("""[0-9a-fA-F:.]+"""))
        ) {
            "The IP provider returned an unexpected response."
        }

        return """
            PUBLIC IP LOOKUP

            Public IP: $address
            Provider: ipify
            HTTP status: ${response.status}

            This is the address observed by the provider.
            A VPN, proxy, carrier gateway, or router may affect it.
        """.trimIndent()
    }

    // ---------------------------------------------------------
    // PAGE INSPECTOR
    // ---------------------------------------------------------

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

        val connection = URL(uri.toASCIIString())
            .openConnection() as HttpURLConnection

        connection.requestMethod = "GET"
        connection.connectTimeout = TIMEOUT_MS
        connection.readTimeout = TIMEOUT_MS
        connection.instanceFollowRedirects = false

        connection.setRequestProperty(
            "User-Agent",
            "DEHOUND-Android/1.0"
        )

        connection.setRequestProperty(
            "Accept",
            "text/html,application/xhtml+xml"
        )

        try {
            val status = connection.responseCode
            val contentType = connection.contentType.orEmpty()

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

                    URL: $uri
                    HTTP status: $status
                    Content type: $contentType

                    The response is not an HTML page.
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

            val options = setOf(
                RegexOption.IGNORE_CASE,
                RegexOption.DOT_MATCHES_ALL
            )

            val title = extractHtmlValue(
                html,
                Regex(
                    """<title\b[^>]*>(.*?)</title\s*>""",
                    options
                )
            )

            val description = extractHtmlValue(
                html,
                Regex(
                    """<meta\b[^>]*name\s*=\s*["']description["'][^>]*content\s*=\s*["'](.*?)["'][^>]*>""",
                    options
                )
            ).ifBlank {
                extractHtmlValue(
                    html,
                    Regex(
                        """<meta\b[^>]*content\s*=\s*["'](.*?)["'][^>]*name\s*=\s*["']description["'][^>]*>""",
                        options
                    )
                )
            }

            return """
                PAGE INSPECTOR

                URL: $uri
                HTTP status: $status
                Content type: $contentType
                Page title: ${title.ifBlank { "Not found" }}
                Description: ${description.ifBlank { "Not found" }}

                Website metadata is not a security verdict.
            """.trimIndent()
        } finally {
            connection.disconnect()
        }
    }

    // ---------------------------------------------------------
    // USERNAME RESEARCH
    // ---------------------------------------------------------

    private fun searchUsername(input: String): String {
        val username = input.trim()

        require(username.isNotBlank()) {
            "Enter a username."
        }

        require(username.length <= 100) {
            "Username is too long."
        }

        require(
            username.matches(Regex("""[A-Za-z0-9._-]+"""))
        ) {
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

            These are candidate URLs only.
            Account existence and identity have not been verified.
        """.trimIndent()
    }

    // ---------------------------------------------------------
    // HTTP REQUEST HANDLING
    // ---------------------------------------------------------

    private fun request(
        url: String,
        method: String,
        jsonBody: JSONObject? = null
    ): HttpResult {
        val uri = try {
            URI(url)
        } catch (_: Exception) {
            throw IllegalStateException(
                "The configured provider URL is invalid."
            )
        }

        require(uri.scheme.equals("https", ignoreCase = true)) {
            "Provider requests must use HTTPS."
        }

        require(uri.host != null) {
            "The configured provider URL has no valid hostname."
        }

        val connection = URL(url)
            .openConnection() as HttpURLConnection

        connection.requestMethod = method
        connection.connectTimeout = TIMEOUT_MS
        connection.readTimeout = TIMEOUT_MS
        connection.instanceFollowRedirects = false

        connection.setRequestProperty(
            "Accept",
            "application/json, text/plain, */*"
        )

        connection.setRequestProperty(
            "User-Agent",
            "DEHOUND-Android/1.0"
        )

        if (jsonBody != null) {
            connection.doOutput = true

            connection.setRequestProperty(
                "Content-Type",
                "application/json; charset=utf-8"
            )
        }

        try {
            if (jsonBody != null) {
                connection.outputStream.use { stream ->
                    stream.write(
                        jsonBody.toString().toByteArray(Charsets.UTF_8)
                    )
                }
            }

            val status = connection.responseCode

            val stream = if (status in 200..299) {
                connection.inputStream
            } else {
                connection.errorStream
            }

            val body = stream
                ?.bufferedReader(Charsets.UTF_8)
                ?.use { reader ->
                    val output = StringBuilder()
                    val buffer = CharArray(4096)
                    var total = 0
                    val limit = MAX_RESPONSE_CHARS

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
                .orEmpty()

            if (status !in 200..299) {
                val providerMessage = extractErrorMessage(body)

                val message = buildString {
                    append("Provider request failed (HTTP ")
                    append(status)
                    append(").")

                    if (providerMessage.isNotBlank()) {
                        append("\nProvider message: ")
                        append(providerMessage.take(500))
                    } else if (body.isNotBlank()) {
                        append("\nProvider response: ")
                        append(body.take(500))
                    }
                }

                throw IllegalStateException(message)
            }

            if (body.isBlank()) {
                throw IllegalStateException(
                    "The provider returned HTTP $status " +
                        "but an empty response."
                )
            }

            return HttpResult(
                status = status,
                body = body
            )
        } catch (e: IllegalStateException) {
            throw e
        } catch (e: Exception) {
            val detail = when (e) {
                is SocketTimeoutException ->
                    "The provider timed out. Try again later."

                is UnknownHostException ->
                    "The provider hostname could not be resolved. " +
                        "Check internet connectivity and provider availability."

                is SSLException ->
                    "A secure connection to the provider failed."

                else ->
                    "Network request failed: " +
                        (e.message ?: e.javaClass.simpleName)
            }

            throw IllegalStateException(detail, e)
        } finally {
            connection.disconnect()
        }
    }

    // ---------------------------------------------------------
    // RESPONSE PARSING
    // ---------------------------------------------------------

    private fun formatProviderReport(
        title: String,
        response: HttpResult
    ): String {
        val parsed = parseJsonOrText(response.body)

        val formatted = when (parsed) {
            is JSONObject -> parsed.toString(2)
            is JSONArray -> parsed.toString(2)
            else -> response.body.trim()
        }

        return """
            $title

            Provider HTTP status: ${response.status}
            Request result: SUCCESSFUL HTTP RESPONSE

            Provider response:
            $formatted

            A successful HTTP response does not itself prove identity,
            ownership, safety, or malicious activity. Interpret the
            returned fields according to the provider's documentation.
        """.trimIndent()
    }

    private fun parseJsonOrText(body: String): Any {
        return try {
            JSONTokener(body).nextValue()
        } catch (_: Exception) {
            body
        }
    }

    private fun extractErrorMessage(body: String): String {
        if (body.isBlank()) return ""

        return try {
            val json = JSONObject(body)

            listOf(
                "message",
                "error",
                "detail",
                "reason",
                "status"
            ).firstNotNullOfOrNull { key ->
                json.optString(key).takeIf {
                    it.isNotBlank() && it != "null"
                }
            }.orEmpty()
        } catch (_: Exception) {
            body.trim()
        }
    }

    // ---------------------------------------------------------
    // VALIDATION AND HELPERS
    // ---------------------------------------------------------

    private fun normalizeNigerianPhone(input: String): String? {
        val clean = input.trim()
            .replace(Regex("""[\s().-]"""), "")

        val local = when {
            clean.startsWith("+234") ->
                "0" + clean.substring(4)

            clean.startsWith("234") ->
                "0" + clean.substring(3)

            else -> clean
        }

        return local.takeIf {
            it.matches(Regex("""^0[789][01]\d{8}$"""))
        }
    }

    private fun extractHtmlValue(
        html: String,
        regex: Regex
    ): String {
        return regex.find(html)
            ?.groupValues
            ?.getOrNull(1)
            .orEmpty()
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

    private data class HttpResult(
        val status: Int,
        val body: String
    )

    private companion object {
        const val TIMEOUT_MS = 15000
        const val MAX_RESPONSE_CHARS = 100000

        const val EMAIL_API =
            "https://emailosint-6.onrender.com/scan/"

        const val THREAT_API =
            "https://nex-guard-api.vercel.app/api/scan"

        const val IP_API =
            "https://api.ipify.org?format=json"

        const val PHONE_API =
            "https://bank-check-eight.vercel.app/api/resolve?number="
    }
}
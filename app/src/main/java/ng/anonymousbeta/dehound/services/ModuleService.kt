package ng.anonymousbeta.dehound.services

import com.google.i18n.phonenumbers.NumberParseException
import com.google.i18n.phonenumbers.PhoneNumberUtil
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import org.json.JSONTokener
import java.io.IOException
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.URI
import java.net.URL
import java.net.URLEncoder
import java.net.UnknownHostException
import java.net.SocketTimeoutException
import java.util.Locale
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLException

/**
 * DEHOUND public-source intelligence service.
 *
 * Modules:
 * email, phone, global_number, threat, ip, page, username,
 * research, ping, phishing, dns, tls, reputation.
 *
 * Important:
 * - A heuristic phishing result is not a definitive verdict.
 * - DNS/TCP/HTTPS reachability is not necessarily ICMP ping.
 * - Username profile matches are leads, not identity proof.
 * - Global-number analysis uses offline numbering-plan metadata.
 * - Phone-number analysis does not establish subscriber identity,
 *   ownership, active status, or precise/live location.
 * - API endpoints in an APK are discoverable. Keep secrets server-side.
 */
class ModuleService {

    suspend fun run(module: String, input: String): String =
        withContext(Dispatchers.IO) {
            when (module.lowercase(Locale.ROOT)) {
                "email" -> lookupEmail(input)
                "phone" -> lookupPhone(input)
                "global_number" -> lookupGlobalNumber(input)
                "threat" -> scanThreat(input)
                "ip" -> lookupPublicIp()
                "page" -> inspectPage(input)
                "username" -> searchUsername(input)
                "ping" -> networkReachability(input)
                "phishing" -> analyzePhishingUrl(input)
                "dns" -> dnsIntelligence(input)
                "tls" -> inspectTlsAndHeaders(input)
                "reputation" -> ipReputation(input)

                "research" -> {
                    require(input.isNotBlank()) {
                        "Enter a search query first."
                    }
                    JSONObject()
                        .put("title", "Web Research")
                        .put("query", input.trim())
                        .put(
                            "message",
                            "Open the Web Research option to search public sources."
                        )
                        .toString()
                }

                else -> throw IllegalArgumentException(
                    "Unknown DEHOUND module: $module"
                )
            }
        }

    // ---------------------------------------------------------
    // EXISTING PROVIDER MODULES
    // ---------------------------------------------------------

    private fun lookupEmail(input: String): String {
        val email = input.trim()
        require(email.matches(Regex("""^[^\s@]+@[^\s@]+\.[^\s@]+$"""))) {
            "Enter a valid email address, such as name@example.com."
        }

        return cleanProviderResponse(
            request(
                EMAIL_API,
                "POST",
                JSONObject().put("email", email)
            ).body
        )
    }

    private fun scanThreat(input: String): String {
        val indicator = input.trim()
        require(indicator.isNotBlank()) {
            "Enter a domain, URL, IP address, or supported indicator."
        }
        require(indicator.length <= 2048) {
            "The indicator is too long."
        }
        require(!indicator.any { it.isWhitespace() }) {
            "Enter one indicator at a time."
        }

        return cleanProviderResponse(
            request(
                THREAT_API,
                "POST",
                JSONObject()
                    .put("target", indicator)
                    .put("indicator", indicator)
            ).body
        )
    }

    private fun lookupPhone(input: String): String {
        val number = normalizeNigerianPhone(input)
            ?: throw IllegalArgumentException(
                "Enter a Nigerian mobile number such as 08012345678 or +2348012345678."
            )

        val encoded = URLEncoder.encode(number, Charsets.UTF_8.name())
        return cleanProviderResponse(
            request(PHONE_API + encoded, "GET").body
        )
    }

    // ---------------------------------------------------------
    // GLOBAL PHONE NUMBER ANALYSIS
    // ---------------------------------------------------------

    /**
     * Analyses an international phone number using Google's
     * libphonenumber numbering-plan metadata.
     *
     * This is local/offline analysis. It does not contact a carrier
     * or retrieve subscriber identity, owner details, call records,
     * active status, or live location.
     *
     * International input examples:
     * +14155552671
     * +447911123456
     * +2348012345678
     *
     * National-format numbers default to Nigeria.
     */
    private fun lookupGlobalNumber(input: String): String {
        val raw = input.trim()

        require(raw.isNotBlank()) {
            "Enter an international phone number, including its country code when possible."
        }

        require(raw.length <= 60) {
            "The phone number input is too long."
        }

        require(raw.any { it.isDigit() }) {
            "The input must contain a phone number."
        }

        val phoneUtil = PhoneNumberUtil.getInstance()

        val defaultRegion = if (raw.startsWith("+")) {
            null
        } else {
            "NG"
        }

        val parsed = try {
            phoneUtil.parse(raw, defaultRegion)
        } catch (e: NumberParseException) {
            val explanation = when (e.errorType) {
                NumberParseException.ErrorType.INVALID_COUNTRY_CODE ->
                    "The country calling code is missing or invalid. Use a number such as +14155552671."

                NumberParseException.ErrorType.NOT_A_NUMBER ->
                    "The input does not contain a recognisable phone number."

                NumberParseException.ErrorType.TOO_SHORT_AFTER_IDD ->
                    "The number is too short after the international dialling prefix."

                NumberParseException.ErrorType.TOO_SHORT_NSN ->
                    "The phone number is too short for the selected numbering plan."

                NumberParseException.ErrorType.TOO_LONG ->
                    "The phone number is too long."

                else ->
                    "The phone number could not be parsed. Check the country code and number."
            }

            throw IllegalArgumentException(explanation, e)
        }

        val possible = phoneUtil.isPossibleNumber(parsed)
        val valid = phoneUtil.isValidNumber(parsed)

        val internationalFormat = phoneUtil.format(
            parsed,
            PhoneNumberUtil.PhoneNumberFormat.INTERNATIONAL
        )

        val e164Format = phoneUtil.format(
            parsed,
            PhoneNumberUtil.PhoneNumberFormat.E164
        )

        val nationalFormat = phoneUtil.format(
            parsed,
            PhoneNumberUtil.PhoneNumberFormat.NATIONAL
        )

        val regionCode = phoneUtil
            .getRegionCodeForNumber(parsed)
            .orEmpty()

        val countryName = if (
            regionCode.isNotBlank() &&
            regionCode != "ZZ" &&
            regionCode != "001"
        ) {
            Locale("", regionCode)
                .getDisplayCountry(Locale.ENGLISH)
                .ifBlank { "Not available" }
        } else {
            "Not available"
        }

        val numberType = phoneUtil.getNumberType(parsed)

        val numberTypeDescription = when (numberType) {
            PhoneNumberUtil.PhoneNumberType.FIXED_LINE ->
                "Fixed line"

            PhoneNumberUtil.PhoneNumberType.MOBILE ->
                "Mobile"

            PhoneNumberUtil.PhoneNumberType.FIXED_LINE_OR_MOBILE ->
                "Fixed line or mobile"

            PhoneNumberUtil.PhoneNumberType.TOLL_FREE ->
                "Toll-free"

            PhoneNumberUtil.PhoneNumberType.PREMIUM_RATE ->
                "Premium-rate"

            PhoneNumberUtil.PhoneNumberType.SHARED_COST ->
                "Shared-cost"

            PhoneNumberUtil.PhoneNumberType.VOIP ->
                "Voice over IP"

            PhoneNumberUtil.PhoneNumberType.PERSONAL_NUMBER ->
                "Personal number"

            PhoneNumberUtil.PhoneNumberType.PAGER ->
                "Pager"

            PhoneNumberUtil.PhoneNumberType.UAN ->
                "Universal access number"

            PhoneNumberUtil.PhoneNumberType.VOICEMAIL ->
                "Voicemail"

            PhoneNumberUtil.PhoneNumberType.UNKNOWN ->
                "Unknown or unclassified"

            else ->
                "Unknown or unclassified"
        }

        val analysisStatus = when {
            valid ->
                "VALID_NUMBERING_PLAN"

            possible ->
                "POSSIBLE_NUMBER_BUT_NOT_CONFIRMED_VALID"

            else ->
                "UNLIKELY_NUMBER"
        }

        return JSONObject()
            .put("title", "Global Number Analysis")
            .put("input", raw)
            .put("international_format", internationalFormat)
            .put("e164_format", e164Format)
            .put("national_format", nationalFormat)
            .put("country_calling_code", "+${parsed.countryCode}")
            .put("region_code", regionCode.ifBlank { "Not available" })
            .put("country", countryName)
            .put("national_number", parsed.nationalNumber.toString())
            .put("possible_number", possible)
            .put("valid_numbering_plan", valid)
            .put("number_type", numberType.name)
            .put("number_type_description", numberTypeDescription)
            .put("analysis_status", analysisStatus)
            .put(
                "analysis_method",
                "Offline libphonenumber numbering-plan metadata"
            )
            .put(
                "limitations",
                JSONObject()
                    .put("subscriber_identity_checked", false)
                    .put("ownership_verified", false)
                    .put("live_location_checked", false)
                    .put("carrier_activity_checked", false)
                    .put("carrier_database_queried", false)
            )
            .put(
                "disclaimer",
                "Numbering-plan validation does not prove that a number is assigned, active, reachable, or owned by a particular person. Country and number-type information are based on numbering-plan metadata and may not identify the user's physical location."
            )
            .toString()
    }

    private fun lookupPublicIp(): String {
        val response = request(IP_API, "GET")
        val parsed = parseJsonOrText(response.body)

        val address = when (parsed) {
            is JSONObject -> parsed.optString(
                "ip",
                parsed.optString("ip_address", "")
            )

            is String -> parsed.trim().trim('"')
            else -> ""
        }

        require(isIpLiteral(address)) {
            "The IP provider returned an unexpected response."
        }

        return JSONObject()
            .put("title", "Public IP Lookup")
            .put("public_ip", address)
            .put("provider", "ipify")
            .put("http_status", response.status)
            .put(
                "note",
                "This is the address observed by the provider. A VPN, proxy, carrier gateway, or router may affect it."
            )
            .toString()
    }

    // ---------------------------------------------------------
    // NETWORK REACHABILITY
    // ---------------------------------------------------------

    private fun networkReachability(input: String): String {
        val uri = parsePublicHttpUrl(input)
        val host = uri.host
            ?: throw IllegalArgumentException("Enter a valid hostname.")

        val report = JSONObject()
            .put("title", "Network Reachability")
            .put("target", uri.host)
            .put(
                "method",
                "DNS resolution, TCP connection, and HTTPS/HTTP timing"
            )
            .put("icmp_ping_performed", false)

        val dnsStart = System.nanoTime()
        try {
            val addresses = InetAddress.getAllByName(host)
            val dnsMs = elapsedMs(dnsStart)

            report.put("dns_resolution", "success")
            report.put("dns_time_ms", dnsMs)
            report.put(
                "resolved_addresses",
                JSONArray().apply {
                    addresses.take(8).forEach {
                        put(it.hostAddress)
                    }
                }
            )
        } catch (e: Exception) {
            report.put("dns_resolution", "failed")
            report.put("dns_error", safeMessage(e))
            report.put("dns_time_ms", elapsedMs(dnsStart))
            report.put(
                "note",
                "DNS failed, so an HTTP reachability test could not be completed."
            )
            return report.toString()
        }

        val connectionStart = System.nanoTime()
        val connection = try {
            URL(uri.toASCIIString())
                .openConnection() as HttpURLConnection
        } catch (e: Exception) {
            report.put("connection", "failed")
            report.put("connection_error", safeMessage(e))
            return report.toString()
        }

        try {
            connection.requestMethod = "HEAD"
            connection.connectTimeout = SHORT_TIMEOUT_MS
            connection.readTimeout = SHORT_TIMEOUT_MS
            connection.instanceFollowRedirects = false
            connection.setRequestProperty("User-Agent", USER_AGENT)

            val status = connection.responseCode
            report.put("http_status", status)
            report.put("http_response_time_ms", elapsedMs(connectionStart))
            report.put(
                "connection",
                if (status in 100..599) "responded" else "unknown"
            )
            report.put(
                "interpretation",
                "HTTP response timing is not ICMP latency. Some servers reject HEAD requests."
            )
        } catch (e: Exception) {
            report.put("connection", "failed")
            report.put("connection_error", safeMessage(e))
            report.put("elapsed_ms", elapsedMs(connectionStart))
        } finally {
            connection.disconnect()
        }

        return report.toString()
    }

    // ---------------------------------------------------------
    // PHISHING URL ANALYSIS
    // ---------------------------------------------------------

    private fun analyzePhishingUrl(input: String): String {
        val uri = parsePublicHttpUrl(input)
        val host = uri.host!!.lowercase(Locale.ROOT)
        val full = uri.toString()
        val findings = JSONArray()
        var score = 0

        fun flag(points: Int, name: String, detail: String) {
            score += points
            findings.put(
                JSONObject()
                    .put("finding", name)
                    .put("detail", detail)
                    .put("weight", points)
            )
        }

        if (!uri.scheme.equals("https", true)) {
            flag(
                15,
                "HTTP without TLS",
                "The URL uses HTTP rather than HTTPS."
            )
        }

        if (
            host.startsWith("xn--") ||
            host.split(".").any { it.startsWith("xn--") }
        ) {
            flag(
                20,
                "Punycode hostname",
                "The hostname contains an IDN punycode label. Inspect for lookalike characters."
            )
        }

        if (host.count { it == '-' } >= 3) {
            flag(
                8,
                "Unusually hyphenated hostname",
                "Multiple hyphens can be suspicious but are not proof of phishing."
            )
        }

        if (host.matches(Regex("""\d{1,3}(\.\d{1,3}){3}"""))) {
            flag(
                15,
                "IP-address URL",
                "The URL uses an IPv4 literal instead of a conventional domain."
            )
        }

        if (
            uri.userInfo != null ||
            full.substringAfter("://")
                .substringBefore("/")
                .contains("@")
        ) {
            flag(
                25,
                "Possible user-info deception",
                "An @ symbol in URL authority can make the visible destination misleading."
            )
        }

        val suspiciousTerms = listOf(
            "login", "verify", "verification", "secure", "account",
            "password", "wallet", "signin", "sign-in", "authenticate",
            "recover", "update-payment", "confirm"
        )

        val matchedTerms = suspiciousTerms.filter {
            (host + uri.rawPath + uri.rawQuery.orEmpty())
                .contains(it, true)
        }

        if (matchedTerms.isNotEmpty()) {
            flag(
                10,
                "Credential or account-related wording",
                "Found terms: ${matchedTerms.joinToString(", ")}. Legitimate sites can use these words too."
            )
        }

        if (host.length > 55) {
            flag(
                8,
                "Long hostname",
                "The hostname is unusually long."
            )
        }

        if ((uri.rawQuery?.length ?: 0) > 250) {
            flag(
                5,
                "Long query string",
                "The URL contains a long query string. It may include tracking or sensitive parameters."
            )
        }

        if (findings.length() == 0) {
            findings.put(
                JSONObject()
                    .put("finding", "No listed heuristic triggered")
                    .put(
                        "detail",
                        "This does not prove the URL is safe."
                    )
                    .put("weight", 0)
            )
        }

        val capped = score.coerceAtMost(100)
        val rating = when {
            capped >= 50 -> "HIGHER RISK INDICATORS"
            capped >= 25 -> "SUSPICIOUS INDICATORS"
            else -> "FEW HEURISTIC INDICATORS"
        }

        return JSONObject()
            .put("title", "Phishing URL Heuristic Analysis")
            .put("url", full)
            .put("hostname", host)
            .put("heuristic_score", capped)
            .put("rating", rating)
            .put("findings", findings)
            .put(
                "disclaimer",
                "This is a local heuristic analysis, not a reputation-feed verdict or proof of phishing/safety. Do not enter credentials on a site you do not trust."
            )
            .toString()
    }

    // ---------------------------------------------------------
    // DNS INTELLIGENCE
    // ---------------------------------------------------------

    private fun dnsIntelligence(input: String): String {
        val host = normalizeHostname(input)
        val encoded = URLEncoder.encode(host, Charsets.UTF_8.name())
        val types = listOf("A", "AAAA", "MX", "NS", "TXT", "CNAME")
        val records = JSONArray()
        val errors = JSONArray()

        for (type in types) {
            try {
                val result = request(
                    "https://dns.google/resolve?name=$encoded&type=$type",
                    "GET"
                )
                val json = JSONObject(result.body)
                val answers = json.optJSONArray("Answer") ?: JSONArray()

                for (i in 0 until answers.length()) {
                    val answer = answers.optJSONObject(i) ?: continue
                    records.put(
                        JSONObject()
                            .put("type", type)
                            .put("name", answer.optString("name"))
                            .put("ttl", answer.optInt("TTL", -1))
                            .put("data", answer.optString("data"))
                    )
                }
            } catch (e: Exception) {
                errors.put(
                    JSONObject()
                        .put("type", type)
                        .put("error", safeMessage(e))
                )
            }
        }

        return JSONObject()
            .put("title", "DNS Intelligence")
            .put("domain", host)
            .put("resolver", "Google Public DNS-over-HTTPS")
            .put("records", records)
            .put("record_count", records.length())
            .put("lookup_errors", errors)
            .put(
                "note",
                "DNS records can be missing by design. DNS results do not establish ownership or maliciousness."
            )
            .toString()
    }

    // ---------------------------------------------------------
    // TLS CERTIFICATE + SECURITY HEADERS
    // ---------------------------------------------------------

    private fun inspectTlsAndHeaders(input: String): String {
        val uri = parsePublicHttpUrl(input)
        require(uri.scheme.equals("https", true)) {
            "TLS and certificate inspection requires an HTTPS URL."
        }

        val connection = URL(uri.toASCIIString())
            .openConnection() as HttpsURLConnection

        connection.requestMethod = "GET"
        connection.connectTimeout = TIMEOUT_MS
        connection.readTimeout = TIMEOUT_MS
        connection.instanceFollowRedirects = false
        connection.setRequestProperty("User-Agent", USER_AGENT)
        connection.setRequestProperty("Range", "bytes=0-0")

        try {
            val status = connection.responseCode
            val headers = JSONObject()
            val checks = listOf(
                "strict-transport-security",
                "content-security-policy",
                "x-content-type-options",
                "x-frame-options",
                "referrer-policy",
                "permissions-policy"
            )

            for (name in checks) {
                headers.put(
                    name,
                    connection.getHeaderField(name) ?: JSONObject.NULL
                )
            }

            val certificates = JSONArray()
            try {
                connection.serverCertificates.take(5).forEach { cert ->
                    val x509 =
                        cert as? java.security.cert.X509Certificate

                    if (x509 != null) {
                        certificates.put(
                            JSONObject()
                                .put(
                                    "subject",
                                    x509.subjectX500Principal.name
                                )
                                .put(
                                    "issuer",
                                    x509.issuerX500Principal.name
                                )
                                .put(
                                    "serial_number",
                                    x509.serialNumber.toString(16)
                                )
                                .put(
                                    "not_before",
                                    x509.notBefore.toInstant().toString()
                                )
                                .put(
                                    "not_after",
                                    x509.notAfter.toInstant().toString()
                                )
                                .put(
                                    "currently_valid_by_date",
                                    try {
                                        x509.checkValidity()
                                        true
                                    } catch (_: Exception) {
                                        false
                                    }
                                )
                        )
                    }
                }
            } catch (e: Exception) {
                certificates.put(
                    JSONObject().put(
                        "inspection_error",
                        safeMessage(e)
                    )
                )
            }

            val missing = JSONArray()
            for (name in checks) {
                if (connection.getHeaderField(name) == null) {
                    missing.put(name)
                }
            }

            return JSONObject()
                .put("title", "TLS & Security Headers")
                .put("url", uri.toString())
                .put("http_status", status)
                .put(
                    "tls_protocol",
                    connection.sslSocketFactory.javaClass.simpleName
                )
                .put("certificate_chain", certificates)
                .put("security_headers", headers)
                .put("missing_headers", missing)
                .put(
                    "note",
                    "This checks the certificate chain accepted by Android and headers returned on this response. Missing headers are context-dependent and do not automatically mean a site is vulnerable."
                )
                .toString()
        } finally {
            connection.disconnect()
        }
    }

    // ---------------------------------------------------------
    // IP INTELLIGENCE / REPUTATION
    // ---------------------------------------------------------

    private fun ipReputation(input: String): String {
        val address = input.trim()
        require(isIpLiteral(address)) {
            "Enter a valid IPv4 or IPv6 address."
        }

        val encoded = URLEncoder.encode(address, Charsets.UTF_8.name())
        val response = request(
            "https://ipwho.is/$encoded",
            "GET"
        )
        val json = JSONObject(response.body)

        if (json.has("success") && !json.optBoolean("success", true)) {
            throw IllegalStateException(
                json.optString(
                    "message",
                    "The IP intelligence provider could not resolve this address."
                )
            )
        }

        val connection = json.optJSONObject("connection") ?: JSONObject()
        val security = json.optJSONObject("security") ?: JSONObject()
        val timezone = json.optJSONObject("timezone") ?: JSONObject()

        return JSONObject()
            .put("title", "IP Intelligence")
            .put("ip", json.optString("ip", address))
            .put("country", json.optString("country", "Not provided"))
            .put("region", json.optString("region", "Not provided"))
            .put("city", json.optString("city", "Not provided"))
            .put("latitude", json.opt("latitude") ?: JSONObject.NULL)
            .put("longitude", json.opt("longitude") ?: JSONObject.NULL)
            .put("timezone", timezone.optString("id", "Not provided"))
            .put("isp", connection.optString("isp", "Not provided"))
            .put("organization", connection.optString("org", "Not provided"))
            .put("asn", connection.optString("asn", "Not provided"))
            .put("is_proxy", security.opt("proxy") ?: JSONObject.NULL)
            .put("is_vpn", security.opt("vpn") ?: JSONObject.NULL)
            .put("is_tor", security.opt("tor") ?: JSONObject.NULL)
            .put("is_hosting", security.opt("hosting") ?: JSONObject.NULL)
            .put("provider", "ipwho.is")
            .put(
                "reputation_status",
                "No independent malicious-IP reputation verdict was requested from this provider."
            )
            .put(
                "disclaimer",
                "Geolocation is approximate. VPN/proxy classifications can be wrong. This is metadata, not proof of malicious activity."
            )
            .toString()
    }

    // ---------------------------------------------------------
    // PUBLIC HTTPS PAGE INSPECTOR
    // ---------------------------------------------------------

    private fun inspectPage(input: String): String {
        val uri = parsePublicHttpUrl(input)
        require(uri.scheme.equals("https", true)) {
            "Only HTTPS URLs are supported."
        }

        val connection = URL(uri.toASCIIString())
            .openConnection() as HttpURLConnection

        connection.requestMethod = "GET"
        connection.connectTimeout = TIMEOUT_MS
        connection.readTimeout = TIMEOUT_MS
        connection.instanceFollowRedirects = false
        connection.setRequestProperty("User-Agent", USER_AGENT)
        connection.setRequestProperty(
            "Accept",
            "text/html,application/xhtml+xml"
        )
        connection.setRequestProperty("Range", "bytes=0-262143")

        try {
            val status = connection.responseCode
            val contentType = connection.contentType.orEmpty()

            if (status in 300..399) {
                return JSONObject()
                    .put("title", "Page Inspector")
                    .put("url", uri.toString())
                    .put("http_status", status)
                    .put(
                        "redirect_location",
                        connection.getHeaderField("Location")
                            ?: JSONObject.NULL
                    )
                    .put(
                        "message",
                        "Redirect detected; it was not followed automatically."
                    )
                    .toString()
            }

            if (status !in 200..299) {
                return JSONObject()
                    .put("title", "Page Inspector")
                    .put("url", uri.toString())
                    .put("http_status", status)
                    .put(
                        "message",
                        "The server did not return a successful response."
                    )
                    .toString()
            }

            if (!contentType.contains("text/html", ignoreCase = true)) {
                return JSONObject()
                    .put("title", "Page Inspector")
                    .put("url", uri.toString())
                    .put("http_status", status)
                    .put("content_type", contentType)
                    .put("message", "The response is not an HTML page.")
                    .toString()
            }

            val stream = connection.inputStream
            val html = stream.bufferedReader(Charsets.UTF_8).use { reader ->
                val output = StringBuilder()
                val buffer = CharArray(2048)
                var total = 0

                while (total < MAX_HTML_CHARS) {
                    val count = reader.read(
                        buffer,
                        0,
                        minOf(buffer.size, MAX_HTML_CHARS - total)
                    )

                    if (count <= 0) break

                    output.append(buffer, 0, count)
                    total += count
                }

                output.toString()
            }

            val opts = setOf(
                RegexOption.IGNORE_CASE,
                RegexOption.DOT_MATCHES_ALL
            )

            val title = extractHtmlValue(
                html,
                Regex("""<title\b[^>]*>(.*?)</title\s*>""", opts)
            )

            val description = extractMetaContent(html, "description")

            val canonical = Regex(
                """<link\b[^>]*rel\s*=\s*["']canonical["'][^>]*href\s*=\s*["'](.*?)["'][^>]*>""",
                opts
            ).find(html)?.groupValues?.getOrNull(1).orEmpty()

            return JSONObject()
                .put("title", "Page Inspector")
                .put("url", uri.toString())
                .put("http_status", status)
                .put("content_type", contentType)
                .put("page_title", title.ifBlank { "Not found" })
                .put("description", description.ifBlank { "Not found" })
                .put("canonical_url", canonical.ifBlank { "Not found" })
                .put(
                    "server_header",
                    connection.getHeaderField("Server") ?: JSONObject.NULL
                )
                .put("note", "Website metadata is not a security verdict.")
                .toString()
        } finally {
            connection.disconnect()
        }
    }

    // ---------------------------------------------------------
    // USERNAME RESEARCH
    // ---------------------------------------------------------

    /**
     * Live, bounded profile checks.
     *
     * This catalogue is intentionally labelled as a starter set.
     * Do not claim 700 working sites until a maintained registry
     * has been populated and tested. Sites may block automated checks.
     */
    private suspend fun searchUsername(input: String): String =
        coroutineScope {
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

            val sites = listOf(
                ProfileSite("GitHub", "https://github.com/$encoded"),
                ProfileSite("GitLab", "https://gitlab.com/$encoded"),
                ProfileSite("Reddit", "https://www.reddit.com/user/$encoded/"),
                ProfileSite("Instagram", "https://www.instagram.com/$encoded/"),
                ProfileSite("X", "https://x.com/$encoded"),
                ProfileSite("TikTok", "https://www.tiktok.com/@$encoded"),
                ProfileSite("YouTube", "https://www.youtube.com/@$encoded"),
                ProfileSite("Pinterest", "https://www.pinterest.com/$encoded/"),
                ProfileSite("Twitch", "https://www.twitch.tv/$encoded"),
                ProfileSite("Medium", "https://medium.com/@$encoded"),
                ProfileSite("Keybase", "https://keybase.io/$encoded"),
                ProfileSite("HackerOne", "https://hackerone.com/$encoded"),
                ProfileSite("Bugcrowd", "https://bugcrowd.com/$encoded"),
                ProfileSite("Replit", "https://replit.com/@$encoded"),
                ProfileSite("CodePen", "https://codepen.io/$encoded"),
                ProfileSite("Dev.to", "https://dev.to/$encoded"),
                ProfileSite("Behance", "https://www.behance.net/$encoded"),
                ProfileSite("Dribbble", "https://dribbble.com/$encoded"),
                ProfileSite("SoundCloud", "https://soundcloud.com/$encoded"),
                ProfileSite("Steam", "https://steamcommunity.com/id/$encoded"),
                ProfileSite("Product Hunt", "https://www.producthunt.com/@$encoded"),
                ProfileSite("Hugging Face", "https://huggingface.co/$encoded"),
                ProfileSite("Kaggle", "https://www.kaggle.com/$encoded"),
                ProfileSite("npm", "https://www.npmjs.com/~$encoded"),
                ProfileSite("PyPI", "https://pypi.org/user/$encoded/"),
                ProfileSite("Docker Hub", "https://hub.docker.com/u/$encoded"),
                ProfileSite("Mastodon.social", "https://mastodon.social/@$encoded"),
                ProfileSite("Tumblr", "https://$encoded.tumblr.com"),
                ProfileSite("Flickr", "https://www.flickr.com/people/$encoded/"),
                ProfileSite("Letterboxd", "https://letterboxd.com/$encoded/"),
                ProfileSite("About.me", "https://about.me/$encoded"),
                ProfileSite("Gravatar", "https://gravatar.com/$encoded"),
                ProfileSite("Patreon", "https://www.patreon.com/$encoded"),
                ProfileSite("Buy Me a Coffee", "https://buymeacoffee.com/$encoded"),
                ProfileSite("Linktree", "https://linktr.ee/$encoded"),
                ProfileSite("Wattpad", "https://www.wattpad.com/user/$encoded"),
                ProfileSite("Instructables", "https://www.instructables.com/member/$encoded/"),
                ProfileSite("Thingiverse", "https://www.thingiverse.com/$encoded"),
                ProfileSite("Lichess", "https://lichess.org/@/$encoded"),
                ProfileSite("Chess.com", "https://www.chess.com/member/$encoded"),
                ProfileSite("Strava", "https://www.strava.com/athletes/$encoded"),
                ProfileSite("ResearchGate", "https://www.researchgate.net/profile/$encoded"),
                ProfileSite("ORCID", "https://orcid.org/$encoded"),
                ProfileSite("WordPress.com", "https://$encoded.wordpress.com"),
                ProfileSite("Blogger", "https://$encoded.blogspot.com"),
                ProfileSite("GitBook", "https://$encoded.gitbook.io"),
                ProfileSite("Glitch", "https://glitch.com/@$encoded"),
                ProfileSite("ReverbNation", "https://www.reverbnation.com/$encoded"),
                ProfileSite("Bandcamp", "https://$encoded.bandcamp.com"),
                ProfileSite("Vimeo", "https://vimeo.com/$encoded"),
                ProfileSite("DailyMotion", "https://www.dailymotion.com/$encoded"),
                ProfileSite("Telegram", "https://t.me/$encoded"),
                ProfileSite("Keybase", "https://keybase.io/$encoded"),
                ProfileSite("OpenStreetMap", "https://www.openstreetmap.org/user/$encoded"),
                ProfileSite("Trello", "https://trello.com/$encoded"),
                ProfileSite("Figma", "https://www.figma.com/@$encoded"),
                ProfileSite("Canva", "https://www.canva.com/$encoded"),
                ProfileSite("Gumroad", "https://$encoded.gumroad.com"),
                ProfileSite("Itch.io", "https://$encoded.itch.io"),
                ProfileSite("Ko-fi", "https://ko-fi.com/$encoded"),
                ProfileSite("BuySellAds", "https://www.buysellads.com/profile/$encoded"),
                ProfileSite("Slideshare", "https://www.slideshare.net/$encoded"),
                ProfileSite("Scribd", "https://www.scribd.com/$encoded"),
                ProfileSite("Pastebin", "https://pastebin.com/u/$encoded"),
                ProfileSite("Hacker News", "https://news.ycombinator.com/user?id=$encoded"),
                ProfileSite("Lobsters", "https://lobste.rs/~$encoded"),
                ProfileSite("Keybase", "https://keybase.io/$encoded"),
                ProfileSite("Codeberg", "https://codeberg.org/$encoded"),
                ProfileSite("SourceHut", "https://sr.ht/~$encoded"),
                ProfileSite("Gitea", "https://gitea.com/$encoded"),
                ProfileSite("Launchpad", "https://launchpad.net/~$encoded"),
                ProfileSite("Ask Ubuntu", "https://askubuntu.com/users/$encoded"),
                ProfileSite("Super User", "https://superuser.com/users/$encoded"),
                ProfileSite("Server Fault", "https://serverfault.com/users/$encoded"),
                ProfileSite("Stack Overflow", "https://stackoverflow.com/users/$encoded"),
                ProfileSite("Exercism", "https://exercism.org/profiles/$encoded"),
                ProfileSite("Codewars", "https://www.codewars.com/users/$encoded"),
                ProfileSite("LeetCode", "https://leetcode.com/u/$encoded/"),
                ProfileSite("GeeksforGeeks", "https://auth.geeksforgeeks.org/user/$encoded"),
                ProfileSite("TryHackMe", "https://tryhackme.com/p/$encoded"),
                ProfileSite("Hack The Box", "https://app.hackthebox.com/users/$encoded"),
                ProfileSite("Root-Me", "https://www.root-me.org/$encoded"),
                ProfileSite("Keyoxide", "https://keyoxide.org/$encoded"),
                ProfileSite("Internet Archive", "https://archive.org/details/@$encoded"),
                ProfileSite("AniList", "https://anilist.co/user/$encoded"),
                ProfileSite("MyAnimeList", "https://myanimelist.net/profile/$encoded"),
                ProfileSite("Last.fm", "https://www.last.fm/user/$encoded"),
                ProfileSite("Discogs", "https://www.discogs.com/user/$encoded"),
                ProfileSite("ChessTempo", "https://chesstempo.com/chess-statistics/$encoded"),
                ProfileSite("GeoGuessr", "https://www.geoguessr.com/user/$encoded"),
                ProfileSite("Letterboxd", "https://letterboxd.com/$encoded/"),
                ProfileSite("Mixcloud", "https://www.mixcloud.com/$encoded/"),
                ProfileSite("Bitchute", "https://www.bitchute.com/channel/$encoded/"),
                ProfileSite("Rumble", "https://rumble.com/user/$encoded"),
                ProfileSite("Odysee", "https://odysee.com/@$encoded"),
                ProfileSite("PeerTube", "https://peertube.tv/accounts/$encoded"),
                ProfileSite("InstaFreebie", "https://www.instafreebie.com/$encoded")
            ).distinctBy { it.name }

            val checks = sites.map { site ->
                async {
                    checkProfile(site)
                }
            }.awaitAll()

            val results = JSONArray()
            checks.forEach { results.put(it) }

            val verified = checks.count {
                it.optString("status") == "Possible profile"
            }
            val notFound = checks.count {
                it.optString("status") == "Likely not found"
            }
            val inconclusive = checks.count {
                it.optString("status") == "Inconclusive"
            }

            JSONObject()
                .put("title", "Live Username Research")
                .put("username", username)
                .put("catalogue_size", sites.size)
                .put("sites_checked", checks.size)
                .put("possible_profiles", verified)
                .put("likely_not_found", notFound)
                .put("inconclusive", inconclusive)
                .put("results", results)
                .put(
                    "important_limit",
                    "This is a live starter catalogue, not 700 sites. HTTP status and page text are imperfect signals; CAPTCHAs, login walls, redirects, rate limits and platform changes can produce inconclusive results. A matching username does not prove the same person owns the account."
                )
                .toString()
        }

    private suspend fun checkProfile(site: ProfileSite): JSONObject =
        withContext(Dispatchers.IO) {
            val start = System.nanoTime()
            var connection: HttpURLConnection? = null

            try {
                connection =
                    URL(site.url).openConnection() as HttpURLConnection

                connection.requestMethod = "GET"
                connection.connectTimeout = PROFILE_TIMEOUT_MS
                connection.readTimeout = PROFILE_TIMEOUT_MS
                connection.instanceFollowRedirects = false
                connection.setRequestProperty("User-Agent", USER_AGENT)
                connection.setRequestProperty(
                    "Accept",
                    "text/html,application/xhtml+xml"
                )

                val status = connection.responseCode
                val location = connection.getHeaderField("Location")

                val responseStream = if (status in 200..299) {
                    connection.inputStream
                } else {
                    connection.errorStream
                }

                val snippet = responseStream
                    ?.bufferedReader(Charsets.UTF_8)
                    ?.use {
                        it.readText().take(12_000)
                    }
                    .orEmpty()

                val blocked = status == 401 ||
                    status == 403 ||
                    status == 429 ||
                    status == 503 ||
                    snippet.contains("captcha", true) ||
                    snippet.contains("verify you are human", true) ||
                    snippet.contains("rate limit", true)

                val likelyMissing = status == 404 ||
                    snippet.contains("user not found", true) ||
                    snippet.contains("profile not found", true) ||
                    snippet.contains("page doesn't exist", true) ||
                    snippet.contains("page does not exist", true)

                val state = when {
                    blocked -> "Inconclusive"
                    likelyMissing -> "Likely not found"
                    status in 200..299 -> "Possible profile"
                    status in 300..399 -> "Inconclusive"
                    else -> "Inconclusive"
                }

                JSONObject()
                    .put("site", site.name)
                    .put("url", site.url)
                    .put("status", state)
                    .put("http_status", status)
                    .put(
                        "redirect_location",
                        location ?: JSONObject.NULL
                    )
                    .put("elapsed_ms", elapsedMs(start))
                    .put(
                        "reason",
                        when (state) {
                            "Possible profile" ->
                                "HTTP success; inspect the page manually before treating it as a match."

                            "Likely not found" ->
                                "The response resembles a missing-profile response."

                            else ->
                                "The response did not provide a reliable existence signal."
                        }
                    )
            } catch (e: Exception) {
                JSONObject()
                    .put("site", site.name)
                    .put("url", site.url)
                    .put("status", "Inconclusive")
                    .put("http_status", JSONObject.NULL)
                    .put("elapsed_ms", elapsedMs(start))
                    .put("reason", safeMessage(e))
            } finally {
                connection?.disconnect()
            }
        }

    // ---------------------------------------------------------
    // VALIDATION AND HTTP HELPERS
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

        require(uri.scheme.equals("https", true) && uri.host != null) {
            "Provider requests must use a valid HTTPS URL."
        }

        val connection =
            URL(url).openConnection() as HttpURLConnection

        connection.requestMethod = method
        connection.connectTimeout = TIMEOUT_MS
        connection.readTimeout = TIMEOUT_MS
        connection.instanceFollowRedirects = false
        connection.setRequestProperty(
            "Accept",
            "application/json, text/plain, */*"
        )
        connection.setRequestProperty("User-Agent", USER_AGENT)

        if (jsonBody != null) {
            connection.doOutput = true
            connection.setRequestProperty(
                "Content-Type",
                "application/json; charset=utf-8"
            )
        }

        try {
            if (jsonBody != null) {
                connection.outputStream.use {
                    it.write(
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
                ?.use {
                    val out = StringBuilder()
                    val buffer = CharArray(4096)
                    var total = 0

                    while (total < MAX_RESPONSE_CHARS) {
                        val count = it.read(
                            buffer,
                            0,
                            minOf(
                                buffer.size,
                                MAX_RESPONSE_CHARS - total
                            )
                        )

                        if (count <= 0) break

                        out.append(buffer, 0, count)
                        total += count
                    }

                    out.toString()
                }
                .orEmpty()

            if (status !in 200..299) {
                val providerMessage = extractErrorMessage(body)

                throw IllegalStateException(
                    "Provider request failed (HTTP $status)." +
                        if (providerMessage.isNotBlank()) {
                            "\nProvider message: ${providerMessage.take(500)}"
                        } else {
                            ""
                        }
                )
            }

            if (body.isBlank()) {
                throw IllegalStateException(
                    "The provider returned an empty response (HTTP $status)."
                )
            }

            return HttpResult(status, body)
        } catch (e: IllegalStateException) {
            throw e
        } catch (e: Exception) {
            val message = when (e) {
                is SocketTimeoutException ->
                    "The provider timed out. Try again later."

                is UnknownHostException ->
                    "The provider hostname could not be resolved. Check internet connectivity."

                is SSLException ->
                    "A secure connection to the provider failed."

                is IOException ->
                    "A network error occurred: ${e.message ?: "I/O failure"}"

                else ->
                    "Network request failed: ${e.message ?: e.javaClass.simpleName}"
            }

            throw IllegalStateException(message, e)
        } finally {
            connection.disconnect()
        }
    }

    private fun parsePublicHttpUrl(input: String): URI {
        require(input.isNotBlank()) {
            "Enter a URL or hostname."
        }
        require(input.length <= 2048) {
            "The URL is too long."
        }

        val candidate = if (input.trim().contains("://")) {
            input.trim()
        } else {
            "https://${input.trim()}"
        }

        val uri = try {
            URI(candidate).normalize()
        } catch (_: Exception) {
            throw IllegalArgumentException("The URL is invalid.")
        }

        require(
            uri.scheme.equals("https", true) ||
                uri.scheme.equals("http", true)
        ) {
            "Only HTTP and HTTPS URLs are supported."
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

        return uri
    }

    private fun normalizeHostname(input: String): String {
        val trimmed = input.trim()

        require(trimmed.isNotBlank()) {
            "Enter a domain name."
        }
        require(trimmed.length <= 253) {
            "The domain name is too long."
        }
        require(
            !trimmed.contains("://") &&
                !trimmed.contains("/") &&
                !trimmed.contains("@") &&
                !trimmed.contains(" ")
        ) {
            "Enter a hostname only, without a scheme, path, or spaces."
        }

        val host = trimmed.removeSuffix(".").lowercase(Locale.ROOT)

        require(
            host.contains(".") &&
                host.split(".").all { label ->
                    label.isNotBlank() &&
                        label.length <= 63 &&
                        label.matches(
                            Regex("""[a-z0-9](?:[a-z0-9-]*[a-z0-9])?""")
                        )
                }
        ) {
            "Enter a valid public domain name."
        }

        require(!isLocalOrPrivateHost(host)) {
            "Local and private network hosts are not supported."
        }

        return host
    }

    private fun isIpLiteral(value: String): Boolean {
        val v = value.trim()

        if (v.matches(Regex("""\d{1,3}(\.\d{1,3}){3}"""))) {
            return v.split(".").all {
                it.toIntOrNull() in 0..255
            }
        }

        return v.contains(":") &&
            v.matches(Regex("""[0-9a-fA-F:%.]+"""))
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
                    (a == 192 && b == 168) ||
                    (a == 100 && b in 64..127) ||
                    (a == 192 && b == 0) ||
                    (a == 198 && b in 18..19) ||
                    a >= 224
                ) {
                    return true
                }
            }
        }

        return false
    }

    private fun normalizeNigerianPhone(input: String): String? {
        val clean = input.trim().replace(Regex("""[\s().-]"""), "")

        val local = when {
            clean.startsWith("+234") ->
                "0" + clean.substring(4)

            clean.startsWith("234") ->
                "0" + clean.substring(3)

            else ->
                clean
        }

        return local.takeIf {
            it.matches(Regex("""^0[789][01]\d{8}$"""))
        }
    }

    private fun extractHtmlValue(
        html: String,
        regex: Regex
    ): String =
        regex.find(html)?.groupValues?.getOrNull(1).orEmpty()
            .replace(Regex("""<[^>]+>"""), " ")
            .replace("&amp;", "&")
            .replace("&quot;", "\"")
            .replace("&#39;", "'")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace(Regex("""\s+"""), " ")
            .trim()
            .take(500)

    private fun extractMetaContent(
        html: String,
        name: String
    ): String {
        val options = setOf(
            RegexOption.IGNORE_CASE,
            RegexOption.DOT_MATCHES_ALL
        )

        val escaped = Regex.escape(name)

        val first = Regex(
            """<meta\b[^>]*name\s*=\s*["']$escaped["'][^>]*content\s*=\s*["'](.*?)["'][^>]*>""",
            options
        )

        val second = Regex(
            """<meta\b[^>]*content\s*=\s*["'](.*?)["'][^>]*name\s*=\s*["']$escaped["'][^>]*>""",
            options
        )

        return extractHtmlValue(html, first)
            .ifBlank { extractHtmlValue(html, second) }
    }

    private fun cleanProviderResponse(body: String): String =
        when (val parsed = parseJsonOrText(body)) {
            is JSONObject -> parsed.toString()
            is JSONArray -> parsed.toString()
            else -> body.trim()
        }

    private fun parseJsonOrText(body: String): Any =
        try {
            JSONTokener(body).nextValue()
        } catch (_: Exception) {
            body
        }

    private fun extractErrorMessage(body: String): String {
        if (body.isBlank()) return ""

        return try {
            val json = JSONObject(body)

            listOf("message", "error", "detail", "reason", "status")
                .firstNotNullOfOrNull { key ->
                    json.optString(key).takeIf {
                        it.isNotBlank() && it != "null"
                    }
                }
                .orEmpty()
        } catch (_: Exception) {
            body.trim()
        }
    }

    private fun elapsedMs(startNanos: Long): Long =
        ((System.nanoTime() - startNanos) / 1_000_000L)
            .coerceAtLeast(0)

    private fun safeMessage(e: Exception): String =
        (e.message ?: e.javaClass.simpleName).take(250)

    private data class HttpResult(
        val status: Int,
        val body: String
    )

    private data class ProfileSite(
        val name: String,
        val url: String
    )

    private companion object {
        const val TIMEOUT_MS = 15_000
        const val SHORT_TIMEOUT_MS = 8_000
        const val PROFILE_TIMEOUT_MS = 6_000
        const val MAX_RESPONSE_CHARS = 100_000
        const val MAX_HTML_CHARS = 256 * 1024
        const val USER_AGENT = "DEHOUND-Android/1.1"

        const val EMAIL_API = "https://emailosint-6.onrender.com/scan/"
        const val THREAT_API = "https://nex-guard-api.vercel.app/api/scan"
        const val IP_API = "https://api.ipify.org?format=json"
        const val PHONE_API = "https://bank-check-eight.vercel.app/api/resolve?number="
    }
}
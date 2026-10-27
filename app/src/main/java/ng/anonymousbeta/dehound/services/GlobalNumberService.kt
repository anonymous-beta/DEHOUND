
package ng.anonymousbeta.dehound.services

import com.google.i18n.phonenumbers.NumberParseException
import com.google.i18n.phonenumbers.PhoneNumberUtil
import com.google.i18n.phonenumbers.PhoneNumberUtil.PhoneNumberFormat
import com.google.i18n.phonenumbers.PhoneNumberUtil.PhoneNumberType
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.util.Locale

/**
 * Offline international phone-number analysis for DEHOUND.
 *
 * All parsing and numbering-plan checks happen locally.
 * This service does not identify subscribers, retrieve live locations,
 * contact carrier databases, or query remote phone-number APIs.
 */
object GlobalNumberService {

    data class Result(
        val input: String,
        val internationalFormat: String,
        val nationalFormat: String,
        val e164Format: String,
        val countryCallingCode: String,
        val numberingRegion: String,
        val numberType: String,
        val possible: Boolean,
        val valid: Boolean,
        val explanation: String,
        val publicSearchUrl: String
    ) {
        fun toDisplayText(): String = buildString {
            appendLine("GLOBAL NUMBER SEARCH")
            appendLine("=".repeat(30))
            appendLine()
            appendLine("Input: $input")
            appendLine("International: $internationalFormat")
            appendLine("National: $nationalFormat")
            appendLine("E.164: $e164Format")
            appendLine("Calling code: $countryCallingCode")
            appendLine("Numbering region: $numberingRegion")
            appendLine("Number type: $numberType")
            appendLine()
            appendLine("Possible number: ${if (possible) "Yes" else "No"}")
            appendLine("Valid numbering plan: ${if (valid) "Yes" else "No"}")
            appendLine()
            appendLine("Assessment:")
            appendLine(explanation)
            appendLine()
            appendLine("Public search:")
            append(publicSearchUrl)
            appendLine()
            appendLine()
            appendLine(
                "Privacy note: this report is based on offline numbering-plan " +
                    "metadata. It does not establish ownership, identity, " +
                    "current location, carrier, or account registration."
            )
        }
    }

    private val phoneUtil: PhoneNumberUtil =
        PhoneNumberUtil.getInstance()

    /**
     * Parses a number using the international +country-code format.
     *
     * Example: +14155552671
     *
     * A national-format number without a country context is ambiguous,
     * so callers should supply a number beginning with + and its country code.
     */
    fun analyze(rawInput: String): Result {
        val input = rawInput.trim()

        require(input.isNotEmpty()) {
            "Enter a phone number with its international country code."
        }

        require(input.length <= 40) {
            "The input is too long to be a phone number."
        }

        require(input.startsWith("+")) {
            "Use international format beginning with + and the country code, " +
                "for example +14155552671 or +2348012345678."
        }

        val normalizedInput = input
            .replace(Regex("[\\s().-]"), "")

        require(normalizedInput.matches(Regex("^\\+[0-9]+$"))) {
            "Use only digits, an optional leading +, spaces, parentheses, dots, or hyphens."
        }

        val parsed = try {
            phoneUtil.parse(normalizedInput, null)
        } catch (exception: NumberParseException) {
            throw IllegalArgumentException(
                "Could not parse this number: ${exception.message ?: "invalid number format"}"
            )
        }

        val regionCode = phoneUtil.getRegionCodeForNumber(parsed)
            ?: phoneUtil.getRegionCodeForCountryCode(parsed.countryCode)
            ?: "Unknown"

        val regionName = regionDisplayName(regionCode)

        val possible = phoneUtil.isPossibleNumber(parsed)
        val valid = phoneUtil.isValidNumber(parsed)

        val numberType = describeNumberType(
            phoneUtil.getNumberType(parsed)
        )

        val international = phoneUtil.format(
            parsed,
            PhoneNumberFormat.INTERNATIONAL
        )

        val national = phoneUtil.format(
            parsed,
            PhoneNumberFormat.NATIONAL
        )

        val e164 = phoneUtil.format(
            parsed,
            PhoneNumberFormat.E164
        )

        val explanation = when {
            valid ->
                "The number matches the library's known numbering-plan " +
                    "rules for the identified region. This does not confirm " +
                    "that the number is assigned, active, reachable, or owned " +
                    "by a particular person."

            possible ->
                "The number has a plausible length and structure, but it " +
                    "does not match the library's complete validity rules. " +
                    "It may be unassigned, outdated, or outside known patterns."

            else ->
                "The number does not match the expected length or structure " +
                    "for the identified numbering plan. Check the country code " +
                    "and digits before relying on this result."
        }

        return Result(
            input = input,
            internationalFormat = international,
            nationalFormat = national,
            e164Format = e164,
            countryCallingCode = "+${parsed.countryCode}",
            numberingRegion = regionName,
            numberType = numberType,
            possible = possible,
            valid = valid,
            explanation = explanation,
            publicSearchUrl = buildPublicSearchUrl(e164)
        )
    }

    private fun regionDisplayName(regionCode: String): String {
        if (regionCode == "001") {
            return "Non-geographic numbering plan"
        }

        if (regionCode == "Unknown") {
            return "Unknown"
        }

        val displayName = Locale.Builder()
            .setRegion(regionCode)
            .build()
            .getDisplayCountry(Locale.ENGLISH)

        return if (displayName.isBlank()) regionCode else "$displayName ($regionCode)"
    }

    private fun describeNumberType(type: PhoneNumberType): String {
        return when (type) {
            PhoneNumberType.FIXED_LINE -> "Fixed line"
            PhoneNumberType.MOBILE -> "Mobile"
            PhoneNumberType.FIXED_LINE_OR_MOBILE -> "Fixed line or mobile"
            PhoneNumberType.TOLL_FREE -> "Toll-free"
            PhoneNumberType.PREMIUM_RATE -> "Premium rate"
            PhoneNumberType.SHARED_COST -> "Shared cost"
            PhoneNumberType.VOIP -> "VoIP"
            PhoneNumberType.PERSONAL_NUMBER -> "Personal number"
            PhoneNumberType.PAGER -> "Pager"
            PhoneNumberType.UAN -> "Universal access number"
            PhoneNumberType.VOICEMAIL -> "Voicemail"
            PhoneNumberType.UNKNOWN -> "Unknown"
        }
    }

    private fun buildPublicSearchUrl(number: String): String {
        val query = URLEncoder.encode(
            "\"$number\"",
            StandardCharsets.UTF_8.name()
        )

        return "https://www.google.com/search?q=$query"
    }
}

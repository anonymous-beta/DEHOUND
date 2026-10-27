package ng.anonymousbeta.dehound

import android.Manifest
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch
import ng.anonymousbeta.dehound.services.ModuleService
import ng.anonymousbeta.dehound.updates.ReleaseInfo
import ng.anonymousbeta.dehound.updates.UpdateScheduler
import ng.anonymousbeta.dehound.updates.UpdateService
import org.json.JSONArray
import org.json.JSONObject
import org.json.JSONTokener

private val Background = Color(0xFF0D100E)
private val Panel = Color(0xFF161B17)
private val PanelRaised = Color(0xFF202720)
private val Accent = Color(0xFFB8E85A)
private val TextPrimary = Color(0xFFF0F2EC)
private val TextSecondary = Color(0xFFA0AA9F)
private val BorderColor = Color(0xFF303A31)
private val Danger = Color(0xFFFF8585)
private val Success = Color(0xFF9DDC83)

private val DehoundColors = darkColorScheme(
    primary = Accent,
    onPrimary = Background,
    secondary = Color(0xFF91B94A),
    background = Background,
    onBackground = TextPrimary,
    surface = Panel,
    onSurface = TextPrimary,
    error = Danger
)

class MainActivity : ComponentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        setContent {
            MaterialTheme(colorScheme = DehoundColors) {
                val notificationPermissionLauncher =
                    rememberLauncherForActivityResult(
                        contract = ActivityResultContracts.RequestPermission()
                    ) { granted ->
                        if (granted) {
                            UpdateScheduler.schedule(applicationContext)
                        }
                    }

                LaunchedEffect(Unit) {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        notificationPermissionLauncher.launch(
                            Manifest.permission.POST_NOTIFICATIONS
                        )
                    } else {
                        UpdateScheduler.schedule(applicationContext)
                    }
                }

                DEHOUNDApp(
                    onOpenResearch = { query ->
                        openBrowser(
                            "https://www.google.com/search?q=${Uri.encode(query)}"
                        )
                    },
                    onOpenWebsite = { url ->
                        openBrowser(url)
                    }
                )
            }
        }
    }

    private fun openBrowser(url: String) {
        try {
            val uri = Uri.parse(url)
            if (uri.scheme == "https" || uri.scheme == "http") {
                startActivity(Intent(Intent.ACTION_VIEW, uri))
            }
        } catch (_: Exception) {
            // Avoid crashing if no browser is available or the URL is invalid.
        }
    }
}

private data class ToolDefinition(
    val id: String,
    val title: String,
    val category: String,
    val description: String,
    val inputLabel: String,
    val placeholder: String,
    val icon: String,
    val requiresInput: Boolean = true
)

private val tools = listOf(
    ToolDefinition(
        id = "email",
        title = "Email Intelligence",
        category = "IDENTITY",
        description = "Check an email address using the configured intelligence provider.",
        inputLabel = "Email address",
        placeholder = "name@example.com",
        icon = "@"
    ),
    ToolDefinition(
        id = "phone",
        title = "Nigerian Number Lookup",
        category = "IDENTITY",
        description = "Submit a Nigerian mobile number to the configured lookup provider.",
        inputLabel = "Nigerian phone number",
        placeholder = "08012345678",
        icon = "TEL"
    ),
    ToolDefinition(
        id = "global_number",
        title = "Global Number Search",
        category = "INTERNATIONAL IDENTITY",
        description = "Inspect international phone-number formatting and numbering-plan metadata. This does not reveal private subscriber identity or location.",
        inputLabel = "International phone number",
        placeholder = "+2348012345678",
        icon = "INTL"
    ),
    ToolDefinition(
        id = "threat",
        title = "Threat Scanner",
        category = "THREAT INTELLIGENCE",
        description = "Check a domain, URL, IP address or supported indicator.",
        inputLabel = "Indicator",
        placeholder = "https://example.com",
        icon = "!"
    ),
    ToolDefinition(
        id = "ip",
        title = "Public IP Address",
        category = "NETWORK",
        description = "Retrieve the public IP address observed by the configured provider.",
        inputLabel = "",
        placeholder = "",
        icon = "IP",
        requiresInput = false
    ),
    ToolDefinition(
        id = "username",
        title = "Username Research",
        category = "IDENTITY",
        description = "Find candidate public profiles for manual verification.",
        inputLabel = "Username",
        placeholder = "anonymous_beta",
        icon = "ID"
    ),
    ToolDefinition(
        id = "page",
        title = "Page Inspector",
        category = "WEB INTELLIGENCE",
        description = "Inspect basic metadata from a public website.",
        inputLabel = "Website URL",
        placeholder = "https://example.com",
        icon = "WEB"
    ),
    ToolDefinition(
        id = "research",
        title = "Web Research",
        category = "RESEARCH",
        description = "Search public sources in your browser.",
        inputLabel = "Search query",
        placeholder = "Search public information...",
        icon = "Q"
    ),
    ToolDefinition(
        id = "ping",
        title = "Network Reachability",
        category = "NETWORK",
        description = "Check supported DNS/HTTP reachability and response timing. This is not necessarily an ICMP ping.",
        inputLabel = "Host or website",
        placeholder = "example.com",
        icon = "NET"
    ),
    ToolDefinition(
        id = "phishing",
        title = "Phishing & URL Risk",
        category = "THREAT INTELLIGENCE",
        description = "Review URL characteristics for common phishing warning signs.",
        inputLabel = "URL to analyze",
        placeholder = "https://example.com/login",
        icon = "URL"
    ),
    ToolDefinition(
        id = "dns",
        title = "Domain & DNS Intelligence",
        category = "WEB INTELLIGENCE",
        description = "Query supported public DNS records for a domain.",
        inputLabel = "Domain name",
        placeholder = "example.com",
        icon = "DNS"
    ),
    ToolDefinition(
        id = "tls",
        title = "TLS & Security Headers",
        category = "WEB INTELLIGENCE",
        description = "Inspect HTTPS connectivity and supported response security headers.",
        inputLabel = "HTTPS website",
        placeholder = "https://example.com",
        icon = "TLS"
    ),
    ToolDefinition(
        id = "reputation",
        title = "IP Intelligence",
        category = "THREAT INTELLIGENCE",
        description = "Retrieve supported IP metadata. Metadata is not the same as a threat-reputation verdict.",
        inputLabel = "Public IP address",
        placeholder = "8.8.8.8",
        icon = "REP"
    )
)

@Composable
private fun DEHOUNDApp(
    onOpenResearch: (String) -> Unit,
    onOpenWebsite: (String) -> Unit
) {
    var selectedTool by remember { mutableStateOf<ToolDefinition?>(null) }
    var input by remember { mutableStateOf("") }
    var result by remember { mutableStateOf("") }
    var error by remember { mutableStateOf("") }
    var loading by remember { mutableStateOf(false) }

    var releaseInfo by remember { mutableStateOf<ReleaseInfo?>(null) }
    var updateMessage by remember {
        mutableStateOf("Release status has not been checked yet.")
    }
    var updateLoading by remember { mutableStateOf(false) }

    val scope = rememberCoroutineScope()

    fun checkForUpdates() {
        if (updateLoading) return

        updateLoading = true
        updateMessage = "Connecting to GitHub releases…"

        scope.launch {
            try {
                val latest = UpdateService().checkLatestRelease()
                releaseInfo = latest

                updateMessage = if (latest.updateAvailable) {
                    "Version ${latest.version} is available."
                } else {
                    "No newer release was found. You may be using the latest version."
                }
            } catch (exception: CancellationException) {
                throw exception
            } catch (exception: Exception) {
                updateMessage = friendlyUpdateError(exception)
            } finally {
                updateLoading = false
            }
        }
    }

    Scaffold(
        contentWindowInsets = WindowInsets(0.dp),
        containerColor = Background
    ) { padding ->
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .background(Background)
                .padding(padding)
                .padding(horizontal = 18.dp),
            verticalArrangement = Arrangement.spacedBy(15.dp)
        ) {
            item {
                Spacer(Modifier.height(12.dp))
                Header()
            }

            item {
                HeroCard(
                    releaseInfo = releaseInfo,
                    updateMessage = updateMessage,
                    updateLoading = updateLoading,
                    onCheckUpdates = { checkForUpdates() },
                    onOpenWebsite = onOpenWebsite
                )
            }

            item {
                SectionHeading(
                    title = "TOOLS",
                    subtitle = "${tools.size.toString().padStart(2, '0')} modules for public-source research and indicator checks"
                )
            }

            items(tools.size) { index ->
                val tool = tools[index]

                ToolCard(
                    tool = tool,
                    selected = selectedTool?.id == tool.id,
                    onClick = {
                        selectedTool = if (selectedTool?.id == tool.id) {
                            null
                        } else {
                            tool
                        }

                        input = ""
                        result = ""
                        error = ""
                    }
                )
            }

            if (selectedTool != null) {
                item(key = "tool-runner-${selectedTool!!.id}") {
                    val activeTool = selectedTool!!

                    ToolRunnerCard(
                        tool = activeTool,
                        input = input,
                        onInputChange = {
                            input = it
                            error = ""
                            result = ""
                        },
                        loading = loading,
                        result = result,
                        error = error,
                        onRun = {
                            val tool = selectedTool ?: return@ToolRunnerCard

                            if (loading) return@ToolRunnerCard

                            if (tool.requiresInput && input.isBlank()) {
                                error = "Enter a value before running this check."
                                result = ""
                                return@ToolRunnerCard
                            }

                            if (tool.id == "research") {
                                if (input.isBlank()) {
                                    error = "Enter a search query first."
                                } else {
                                    error = ""
                                    onOpenResearch(input.trim())
                                }
                            } else {
                                loading = true
                                result = ""
                                error = ""

                                val submittedInput = input.trim()

                                scope.launch {
                                    try {
                                        result = ModuleService().run(
                                            module = tool.id,
                                            input = submittedInput
                                        )
                                    } catch (exception: CancellationException) {
                                        throw exception
                                    } catch (exception: Exception) {
                                        error = friendlyRequestError(exception)
                                    } finally {
                                        loading = false
                                    }
                                }
                            }
                        }
                    )
                }
            }

            item {
                AboutCard()
            }

            item {
                Text(
                    text = "DEHOUND  /  COMMUNITY EDITION",
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = 2.dp, bottom = 20.dp),
                    color = TextSecondary,
                    fontSize = 10.sp,
                    letterSpacing = 1.2.sp
                )
            }
        }
    }
}

private fun friendlyRequestError(exception: Exception): String {
    val message = exception.message.orEmpty()

    return when {
        message.contains("UnknownHostException", ignoreCase = true) ->
            "The provider could not be reached. Check your internet connection and try again."

        message.contains("SocketTimeoutException", ignoreCase = true) ||
            message.contains("timed out", ignoreCase = true) ->
            "The provider took too long to respond. Try again shortly."

        message.contains("SSL", ignoreCase = true) ||
            message.contains("certificate", ignoreCase = true) ->
            "A secure connection to the provider could not be established."

        message.contains("HTTP 404", ignoreCase = true) ->
            "The requested resource was not found by the provider."

        message.contains("HTTP 429", ignoreCase = true) ->
            "The provider rate-limited this request. Wait before trying again."

        message.contains("HTTP 5", ignoreCase = true) ->
            "The provider is temporarily unavailable. Try again later."

        message.isBlank() ->
            "The request could not be completed. Please try again."

        else -> message.take(700)
    }
}

private fun friendlyUpdateError(exception: Exception): String {
    val message = exception.message.orEmpty()

    return when {
        message.contains("UnknownHostException", true) ->
            "GitHub could not be reached. Check your connection."

        message.contains("timed out", true) ||
            message.contains("SocketTimeoutException", true) ->
            "GitHub did not respond in time. Please try again."

        message.contains("HTTP 404", true) ->
            "GitHub has no published latest release. Check the Releases page."

        message.contains("HTTP 403", true) ->
            "GitHub temporarily limited this request. Wait a moment and try again."

        message.contains("HTTP 5", true) ->
            "GitHub is temporarily unavailable. Try again later."

        else ->
            "Update check failed. ${message.take(180)}"
    }
}

@Composable
private fun Header() {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 5.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Image(
            painter = painterResource(id = R.drawable.dehound_logo),
            contentDescription = "DEHOUND logo",
            modifier = Modifier
                .size(34.dp)
                .clip(RoundedCornerShape(9.dp))
        )

        Spacer(Modifier.width(10.dp))

        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = "DEHOUND",
                color = TextPrimary,
                fontSize = 18.sp,
                fontWeight = FontWeight.Bold,
                letterSpacing = 1.6.sp
            )

            Text(
                text = "PUBLIC INTELLIGENCE",
                color = TextSecondary,
                fontSize = 9.sp,
                letterSpacing = 1.15.sp
            )
        }

        Row(
            modifier = Modifier
                .background(PanelRaised, CircleShape)
                .border(1.dp, BorderColor, CircleShape)
                .padding(horizontal = 10.dp, vertical = 7.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(
                Modifier
                    .size(6.dp)
                    .background(Success, CircleShape)
            )

            Spacer(Modifier.width(6.dp))

            Text(
                "READY",
                color = TextPrimary,
                fontSize = 9.sp,
                fontWeight = FontWeight.Medium
            )
        }
    }
}

@Composable
private fun HeroCard(
    releaseInfo: ReleaseInfo?,
    updateMessage: String,
    updateLoading: Boolean,
    onCheckUpdates: () -> Unit,
    onOpenWebsite: (String) -> Unit
) {
    Card(
        colors = CardDefaults.cardColors(containerColor = Panel),
        shape = RoundedCornerShape(19.dp),
        border = BorderStroke(1.dp, BorderColor)
    ) {
        Column(
            modifier = Modifier.padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(11.dp)
        ) {
            Text(
                "FIELD NOTES  /  OSINT",
                color = Accent,
                fontSize = 10.sp,
                fontWeight = FontWeight.SemiBold,
                letterSpacing = 1.4.sp
            )

            Text(
                "Find the signal.\nVerify the source.",
                color = TextPrimary,
                fontSize = 26.sp,
                lineHeight = 32.sp,
                fontWeight = FontWeight.SemiBold
            )

            Text(
                "A focused toolkit for public information research and basic indicator checks.",
                color = TextSecondary,
                fontSize = 13.sp,
                lineHeight = 19.sp
            )

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                StatTile(
                    Modifier.weight(1f),
                    tools.size.toString().padStart(2, '0'),
                    "TOOLS"
                )
                StatTile(Modifier.weight(1f), "OSINT", "FOCUS")
                StatTile(Modifier.weight(1f), "LIVE", "LOOKUPS")
            }

            Spacer(Modifier.height(2.dp))

            Box(
                Modifier
                    .fillMaxWidth()
                    .height(1.dp)
                    .background(BorderColor)
            )

            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        if (releaseInfo?.updateAvailable == true) {
                            "UPDATE AVAILABLE"
                        } else {
                            "SOFTWARE UPDATES"
                        },
                        color = if (releaseInfo?.updateAvailable == true) Accent else TextPrimary,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.SemiBold
                    )

                    Text(
                        "Check published releases",
                        color = TextSecondary,
                        fontSize = 10.sp
                    )
                }

                Button(
                    onClick = onCheckUpdates,
                    enabled = !updateLoading,
                    shape = RoundedCornerShape(10.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = Accent,
                        contentColor = Background
                    )
                ) {
                    if (updateLoading) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(16.dp),
                            strokeWidth = 2.dp,
                            color = Background
                        )
                    } else {
                        Text("CHECK", fontWeight = FontWeight.Bold)
                    }
                }
            }

            Text(
                text = updateMessage,
                color = if (updateMessage.startsWith("Update check failed")) {
                    Danger
                } else {
                    TextSecondary
                },
                fontSize = 11.sp,
                lineHeight = 16.sp
            )

            if (releaseInfo?.updateAvailable == true) {
                Text(
                    text = "${releaseInfo.releaseName}  ·  ${releaseInfo.version}",
                    color = Accent,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.Medium
                )

                TextButton(
                    onClick = {
                        val destination = releaseInfo.apkUrl ?: releaseInfo.releaseUrl
                        onOpenWebsite(destination)
                    }
                ) {
                    Text(
                        if (releaseInfo.apkUrl != null) {
                            "OPEN APK DOWNLOAD ↗"
                        } else {
                            "VIEW RELEASE NOTES ↗"
                        },
                        color = Accent
                    )
                }
            }
        }
    }
}

@Composable
private fun StatTile(
    modifier: Modifier,
    value: String,
    label: String
) {
    Column(
        modifier = modifier
            .background(PanelRaised, RoundedCornerShape(11.dp))
            .border(1.dp, BorderColor, RoundedCornerShape(11.dp))
            .padding(horizontal = 11.dp, vertical = 10.dp)
    ) {
        Text(
            value,
            color = Accent,
            fontSize = 16.sp,
            fontWeight = FontWeight.Bold
        )

        Spacer(Modifier.height(4.dp))

        Text(
            label,
            color = TextSecondary,
            fontSize = 9.sp,
            letterSpacing = 0.7.sp
        )
    }
}

@Composable
private fun SectionHeading(
    title: String,
    subtitle: String
) {
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text(
            title,
            color = TextPrimary,
            fontSize = 12.sp,
            fontWeight = FontWeight.Bold,
            letterSpacing = 1.25.sp
        )

        Text(
            subtitle,
            color = TextSecondary,
            fontSize = 12.sp
        )
    }
}

@Composable
private fun ToolCard(
    tool: ToolDefinition,
    selected: Boolean,
    onClick: () -> Unit
) {
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick),
        colors = CardDefaults.cardColors(
            containerColor = if (selected) PanelRaised else Panel
        ),
        shape = RoundedCornerShape(15.dp),
        border = BorderStroke(
            1.dp,
            if (selected) Accent else BorderColor
        )
    ) {
        Row(
            modifier = Modifier.padding(14.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(
                modifier = Modifier
                    .size(40.dp)
                    .background(
                        if (selected) Accent else PanelRaised,
                        RoundedCornerShape(11.dp)
                    ),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    tool.icon,
                    color = if (selected) Background else Accent,
                    fontSize = if (tool.icon.length > 2) 9.sp else 15.sp,
                    fontWeight = FontWeight.Bold
                )
            }

            Spacer(Modifier.width(12.dp))

            Column(modifier = Modifier.weight(1f)) {
                Text(
                    tool.category,
                    color = Accent,
                    fontSize = 9.sp,
                    fontWeight = FontWeight.Medium,
                    letterSpacing = 0.8.sp
                )

                Spacer(Modifier.height(3.dp))

                Text(
                    tool.title,
                    color = TextPrimary,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.SemiBold
                )

                Spacer(Modifier.height(3.dp))

                Text(
                    tool.description,
                    color = TextSecondary,
                    fontSize = 11.sp,
                    lineHeight = 16.sp
                )
            }

            Spacer(Modifier.width(7.dp))

            Text(
                if (selected) "−" else "+",
                color = Accent,
                fontSize = 21.sp
            )
        }
    }
}

@Composable
private fun ToolRunnerCard(
    tool: ToolDefinition,
    input: String,
    onInputChange: (String) -> Unit,
    loading: Boolean,
    result: String,
    error: String,
    onRun: () -> Unit
) {
    Card(
        colors = CardDefaults.cardColors(containerColor = Panel),
        shape = RoundedCornerShape(17.dp),
        border = BorderStroke(1.dp, Accent)
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Text(
                tool.title.uppercase(),
                color = Accent,
                fontSize = 11.sp,
                fontWeight = FontWeight.Bold,
                letterSpacing = 1.1.sp
            )

            if (tool.requiresInput) {
                OutlinedTextField(
                    value = input,
                    onValueChange = onInputChange,
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text(tool.inputLabel) },
                    placeholder = { Text(tool.placeholder) },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(
                        keyboardType = when (tool.id) {
                            "email" -> KeyboardType.Email
                            "phone", "global_number" -> KeyboardType.Phone
                            "username", "dns", "ping", "reputation" -> KeyboardType.Ascii
                            else -> KeyboardType.Uri
                        }
                    )
                )

                if (tool.id == "global_number") {
                    Text(
                        "Use the international format with a country calling code, such as +2348012345678. Numbering metadata cannot confirm who owns a number.",
                        color = TextSecondary,
                        fontSize = 11.sp,
                        lineHeight = 16.sp
                    )
                }
            } else {
                Text(
                    "No input is required. The service will return the public IP address it sees for this connection.",
                    color = TextSecondary,
                    fontSize = 12.sp,
                    lineHeight = 18.sp
                )
            }

            Button(
                onClick = onRun,
                enabled = !loading && (!tool.requiresInput || input.isNotBlank()),
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(11.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = Accent,
                    contentColor = Background,
                    disabledContainerColor = PanelRaised,
                    disabledContentColor = TextSecondary
                )
            ) {
                if (loading) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(17.dp),
                        strokeWidth = 2.dp,
                        color = Background
                    )
                    Spacer(Modifier.width(8.dp))
                    Text("CONTACTING PROVIDER…")
                } else {
                    Text("RUN CHECK", fontWeight = FontWeight.Bold)
                }
            }

            if (error.isNotBlank()) {
                ReportPanel(
                    title = "REQUEST FAILED",
                    content = error,
                    titleColor = Danger
                )
            }

            if (result.isNotBlank()) {
                IntelligenceResult(result = result)
            }
        }
    }
}

@Composable
private fun IntelligenceResult(result: String) {
    val parsed = remember(result) {
        try {
            when (val value = JSONTokener(result).nextValue()) {
                is JSONObject, is JSONArray -> value
                else -> null
            }
        } catch (_: Exception) {
            null
        }
    }

    Column(verticalArrangement = Arrangement.spacedBy(9.dp)) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    "INTELLIGENCE REPORT",
                    color = Accent,
                    fontSize = 11.sp,
                    fontWeight = FontWeight.Bold,
                    letterSpacing = 1.1.sp
                )

                Text(
                    "Response received — verify findings",
                    color = TextSecondary,
                    fontSize = 10.sp
                )
            }

            Box(
                modifier = Modifier
                    .background(
                        Success.copy(alpha = 0.12f),
                        RoundedCornerShape(7.dp)
                    )
                    .padding(horizontal = 8.dp, vertical = 5.dp)
            ) {
                Text(
                    "RECEIVED",
                    color = Success,
                    fontSize = 9.sp,
                    fontWeight = FontWeight.Bold
                )
            }
        }

        when (parsed) {
            is JSONObject -> JsonObjectReport(parsed)
            is JSONArray -> JsonArrayReport(parsed)
            else -> ReportPanel(
                title = "RESULT",
                content = result,
                titleColor = Accent
            )
        }

        Text(
            "Provider results may be incomplete. Verify findings independently.",
            color = TextSecondary,
            fontSize = 10.sp,
            lineHeight = 15.sp
        )
    }
}

@Composable
private fun JsonObjectReport(
    json: JSONObject,
    depth: Int = 0
) {
    val keys = remember(json.toString()) {
        val result = mutableListOf<String>()
        val iterator = json.keys()

        while (iterator.hasNext()) {
            result.add(iterator.next())
        }

        result
    }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .background(Background, RoundedCornerShape(12.dp))
            .border(1.dp, BorderColor, RoundedCornerShape(12.dp))
            .padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(9.dp)
    ) {
        keys.forEach { key ->
            val value = json.opt(key)

            when (value) {
                JSONObject.NULL -> KeyValueRow(
                    label = readableLabel(key),
                    value = "Not provided"
                )

                is JSONObject -> {
                    Text(
                        readableLabel(key),
                        color = Accent,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                    JsonObjectReport(value, depth + 1)
                }

                is JSONArray -> {
                    Text(
                        readableLabel(key),
                        color = Accent,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                    JsonArrayReport(value, depth + 1)
                }

                else -> KeyValueRow(
                    label = readableLabel(key),
                    value = formatJsonValue(value)
                )
            }
        }
    }
}

@Composable
private fun JsonArrayReport(
    array: JSONArray,
    depth: Int = 0
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .background(Background, RoundedCornerShape(12.dp))
            .border(1.dp, BorderColor, RoundedCornerShape(12.dp))
            .padding(10.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        if (array.length() == 0) {
            Text(
                "No entries returned.",
                color = TextSecondary,
                fontSize = 12.sp
            )
        }

        for (index in 0 until array.length()) {
            val value = array.opt(index)

            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(
                    "ITEM ${(index + 1).toString().padStart(2, '0')}",
                    color = Accent,
                    fontSize = 9.sp,
                    fontWeight = FontWeight.Bold
                )

                when (value) {
                    is JSONObject -> JsonObjectReport(value, depth + 1)
                    is JSONArray -> JsonArrayReport(value, depth + 1)

                    JSONObject.NULL -> Text(
                        "Not provided",
                        color = TextSecondary,
                        fontSize = 12.sp
                    )

                    else -> Text(
                        formatJsonValue(value),
                        color = TextPrimary,
                        fontSize = 12.sp,
                        lineHeight = 18.sp
                    )
                }
            }
        }
    }
}

@Composable
private fun KeyValueRow(
    label: String,
    value: String
) {
    Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
        Text(
            label,
            color = TextSecondary,
            fontSize = 10.sp,
            fontWeight = FontWeight.Medium
        )

        Text(
            value,
            color = TextPrimary,
            fontSize = 13.sp,
            lineHeight = 19.sp
        )
    }
}

private fun readableLabel(key: String): String {
    val spaced = key
        .replace(Regex("([a-z0-9])([A-Z])"), "$1 $2")
        .replace('_', ' ')
        .replace('-', ' ')
        .trim()

    return spaced
        .split(Regex("\\s+"))
        .filter { it.isNotBlank() }
        .joinToString(" ") { word ->
            when {
                word.equals("ip", true) -> "IP"
                word.equals("url", true) -> "URL"
                word.equals("dns", true) -> "DNS"
                word.equals("tls", true) -> "TLS"
                word.equals("https", true) -> "HTTPS"
                word.equals("http", true) -> "HTTP"
                word.equals("email", true) -> "Email"
                word.equals("api", true) -> "API"
                word.equals("id", true) -> "ID"
                else -> word.replaceFirstChar { it.uppercase() }
            }
        }
}

private fun formatJsonValue(value: Any?): String {
    return when (value) {
        null, JSONObject.NULL -> "Not provided"
        is Boolean -> if (value) "Yes" else "No"
        is String -> value.ifBlank { "Not provided" }
        else -> value.toString()
    }
}

@Composable
private fun ReportPanel(
    title: String,
    content: String,
    titleColor: Color
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .background(Background, RoundedCornerShape(12.dp))
            .border(1.dp, BorderColor, RoundedCornerShape(12.dp))
            .padding(13.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        Text(
            title,
            color = titleColor,
            fontSize = 10.sp,
            fontWeight = FontWeight.Bold,
            letterSpacing = 1.1.sp
        )

        Text(
            content,
            color = TextPrimary,
            fontSize = 12.sp,
            lineHeight = 19.sp
        )
    }
}

@Composable
private fun AboutCard() {
    Card(
        colors = CardDefaults.cardColors(containerColor = Panel),
        shape = RoundedCornerShape(16.dp),
        border = BorderStroke(1.dp, BorderColor)
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Text(
                text = "ABOUT DEHOUND",
                color = Accent,
                fontWeight = FontWeight.Bold,
                fontSize = 10.sp,
                letterSpacing = 1.4.sp
            )

            Row(verticalAlignment = Alignment.CenterVertically) {
                Image(
                    painter = painterResource(id = R.drawable.dehound_logo),
                    contentDescription = "DEHOUND logo",
                    modifier = Modifier
                        .size(46.dp)
                        .clip(RoundedCornerShape(12.dp))
                )

                Spacer(Modifier.width(12.dp))

                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(
                        text = "DEHOUND Intelligence Toolkit",
                        color = TextPrimary,
                        fontSize = 14.sp,
                        fontWeight = FontWeight.SemiBold
                    )

                    Text(
                        text = "Community Edition",
                        color = Accent,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.Medium
                    )

                    Text(
                        text = "Built by Anonymous-beta (Chinedu)",
                        color = TextSecondary,
                        fontSize = 11.sp
                    )
                }
            }

            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(1.dp)
                    .background(BorderColor)
            )

            Text(
                text = "PUBLIC-SOURCE INTELLIGENCE",
                color = Accent,
                fontSize = 10.sp,
                fontWeight = FontWeight.Bold,
                letterSpacing = 1.1.sp
            )

            Text(
                text = "DEHOUND brings public-information research and basic indicator checks together in one focused workspace.",
                color = TextPrimary,
                fontSize = 12.sp,
                lineHeight = 19.sp
            )

            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(PanelRaised, RoundedCornerShape(11.dp))
                    .border(1.dp, BorderColor, RoundedCornerShape(11.dp))
                    .padding(12.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                Text(
                    text = "RESPONSIBLE USE",
                    color = Accent,
                    fontSize = 10.sp,
                    fontWeight = FontWeight.Bold,
                    letterSpacing = 1.sp
                )

                Text(
                    text = "Use this toolkit for lawful research and authorized investigations. Third-party results may be incomplete or inaccurate; independently verify important findings.",
                    color = TextSecondary,
                    fontSize = 11.sp,
                    lineHeight = 17.sp
                )
            }

            Text(
                text = "Privacy-conscious by design. Only submit information you are authorized to investigate, and review the relevant provider's privacy practices.",
                color = TextSecondary,
                fontSize = 10.sp,
                lineHeight = 16.sp
            )
        }
    }
}
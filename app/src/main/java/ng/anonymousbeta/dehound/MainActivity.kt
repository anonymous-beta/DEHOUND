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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.launch
import ng.anonymousbeta.dehound.services.ModuleService
import ng.anonymousbeta.dehound.updates.ReleaseInfo
import ng.anonymousbeta.dehound.updates.UpdateScheduler
import ng.anonymousbeta.dehound.updates.UpdateService

private val Background = Color(0xFF0B0D0C)
private val Panel = Color(0xFF151916)
private val PanelRaised = Color(0xFF1D241F)
private val Accent = Color(0xFFB7F34A)
private val TextPrimary = Color(0xFFF1F4EE)
private val TextSecondary = Color(0xFF9BA69B)
private val BorderColor = Color(0xFF303A31)
private val Danger = Color(0xFFFF7777)

private val DehoundColors = darkColorScheme(
    primary = Accent,
    onPrimary = Background,
    secondary = Color(0xFF87B92C),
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
                            UpdateScheduler.checkNow(applicationContext)
                        }
                    }

                LaunchedEffect(Unit) {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        notificationPermissionLauncher.launch(
                            Manifest.permission.POST_NOTIFICATIONS
                        )
                    } else {
                        UpdateScheduler.schedule(applicationContext)
                        UpdateScheduler.checkNow(applicationContext)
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
                    },
                    onCheckUpdates = {
                        UpdateScheduler.checkNow(applicationContext)
                    }
                )
            }
        }
    }

    private fun openBrowser(url: String) {
        try {
            val intent = Intent(Intent.ACTION_VIEW, Uri.parse(url))
            startActivity(intent)
        } catch (_: Exception) {
            // Keep the app alive if no browser can handle the URL.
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
    val icon: String
)

private val tools = listOf(
    ToolDefinition(
        id = "email",
        title = "Email OSINT",
        category = "IDENTITY",
        description = "Check an email address using the configured email intelligence service.",
        inputLabel = "Email address",
        placeholder = "name@example.com",
        icon = "@"
    ),
    ToolDefinition(
        id = "phone",
        title = "Nigerian Number",
        category = "IDENTITY",
        description = "Submit a Nigerian mobile number to the configured lookup service.",
        inputLabel = "Phone number",
        placeholder = "08012345678 or 2348012345678",
        icon = "TEL"
    ),
    ToolDefinition(
        id = "threat",
        title = "Threat Scanner",
        category = "THREAT INTELLIGENCE",
        description = "Submit a URL, domain, IP address, or other indicator to the configured threat API.",
        inputLabel = "Indicator",
        placeholder = "https://example.com",
        icon = "!"
    ),
    ToolDefinition(
        id = "ip",
        title = "Public IP",
        category = "NETWORK",
        description = "Retrieve the public IP address visible to the configured IP service.",
        inputLabel = "No input required",
        placeholder = "",
        icon = "IP"
    ),
    ToolDefinition(
        id = "username",
        title = "Username Search",
        category = "IDENTITY",
        description = "Check public profile URLs across selected platforms. A reachable profile is not proof of identity.",
        inputLabel = "Username",
        placeholder = "anonymous_beta",
        icon = "ID"
    ),
    ToolDefinition(
        id = "page",
        title = "Page Inspector",
        category = "WEB INTELLIGENCE",
        description = "Inspect basic metadata from a public HTTPS page.",
        inputLabel = "HTTPS page URL",
        placeholder = "https://example.com",
        icon = "WEB"
    ),
    ToolDefinition(
        id = "research",
        title = "Web Research",
        category = "RESEARCH",
        description = "Open a browser search for public information related to your investigation.",
        inputLabel = "Search query",
        placeholder = "Search public sources...",
        icon = "Q"
    )
)

@Composable
private fun DEHOUNDApp(
    onOpenResearch: (String) -> Unit,
    onOpenWebsite: (String) -> Unit,
    onCheckUpdates: () -> Unit
) {
    var selectedTool by remember { mutableStateOf<ToolDefinition?>(null) }
    var input by remember { mutableStateOf("") }
    var result by remember { mutableStateOf("") }
    var error by remember { mutableStateOf("") }
    var loading by remember { mutableStateOf(false) }
    var releaseInfo by remember { mutableStateOf<ReleaseInfo?>(null) }
    var updateMessage by remember { mutableStateOf("Automatic release checks are enabled when notifications are allowed.") }
    var updateLoading by remember { mutableStateOf(false) }

    val scope = rememberCoroutineScope()

    LaunchedEffect(Unit) {
        try {
            releaseInfo = UpdateService().checkLatestRelease()
        } catch (_: Exception) {
            // A failed update check must never prevent the dashboard from opening.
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
            verticalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            item {
                Spacer(Modifier.height(14.dp))
                Header()
            }

            item {
                HeroCard(
                    updateAvailable = releaseInfo?.updateAvailable == true,
                    onCheckUpdates = {
                        if (!updateLoading) {
                            updateLoading = true
                            updateMessage = "Checking GitHub releases…"

                            scope.launch {
                                try {
                                    val latest = UpdateService().checkLatestRelease()
                                    releaseInfo = latest
                                    updateMessage = if (latest.updateAvailable) {
                                        "Update ${latest.version} is available."
                                    } else {
                                        "You're using the latest published release, or no newer release is available."
                                    }
                                    onCheckUpdates()
                                } catch (e: Exception) {
                                    updateMessage = "Update check failed: ${e.message ?: "network error"}"
                                } finally {
                                    updateLoading = false
                                }
                            }
                        }
                    },
                    updateLoading = updateLoading,
                    updateMessage = updateMessage,
                    releaseInfo = releaseInfo,
                    onOpenWebsite = onOpenWebsite
                )
            }

            item {
                SectionHeading(
                    title = "INTELLIGENCE SUITE",
                    subtitle = "Choose a tool to begin"
                )
            }

            items(tools.size) { index ->
                val tool = tools[index]
                ToolCard(
                    tool = tool,
                    selected = selectedTool?.id == tool.id,
                    onClick = {
                        selectedTool = if (selectedTool?.id == tool.id) null else tool
                        input = ""
                        result = ""
                        error = ""
                    }
                )
            }

            if (selectedTool != null) {
                item {
                    ToolRunnerCard(
                        tool = selectedTool!!,
                        input = input,
                        onInputChange = { input = it },
                        loading = loading,
                        result = result,
                        error = error,
                        onRun = {
                            val tool = selectedTool ?: return@ToolRunnerCard

                            if (tool.id == "research") {
                                if (input.isBlank()) {
                                    error = "Enter a search query first."
                                } else {
                                    onOpenResearch(input.trim())
                                }
                            } else {
                                loading = true
                                result = ""
                                error = ""

                                scope.launch {
                                    try {
                                        result = ModuleService().run(
                                            module = tool.id,
                                            input = input.trim()
                                        )
                                    } catch (e: Exception) {
                                        error = e.message
                                            ?: "The request could not be completed."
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
                AboutCard(
                    onOpenWebsite = onOpenWebsite,
                    onCheckUpdates = {
                        onCheckUpdates()
                        updateMessage = "Update check requested. See the release status above."
                    }
                )
            }

            item {
                Text(
                    text = "DEHOUND • COMMUNITY EDITION • v1.0.0",
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(vertical = 12.dp),
                    color = TextSecondary,
                    fontSize = 10.sp,
                    letterSpacing = 1.4.sp
                )
            }
        }
    }
}

@Composable
private fun Header() {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(
                modifier = Modifier
                    .size(46.dp)
                    .background(Accent, RoundedCornerShape(14.dp)),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = "D",
                    color = Background,
                    fontSize = 27.sp,
                    fontWeight = FontWeight.Black
                )
            }

            Spacer(Modifier.width(12.dp))

            Column {
                Text(
                    text = "DEHOUND",
                    color = TextPrimary,
                    fontSize = 23.sp,
                    fontWeight = FontWeight.Black,
                    letterSpacing = 2.sp
                )
                Text(
                    text = "PUBLIC INTELLIGENCE TOOLKIT",
                    color = TextSecondary,
                    fontSize = 9.sp,
                    letterSpacing = 1.3.sp
                )
            }
        }

        Box(
            modifier = Modifier
                .background(PanelRaised, CircleShape)
                .border(1.dp, BorderColor, CircleShape)
                .padding(horizontal = 10.dp, vertical = 7.dp)
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    Modifier
                        .size(6.dp)
                        .background(Accent, CircleShape)
                )
                Spacer(Modifier.width(6.dp))
                Text(
                    "READY",
                    color = Accent,
                    fontSize = 9.sp,
                    fontWeight = FontWeight.Bold
                )
            }
        }
    }
}

@Composable
private fun HeroCard(
    updateAvailable: Boolean,
    onCheckUpdates: () -> Unit,
    updateLoading: Boolean,
    updateMessage: String,
    releaseInfo: ReleaseInfo?,
    onOpenWebsite: (String) -> Unit
) {
    Card(
        colors = CardDefaults.cardColors(containerColor = Panel),
        shape = RoundedCornerShape(22.dp),
        border = androidx.compose.foundation.BorderStroke(1.dp, BorderColor)
    ) {
        Column(
            modifier = Modifier.padding(20.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Text(
                text = "INVESTIGATE WITH INTENT.",
                color = Accent,
                fontSize = 10.sp,
                fontWeight = FontWeight.Bold,
                letterSpacing = 1.8.sp
            )

            Text(
                text = "Follow the signal.\nVerify the evidence.",
                color = TextPrimary,
                fontSize = 27.sp,
                lineHeight = 33.sp,
                fontWeight = FontWeight.Bold
            )

            Text(
                text = "A compact toolkit for public-source research and basic indicator checks. Use it responsibly and verify findings before drawing conclusions.",
                color = TextSecondary,
                fontSize = 13.sp,
                lineHeight = 20.sp
            )

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                StatTile(
                    modifier = Modifier.weight(1f),
                    value = "07",
                    label = "TOOLS"
                )
                StatTile(
                    modifier = Modifier.weight(1f),
                    value = "OSINT",
                    label = "FOCUS"
                )
                StatTile(
                    modifier = Modifier.weight(1f),
                    value = "LIVE",
                    label = "NETWORK"
                )
            }

            Spacer(Modifier.height(2.dp))

            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text(
                    text = if (updateAvailable) "UPDATE AVAILABLE" else "APP UPDATES",
                    color = if (updateAvailable) Accent else TextPrimary,
                    fontWeight = FontWeight.Bold,
                    fontSize = 12.sp
                )

                Spacer(Modifier.weight(1f))

                Button(
                    onClick = onCheckUpdates,
                    enabled = !updateLoading,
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
                        Text("CHECK", fontWeight = FontWeight.Black)
                    }
                }
            }

            Text(
                text = updateMessage,
                color = TextSecondary,
                fontSize = 11.sp,
                lineHeight = 16.sp
            )

            if (releaseInfo?.updateAvailable == true) {
                TextButton(
                    onClick = {
                        onOpenWebsite(
                            releaseInfo.releaseUrl.ifBlank {
                                "https://github.com/anonymous-beta/DEHOUND/releases"
                            }
                        )
                    }
                ) {
                    Text("VIEW RELEASE  ↗", color = Accent)
                }
            }
        }
    }
}

@Composable
private fun StatTile(
    modifier: Modifier = Modifier,
    value: String,
    label: String
) {
    Column(
        modifier = modifier
            .background(PanelRaised, RoundedCornerShape(12.dp))
            .border(1.dp, BorderColor, RoundedCornerShape(12.dp))
            .padding(12.dp)
    ) {
        Text(
            value,
            color = Accent,
            fontSize = 17.sp,
            fontWeight = FontWeight.Black
        )
        Spacer(Modifier.height(4.dp))
        Text(
            label,
            color = TextSecondary,
            fontSize = 9.sp,
            letterSpacing = 1.sp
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
            text = title,
            color = TextPrimary,
            fontSize = 12.sp,
            fontWeight = FontWeight.Black,
            letterSpacing = 1.6.sp
        )
        Text(
            text = subtitle,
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
        shape = RoundedCornerShape(17.dp),
        border = androidx.compose.foundation.BorderStroke(
            width = if (selected) 1.5.dp else 1.dp,
            color = if (selected) Accent else BorderColor
        )
    ) {
        Row(
            modifier = Modifier.padding(15.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(
                modifier = Modifier
                    .size(44.dp)
                    .background(
                        if (selected) Accent else PanelRaised,
                        RoundedCornerShape(13.dp)
                    ),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = tool.icon,
                    color = if (selected) Background else Accent,
                    fontWeight = FontWeight.Black,
                    fontSize = if (tool.icon.length > 2) 10.sp else 17.sp
                )
            }

            Spacer(Modifier.width(13.dp))

            Column(modifier = Modifier.weight(1f)) {
                Text(
                    tool.category,
                    color = Accent,
                    fontSize = 9.sp,
                    fontWeight = FontWeight.Bold,
                    letterSpacing = 1.sp
                )
                Spacer(Modifier.height(4.dp))
                Text(
                    tool.title,
                    color = TextPrimary,
                    fontSize = 16.sp,
                    fontWeight = FontWeight.Bold
                )
                Spacer(Modifier.height(3.dp))
                Text(
                    tool.description,
                    color = TextSecondary,
                    fontSize = 11.sp,
                    lineHeight = 16.sp
                )
            }

            Text(
                text = if (selected) "−" else "+",
                color = Accent,
                fontSize = 24.sp,
                fontWeight = FontWeight.Light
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
        shape = RoundedCornerShape(20.dp),
        border = androidx.compose.foundation.BorderStroke(1.dp, Accent)
    ) {
        Column(
            modifier = Modifier.padding(17.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Text(
                text = "TOOL CONSOLE / ${tool.title.uppercase()}",
                color = Accent,
                fontWeight = FontWeight.Black,
                fontSize = 11.sp,
                letterSpacing = 1.sp
            )

            if (tool.id != "ip") {
                OutlinedTextField(
                    value = input,
                    onValueChange = onInputChange,
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text(tool.inputLabel) },
                    placeholder = { Text(tool.placeholder) },
                    singleLine = tool.id != "threat",
                    keyboardOptions = KeyboardOptions(
                        keyboardType = when (tool.id) {
                            "email" -> KeyboardType.Email
                            "phone" -> KeyboardType.Phone
                            else -> KeyboardType.Uri
                        }
                    )
                )
            } else {
                Text(
                    "This check does not require an input value.",
                    color = TextSecondary,
                    fontSize = 12.sp
                )
            }

            Button(
                onClick = onRun,
                enabled = !loading && (tool.id == "ip" || input.isNotBlank()),
                modifier = Modifier.fillMaxWidth(),
                colors = ButtonDefaults.buttonColors(
                    containerColor = Accent,
                    contentColor = Background,
                    disabledContainerColor = PanelRaised,
                    disabledContentColor = TextSecondary
                )
            ) {
                if (loading) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(18.dp),
                        strokeWidth = 2.dp,
                        color = Background
                    )
                    Spacer(Modifier.width(8.dp))
                    Text("RUNNING CHECK…")
                } else {
                    Text("RUN ${tool.title.uppercase()}", fontWeight = FontWeight.Black)
                }
            }

            if (error.isNotBlank()) {
                ResultPanel(
                    title = "REQUEST FAILED",
                    content = error,
                    titleColor = Danger
                )
            }

            if (result.isNotBlank()) {
                ResultPanel(
                    title = "RESULT",
                    content = result,
                    titleColor = Accent
                )
            }
        }
    }
}

@Composable
private fun ResultPanel(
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
            fontWeight = FontWeight.Black,
            letterSpacing = 1.4.sp
        )

        Text(
            content,
            color = TextPrimary,
            fontSize = 12.sp,
            lineHeight = 18.sp
        )
    }
}

@Composable
private fun AboutCard(
    onOpenWebsite: (String) -> Unit,
    onCheckUpdates: () -> Unit
) {
    Card(
        colors = CardDefaults.cardColors(containerColor = Panel),
        shape = RoundedCornerShape(18.dp),
        border = androidx.compose.foundation.BorderStroke(1.dp, BorderColor)
    ) {
        Column(
            modifier = Modifier.padding(17.dp),
            verticalArrangement = Arrangement.spacedBy(9.dp)
        ) {
            Text(
                "ABOUT DEHOUND",
                color = Accent,
                fontWeight = FontWeight.Black,
                fontSize = 11.sp,
                letterSpacing = 1.4.sp
            )

            Text(
                "Built by Anonymous-beta (Chinedu)",
                color = TextPrimary,
                fontSize = 14.sp,
                fontWeight = FontWeight.Bold
            )

            Text(
                "A community-oriented public intelligence toolkit. Results depend on third-party services and public information; they may be incomplete or inaccurate.",
                color = TextSecondary,
                fontSize = 12.sp,
                lineHeight = 18.sp
            )

            Row(
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                TextButton(
                    onClick = {
                        onOpenWebsite("https://github.com/anonymous-beta/DEHOUND")
                    }
                ) {
                    Text("GITHUB ↗", color = Accent)
                }

                TextButton(onClick = onCheckUpdates) {
                    Text("CHECK UPDATES", color = Accent)
                }
            }
        }
    }
}
package ng.anonymousbeta.dehound

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.launch

private val Background = Color(0xFF10120F)
private val SurfaceDark = Color(0xFF171A16)
private val SurfaceRaised = Color(0xFF1D211B)
private val Border = Color(0xFF30372C)
private val Accent = Color(0xFFB8F36B)
private val TextPrimary = Color(0xFFF0F2EA)
private val TextSecondary = Color(0xFFA0A79A)
private val TextMuted = Color(0xFF747C70)
private val Danger = Color(0xFFFF8B82)

private data class DehoundModule(
    val id: String,
    val number: String,
    val title: String,
    val description: String,
    val label: String,
    val placeholder: String,
    val action: String,
    val icon: String,
    val requiresInput: Boolean = true
)

private val modules = listOf(
    DehoundModule(
        id = "email",
        number = "01",
        title = "Email intelligence",
        description = "Review available public signals for an email address.",
        label = "EMAIL ADDRESS",
        placeholder = "name@example.com",
        action = "Run email scan",
        icon = "@"
    ),
    DehoundModule(
        id = "threat",
        number = "02",
        title = "Threat scanner",
        description = "Inspect a supported domain, IP address or URL.",
        label = "PUBLIC INDICATOR",
        placeholder = "example.com",
        action = "Scan indicator",
        icon = "⌁"
    ),
    DehoundModule(
        id = "phone",
        number = "03",
        title = "Nigerian phone lookup",
        description = "Look up available information for a Nigerian number.",
        label = "PHONE NUMBER",
        placeholder = "+2348012345678",
        action = "Look up number",
        icon = "⌕"
    ),
    DehoundModule(
        id = "ip",
        number = "04",
        title = "Public IP",
        description = "Retrieve the public IP address reported by the service.",
        label = "CONNECTION CHECK",
        placeholder = "No input required",
        action = "Check public IP",
        icon = "◎",
        requiresInput = false
    ),
    DehoundModule(
        id = "username",
        number = "05",
        title = "Username search",
        description = "Check selected public profile URLs for a username lead.",
        label = "USERNAME",
        placeholder = "Enter a username",
        action = "Check profiles",
        icon = "#"
    ),
    DehoundModule(
        id = "webpage",
        number = "06",
        title = "Page inspector",
        description = "Inspect a public page and review available metadata.",
        label = "PUBLIC WEBPAGE",
        placeholder = "https://example.com",
        action = "Inspect page",
        icon = "↗"
    ),
    DehoundModule(
        id = "research",
        number = "07",
        title = "Web research",
        description = "Prepare targeted searches for a research topic.",
        label = "RESEARCH QUERY",
        placeholder = "Topic or public-source lead",
        action = "Prepare research",
        icon = "⌗"
    )
)

class MainActivity : ComponentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        enableEdgeToEdge()

        window.statusBarColor = android.graphics.Color.rgb(
            16, 18, 15
        )

        window.navigationBarColor = android.graphics.Color.rgb(
            16, 18, 15
        )

        setContent {
            DehoundApp()
        }
    }
}

@Composable
private fun DehoundApp() {
    var selectedId by rememberSaveable {
        mutableStateOf("email")
    }

    var input by rememberSaveable {
        mutableStateOf("")
    }

    var isLoading by rememberSaveable {
        mutableStateOf(false)
    }

    var showAbout by rememberSaveable {
        mutableStateOf(false)
    }

    var reportTitle by rememberSaveable {
        mutableStateOf("Awaiting first report")
    }

    var reportBody by rememberSaveable {
        mutableStateOf(
            "Choose a module to begin. " +
                "Results will appear here when the module is connected."
        )
    }

    var errorMessage by rememberSaveable {
        mutableStateOf("")
    }

    val selectedModule = modules.first {
        it.id == selectedId
    }

    val scope = rememberCoroutineScope()

    MaterialTheme {
        Surface(
            modifier = Modifier.fillMaxSize(),
            color = Background
        ) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .verticalScroll(rememberScrollState())
                    .padding(
                        horizontal = 20.dp,
                        vertical = 30.dp
                    )
            ) {
                Header(
                    onAbout = {
                        showAbout = !showAbout
                    }
                )

                Spacer(Modifier.height(28.dp))

                if (showAbout) {
                    AboutCard(
                        onClose = {
                            showAbout = false
                        }
                    )

                    Spacer(Modifier.height(20.dp))
                }

                Hero()

                Spacer(Modifier.height(30.dp))

                SectionLabel(
                    eyebrow = "FIELD TOOLS",
                    title = "Choose a module"
                )

                Spacer(Modifier.height(14.dp))

                modules.chunked(2).forEach { rowModules ->
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        rowModules.forEach { module ->
                            Box(
                                modifier = Modifier.weight(1f)
                            ) {
                                ModuleCard(
                                    module = module,
                                    selected = module.id == selectedId,
                                    onClick = {
                                        selectedId = module.id
                                        input = ""
                                        errorMessage = ""
                                        reportTitle =
                                            "Awaiting first report"
                                        reportBody =
                                            "Run this module to populate its report."
                                    }
                                )
                            }
                        }

                        if (rowModules.size == 1) {
                            Spacer(Modifier.weight(1f))
                        }
                    }

                    Spacer(Modifier.height(10.dp))
                }

                Spacer(Modifier.height(20.dp))

                SectionLabel(
                    eyebrow = "ACTIVE WORKSPACE / ${selectedModule.number}",
                    title = selectedModule.title
                )

                Spacer(Modifier.height(8.dp))

                Text(
                    text = selectedModule.description,
                    color = TextSecondary,
                    fontSize = 13.sp,
                    lineHeight = 20.sp
                )

                Spacer(Modifier.height(20.dp))

                InputPanel(
                    module = selectedModule,
                    input = input,
                    onInputChange = {
                        input = it
                        errorMessage = ""
                    },
                    loading = isLoading,
                    errorMessage = errorMessage,
                    onRun = {
                        if (
                            selectedModule.requiresInput &&
                            input.isBlank()
                        ) {
                            errorMessage =
                                "Enter a value before running this module."
                        } else {
                            /*
                             * Deliberately do not report success here.
                             *
                             * The native API layer is added in the
                             * next implementation batch.
                             */
                            errorMessage =
                                "This module's native service adapter " +
                                    "has not been connected yet. " +
                                    "No request was sent."

                            reportTitle = "Module not connected"
                            reportBody =
                                "DEHOUND is being migrated to native Kotlin. " +
                                    "This module will become available after " +
                                    "its service adapter and response handling " +
                                    "are implemented and tested."
                        }
                    }
                )

                Spacer(Modifier.height(20.dp))

                AnimatedContent(
                    targetState = reportTitle,
                    transitionSpec = {
                        fadeIn() togetherWith fadeOut()
                    },
                    label = "report-transition"
                ) { title ->
                    ReportCard(
                        title = title,
                        body = reportBody,
                        loading = isLoading
                    )
                }

                Spacer(Modifier.height(20.dp))

                ResponsibleUseNotice()

                Spacer(Modifier.height(22.dp))

                Footer()

                Spacer(Modifier.height(18.dp))
            }
        }
    }
}

@Composable
private fun Header(
    onAbout: () -> Unit
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(
            modifier = Modifier
                .size(46.dp)
                .background(
                    Accent,
                    RoundedCornerShape(13.dp)
                ),
            contentAlignment = Alignment.Center
        ) {
            Text(
                text = "D.",
                color = Background,
                fontSize = 22.sp,
                fontWeight = FontWeight.Black
            )
        }

        Spacer(Modifier.width(12.dp))

        Column(
            modifier = Modifier.weight(1f)
        ) {
            Text(
                text = "DEHOUND",
                color = TextPrimary,
                fontSize = 19.sp,
                fontWeight = FontWeight.Bold,
                letterSpacing = 1.5.sp
            )

            Text(
                text = "FIELD INTELLIGENCE",
                color = TextMuted,
                fontSize = 9.sp,
                letterSpacing = 1.5.sp
            )
        }

        TextButton(
            onClick = onAbout
        ) {
            Text(
                text = "ABOUT",
                color = Accent,
                fontSize = 11.sp,
                fontWeight = FontWeight.Bold
            )
        }
    }
}

@Composable
private fun Hero() {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .background(
                SurfaceDark,
                RoundedCornerShape(20.dp)
            )
            .border(
                1.dp,
                Border,
                RoundedCornerShape(20.dp)
            )
            .padding(23.dp)
    ) {
        Text(
            text = "INDEPENDENT RESEARCH / ORGANIZED EVIDENCE",
            color = Accent,
            fontSize = 9.sp,
            fontWeight = FontWeight.Bold,
            letterSpacing = 1.1.sp
        )

        Spacer(Modifier.height(17.dp))

        Text(
            text = "FOLLOW THE",
            color = TextPrimary,
            fontSize = 30.sp,
            lineHeight = 35.sp,
            fontWeight = FontWeight.Black,
            letterSpacing = (-1).sp
        )

        Text(
            text = "TRAIL.",
            color = Accent,
            fontSize = 40.sp,
            lineHeight = 44.sp,
            fontWeight = FontWeight.Black,
            letterSpacing = (-1.5).sp
        )

        Spacer(Modifier.height(14.dp))

        Text(
            text = "A native research workspace built to help you " +
                "investigate public information and organize findings.",
            color = TextSecondary,
            fontSize = 13.sp,
            lineHeight = 21.sp
        )

        Spacer(Modifier.height(20.dp))

        Row(
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(
                modifier = Modifier
                    .size(7.dp)
                    .background(
                        Accent,
                        CircleShape
                    )
            )

            Spacer(Modifier.width(8.dp))

            Text(
                text = "NATIVE ANDROID EDITION",
                color = TextMuted,
                fontSize = 9.sp,
                letterSpacing = 1.sp
            )
        }
    }
}

@Composable
private fun SectionLabel(
    eyebrow: String,
    title: String
) {
    Column {
        Text(
            text = eyebrow.uppercase(),
            color = Accent,
            fontSize = 9.sp,
            fontWeight = FontWeight.Bold,
            letterSpacing = 1.4.sp
        )

        Spacer(Modifier.height(5.dp))

        Text(
            text = title,
            color = TextPrimary,
            fontSize = 22.sp,
            fontWeight = FontWeight.Bold,
            letterSpacing = (-0.5).sp
        )
    }
}

@Composable
private fun ModuleCard(
    module: DehoundModule,
    selected: Boolean,
    onClick: () -> Unit
) {
    val cardColor =
        if (selected) SurfaceRaised else SurfaceDark

    val borderColor =
        if (selected) Accent else Border

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .height(150.dp)
            .background(
                cardColor,
                RoundedCornerShape(14.dp)
            )
            .border(
                width = if (selected) 1.5.dp else 1.dp,
                color = borderColor,
                shape = RoundedCornerShape(14.dp)
            )
            .clickable(onClick = onClick)
            .padding(13.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(
                modifier = Modifier
                    .size(33.dp)
                    .background(
                        if (selected) Accent else SurfaceRaised,
                        RoundedCornerShape(9.dp)
                    ),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = module.icon,
                    color = if (selected) Background else Accent,
                    fontSize = 17.sp,
                    fontWeight = FontWeight.Bold
                )
            }

            Text(
                text = module.number,
                color = TextMuted,
                fontSize = 10.sp
            )
        }

        Spacer(Modifier.height(13.dp))

        Text(
            text = module.title,
            color = TextPrimary,
            fontSize = 12.sp,
            fontWeight = FontWeight.Bold,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis
        )

        Spacer(Modifier.height(5.dp))

        Text(
            text = module.description,
            color = TextSecondary,
            fontSize = 10.sp,
            lineHeight = 15.sp,
            maxLines = 3,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
private fun InputPanel(
    module: DehoundModule,
    input: String,
    onInputChange: (String) -> Unit,
    loading: Boolean,
    errorMessage: String,
    onRun: () -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .background(
                SurfaceDark,
                RoundedCornerShape(16.dp)
            )
            .border(
                1.dp,
                Border,
                RoundedCornerShape(16.dp)
            )
            .padding(17.dp)
    ) {
        Text(
            text = module.label,
            color = TextSecondary,
            fontSize = 10.sp,
            fontWeight = FontWeight.Bold,
            letterSpacing = 1.sp
        )

        Spacer(Modifier.height(10.dp))

        if (module.requiresInput) {
            OutlinedTextField(
                value = input,
                onValueChange = onInputChange,
                modifier = Modifier.fillMaxWidth(),
                enabled = !loading,
                singleLine = true,
                placeholder = {
                    Text(
                        text = module.placeholder,
                        color = TextMuted,
                        fontSize = 13.sp
                    )
                },
                keyboardOptions = KeyboardOptions(
                    keyboardType = when (module.id) {
                        "email" -> KeyboardType.Email
                        "webpage" -> KeyboardType.Uri
                        else -> KeyboardType.Text
                    },
                    imeAction = ImeAction.Done
                ),
                keyboardActions = KeyboardActions(
                    onDone = {
                        onRun()
                    }
                ),
                shape = RoundedCornerShape(11.dp),
                colors = OutlinedTextFieldDefaults.colors(
                    focusedTextColor = TextPrimary,
                    unfocusedTextColor = TextPrimary,
                    focusedBorderColor = Accent,
                    unfocusedBorderColor = Border,
                    cursorColor = Accent,
                    focusedContainerColor = Background,
                    unfocusedContainerColor = Background
                )
            )
        } else {
            Text(
                text = module.placeholder,
                color = TextSecondary,
                fontSize = 13.sp,
                modifier = Modifier
                    .fillMaxWidth()
                    .background(
                        Background,
                        RoundedCornerShape(10.dp)
                    )
                    .padding(15.dp)
            )
        }

        if (errorMessage.isNotBlank()) {
            Spacer(Modifier.height(10.dp))

            Text(
                text = errorMessage,
                color = Danger,
                fontSize = 12.sp,
                lineHeight = 18.sp
            )
        }

        Spacer(Modifier.height(14.dp))

        Button(
            onClick = onRun,
            enabled = !loading,
            modifier = Modifier
                .fillMaxWidth()
                .height(49.dp),
            shape = RoundedCornerShape(11.dp),
            colors = ButtonDefaults.buttonColors(
                containerColor = Accent,
                contentColor = Background,
                disabledContainerColor = SurfaceRaised,
                disabledContentColor = TextMuted
            )
        ) {
            if (loading) {
                CircularProgressIndicator(
                    modifier = Modifier.size(18.dp),
                    color = Background,
                    strokeWidth = 2.dp
                )
            } else {
                Text(
                    text = module.action.uppercase(),
                    fontSize = 11.sp,
                    fontWeight = FontWeight.Black,
                    letterSpacing = 0.7.sp
                )
            }
        }
    }
}

@Composable
private fun ReportCard(
    title: String,
    body: String,
    loading: Boolean
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .background(
                SurfaceDark,
                RoundedCornerShape(16.dp)
            )
            .border(
                1.dp,
                Border,
                RoundedCornerShape(16.dp)
            )
            .padding(18.dp)
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(
                modifier = Modifier
                    .size(8.dp)
                    .background(
                        if (loading) Accent else TextMuted,
                        CircleShape
                    )
            )

            Spacer(Modifier.width(9.dp))

            Text(
                text = "FIELD REPORT",
                color = Accent,
                fontSize = 10.sp,
                fontWeight = FontWeight.Bold,
                letterSpacing = 1.2.sp
            )
        }

        Spacer(Modifier.height(16.dp))

        Text(
            text = title,
            color = TextPrimary,
            fontSize = 17.sp,
            fontWeight = FontWeight.Bold
        )

        Spacer(Modifier.height(8.dp))

        Text(
            text = body,
            color = TextSecondary,
            fontSize = 12.sp,
            lineHeight = 20.sp
        )
    }
}

@Composable
private fun ResponsibleUseNotice() {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .background(
                SurfaceDark,
                RoundedCornerShape(12.dp)
            )
            .border(
                1.dp,
                Border,
                RoundedCornerShape(12.dp)
            )
            .padding(14.dp),
        verticalAlignment = Alignment.Top
    ) {
        Text(
            text = "i",
            color = Accent,
            fontSize = 15.sp,
            fontWeight = FontWeight.Bold
        )

        Spacer(Modifier.width(12.dp))

        Text(
            text = "Use public information responsibly. Search results " +
                "are leads, not proof of identity. Respect privacy, " +
                "website rules and applicable law.",
            color = TextSecondary,
            fontSize = 11.sp,
            lineHeight = 18.sp
        )
    }
}

@Composable
private fun AboutCard(
    onClose: () -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .background(
                SurfaceRaised,
                RoundedCornerShape(16.dp)
            )
            .border(
                1.dp,
                Accent.copy(alpha = 0.55f),
                RoundedCornerShape(16.dp)
            )
            .padding(18.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = "ABOUT DEHOUND",
                color = Accent,
                fontWeight = FontWeight.Bold,
                fontSize = 12.sp,
                modifier = Modifier.weight(1f)
            )

            TextButton(onClick = onClose) {
                Text(
                    text = "CLOSE",
                    color = TextSecondary,
                    fontSize = 10.sp
                )
            }
        }

        Spacer(Modifier.height(8.dp))

        Text(
            text = "Follow the evidence.",
            color = TextPrimary,
            fontSize = 20.sp,
            fontWeight = FontWeight.Bold
        )

        Spacer(Modifier.height(8.dp))

        Text(
            text = "DEHOUND is an independent field-intelligence " +
                "workspace created by Anonymous-beta (Chinedu). " +
                "It is designed to help organize public-source " +
                "research into clear, useful reports.",
            color = TextSecondary,
            fontSize = 12.sp,
            lineHeight = 20.sp
        )

        Spacer(Modifier.height(12.dp))

        Text(
            text = "github.com/anonymous-beta/DEHOUND",
            color = Accent,
            fontSize = 11.sp
        )
    }
}

@Composable
private fun Footer() {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(top = 8.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(1.dp)
                .background(Border)
        )

        Spacer(Modifier.height(16.dp))

        Text(
            text = "DEHOUND  ·  FIELD INTELLIGENCE",
            color = TextSecondary,
            fontSize = 10.sp,
            letterSpacing = 1.sp
        )

        Spacer(Modifier.height(6.dp))

        Text(
            text = "CREATED BY ANONYMOUS-BETA (CHINEDU)",
            color = TextMuted,
            fontSize = 9.sp,
            letterSpacing = 0.4.sp
        )
    }
}
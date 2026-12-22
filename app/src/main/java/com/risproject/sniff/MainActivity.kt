package com.risproject.sniff

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.provider.OpenableColumns
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.MutableState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.risproject.sniff.sniff.SniffEngine
import com.risproject.sniff.sniff.SniffOutcome
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : ComponentActivity() {

    private val incomingIntent = mutableStateOf<Intent?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        incomingIntent.value = intent
        setContent {
            SniffTheme {
                SniffScreen(intentState = incomingIntent)
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        incomingIntent.value = intent
    }
}

private fun boldTextStyle(style: TextStyle): TextStyle = style.copy(fontWeight = FontWeight.Bold)

private val BoldTypography: androidx.compose.material3.Typography = run {
    val base = androidx.compose.material3.Typography()
    androidx.compose.material3.Typography(
        displayLarge = boldTextStyle(base.displayLarge),
        displayMedium = boldTextStyle(base.displayMedium),
        displaySmall = boldTextStyle(base.displaySmall),
        headlineLarge = boldTextStyle(base.headlineLarge),
        headlineMedium = boldTextStyle(base.headlineMedium),
        headlineSmall = boldTextStyle(base.headlineSmall),
        titleLarge = boldTextStyle(base.titleLarge),
        titleMedium = boldTextStyle(base.titleMedium),
        titleSmall = boldTextStyle(base.titleSmall),
        bodyLarge = boldTextStyle(base.bodyLarge),
        bodyMedium = boldTextStyle(base.bodyMedium),
        bodySmall = boldTextStyle(base.bodySmall),
        labelLarge = boldTextStyle(base.labelLarge),
        labelMedium = boldTextStyle(base.labelMedium),
        labelSmall = boldTextStyle(base.labelSmall)
    )
}

private val SniffColors = darkColorScheme(
    primary = Color(0xFF0AF3FD),
    onPrimary = Color(0xFF00202B),
    secondary = Color(0xFF8AB4F8),
    onSecondary = Color(0xFF00204A),
    background = Color(0xFF000000),
    onBackground = Color(0xFFFFFFFF),
    surface = Color(0xFF0B0F14),
    onSurface = Color(0xFFFFFFFF),
    surfaceContainer = Color(0xFF11161C),
    surfaceContainerHigh = Color(0xFF161C24),
    onSurfaceVariant = Color(0xFFB8C9DA),
    outline = Color(0xFF3A4A5C),
    outlineVariant = Color(0xFF2A3642),
    error = Color(0xFFFFB4AB)
)

@Composable
private fun SniffTheme(content: @Composable () -> Unit) {
    CompositionLocalProvider(LocalContentColor provides Color.White) {
        MaterialTheme(
            colorScheme = SniffColors,
            typography = BoldTypography
        ) {
            content()
        }
    }
}

@Composable
private fun SniffScreen(intentState: MutableState<Intent?>) {
    var outcome by remember { mutableStateOf<SniffOutcome?>(null) }
    var busy by remember { mutableStateOf(false) }
    var readError by remember { mutableStateOf<String?>(null) }
    val scope = rememberCoroutineScope()
    val context = LocalContext.current

    fun readAndSniff(uri: Uri) {
        busy = true
        outcome = null
        readError = null
        scope.launch {
            try {
                val bytes = withContext(Dispatchers.IO) {
                    context.contentResolver.openInputStream(uri)?.use { it.readBytes() }
                        ?: throw Exception("Tidak bisa membaca file dari sumber ini.")
                }
                val displayName = withContext(Dispatchers.IO) {
                    try {
                        context.contentResolver.query(
                            uri,
                            arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE),
                            null, null, null
                        )?.use { cursor ->
                            if (cursor.moveToFirst() && !cursor.isNull(0)) cursor.getString(0) else null
                        }
                    } catch (_: Exception) {
                        null
                    } ?: uri.lastPathSegment ?: "config"
                }
                val result = withContext(Dispatchers.Default) {
                    SniffEngine.sniff(bytes, displayName)
                }
                outcome = result
            } catch (e: Exception) {
                readError = e.message ?: "Gagal membaca file."
            } finally {
                busy = false
            }
        }
    }

    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) readAndSniff(uri)
    }

    LaunchedEffect(intentState.value) {
        val intent = intentState.value ?: return@LaunchedEffect
        val uri: Uri? = when (intent.action) {
            Intent.ACTION_SEND ->
                @Suppress("DEPRECATION") intent.getParcelableExtra<Uri>(Intent.EXTRA_STREAM)
                    ?: intent.data
            Intent.ACTION_VIEW -> intent.data
            else -> null
        }
        if (uri != null) readAndSniff(uri)
    }

    Scaffold(containerColor = Color.Black) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .background(Color.Black)
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 20.dp)
        ) {
            Text(
                text = "SNIFF CONFIG",
                style = MaterialTheme.typography.headlineMedium,
                color = MaterialTheme.colorScheme.primary,
                letterSpacing = 2.sp
            )
            Spacer(Modifier.height(4.dp))
            Text(
                text = "Intip isi config terkunci tanpa buka aplikasi tunnel: payload, host, user, password, dan lainnya.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(Modifier.height(4.dp))
            Text(
                text = "Didukung: HTTP Custom (lama + HCX1/HCCFG), HTTP Injector, Dark Tunnel, ZIVPN, NetMod, HA Tunnel, TLS Tunnel, V2Box, SlipNet, sing-box.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(Modifier.height(18.dp))

            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)
            ) {
                Column(Modifier.padding(16.dp)) {
                    Text(
                        "PILIH FILE CONFIG",
                        style = MaterialTheme.typography.titleSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Spacer(Modifier.height(10.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Button(
                            onClick = { picker.launch(arrayOf("*/*")) },
                            enabled = !busy,
                            modifier = Modifier.weight(1f),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = MaterialTheme.colorScheme.primary,
                                contentColor = MaterialTheme.colorScheme.onPrimary
                            )
                        ) {
                            Text("PILIH FILE", fontSize = 15.sp)
                        }
                    }
                    Spacer(Modifier.height(10.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        FormatChip(".hc")
                        FormatChip(".ehi")
                        FormatChip(".dark")
                        FormatChip(".ziv")
                        FormatChip(".nm")
                    }
                    Spacer(Modifier.height(6.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        FormatChip(".hat")
                        FormatChip(".tls")
                        FormatChip(".v2box")
                        FormatChip(".slip")
                        FormatChip(".bpf")
                    }
                }
            }

            if (busy) {
                Spacer(Modifier.height(22.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.Center
                ) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(34.dp),
                        color = MaterialTheme.colorScheme.primary
                    )
                }
            }

            readError?.let { message ->
                Spacer(Modifier.height(16.dp))
                ErrorCard(title = "Gagal membaca file", message = message, preview = null)
            }

            outcome?.let { result ->
                Spacer(Modifier.height(16.dp))
                if (result.ok) ResultCard(result) else ErrorCard(
                    title = "Format tidak dikenali / tidak bisa dibuka",
                    message = result.message ?: "",
                    preview = result.rawPreview
                )
            }
        }
    }
}

@Composable
private fun FormatChip(label: String) {
    Surface(
        shape = RoundedCornerShape(8.dp),
        color = MaterialTheme.colorScheme.primary.copy(alpha = 0.14f)
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelLarge,
            color = MaterialTheme.colorScheme.primary,
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp)
        )
    }
}

@Composable
private fun ResultCard(result: SniffOutcome) {
    val context = LocalContext.current

    fun copyText(text: String) {
        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText("sniff", text))
        Toast.makeText(context, "Hasil disalin", Toast.LENGTH_SHORT).show()
    }

    fun shareText(text: String) {
        val send = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_TEXT, text)
        }
        context.startActivity(Intent.createChooser(send, "Bagikan hasil sniff"))
    }

    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)
    ) {
        Column(Modifier.padding(16.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Surface(
                    shape = RoundedCornerShape(8.dp),
                    color = MaterialTheme.colorScheme.primary.copy(alpha = 0.16f)
                ) {
                    Text(
                        text = result.formatName,
                        style = MaterialTheme.typography.labelLarge,
                        color = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp)
                    )
                }
                Spacer(Modifier.width(8.dp))
                Text(
                    text = "${result.fileName} (${result.sizeBytes / 1024} KB)",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            result.keyInfo?.let { key ->
                Spacer(Modifier.height(8.dp))
                Text(
                    text = key,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.secondary
                )
            }

            if (result.summary.isNotEmpty()) {
                Spacer(Modifier.height(12.dp))
                result.summary.forEach { (key, value) ->
                    Row(Modifier.fillMaxWidth()) {
                        Text(
                            text = key,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.width(110.dp)
                        )
                        Text(
                            text = value.take(220),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurface,
                            modifier = Modifier.weight(1f)
                        )
                    }
                    Spacer(Modifier.height(4.dp))
                }
            }

            result.prettyJson?.let { json ->
                Spacer(Modifier.height(12.dp))
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = Color(0xFF05080B),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = json.take(6000),
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier
                            .padding(10.dp)
                            .heightIn(max = 260.dp)
                            .verticalScroll(rememberScrollState())
                    )
                }
            }

            Spacer(Modifier.height(12.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = { copyText(result.prettyJson ?: "") }) {
                    Text("SALIN HASIL")
                }
                OutlinedButton(onClick = { shareText(result.prettyJson ?: "") }) {
                    Text("BAGIKAN")
                }
            }
        }
    }
}

@Composable
private fun ErrorCard(title: String, message: String, preview: String?) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)
    ) {
        Column(Modifier.padding(16.dp)) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleSmall,
                color = MaterialTheme.colorScheme.error
            )
            Spacer(Modifier.height(6.dp))
            Text(
                text = message,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            preview?.let { raw ->
                Spacer(Modifier.height(10.dp))
                Text(
                    text = raw,
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 10.sp,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.heightIn(max = 180.dp).verticalScroll(rememberScrollState())
                )
            }
        }
    }
}

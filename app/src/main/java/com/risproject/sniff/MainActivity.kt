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
import androidx.activity.SystemBarStyle
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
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
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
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
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.risproject.sniff.sniff.SniffEngine
import com.risproject.sniff.sniff.SniffOutcome
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

// ---------------------------------------------------------------------------
// Premium palette
// ---------------------------------------------------------------------------

private val AccentCyan = Color(0xFF0AF3FD)
private val AccentBlue = Color(0xFF2E6BFF)
private val AccentPurple = Color(0xFF7C5CFF)
private val SuccessGreen = Color(0xFF34D399)
private val WarnAmber = Color(0xFFFFB74D)
private val CodeBg = Color(0xFF05080B)
private val CardBg = Color(0xFF0C121A)
private val PanelBg = Color(0xFF111823)
private val TelegramBlue = Color(0xFF2AABEE)
private val WhatsAppGreen = Color(0xFF25D366)

private val GradientAccent = Brush.linearGradient(
    listOf(AccentCyan, AccentBlue, AccentPurple)
)
private val GradientCardBorder = Brush.linearGradient(
    listOf(
        AccentCyan.copy(alpha = 0.55f),
        AccentBlue.copy(alpha = 0.22f),
        AccentPurple.copy(alpha = 0.55f)
    )
)
private val GradientPage = Brush.verticalGradient(
    listOf(Color(0xFF12354F), Color(0xFF071018), Color(0xFF000000))
)
private val GradientTelegram = Brush.horizontalGradient(
    listOf(Color(0xFF2AABEE), Color(0xFF1B87BC))
)
private val GradientWhatsApp = Brush.horizontalGradient(
    listOf(Color(0xFF25D366), Color(0xFF128C7E))
)

class MainActivity : ComponentActivity() {

    private val incomingIntent = mutableStateOf<Intent?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Status bar: ikon selalu PUTIH di atas latar navy aplikasi. Tanpa ini,
        // HP dengan tema sistem terang memakai ikon gelap → tak terbaca di
        // area atas yang gelap (jam/baterai tidak terlihat).
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.dark(android.graphics.Color.TRANSPARENT)
        )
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
    primary = AccentCyan,
    onPrimary = Color(0xFF00202B),
    secondary = Color(0xFF8AB4F8),
    onSecondary = Color(0xFF00204A),
    background = Color(0xFF000000),
    onBackground = Color(0xFFFFFFFF),
    surface = CardBg,
    onSurface = Color(0xFFFFFFFF),
    surfaceContainer = CardBg,
    surfaceContainerHigh = PanelBg,
    onSurfaceVariant = Color(0xFFB8C9DA),
    outline = Color(0xFF3A4A5C),
    outlineVariant = Color(0xFF243140),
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

// ---------------------------------------------------------------------------
// Premium building blocks
// ---------------------------------------------------------------------------

/** Card with premium gradient border. */
@Composable
private fun PremiumCard(content: @Composable ColumnScope.() -> Unit) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .background(CardBg, RoundedCornerShape(18.dp))
            .border(1.dp, GradientCardBorder, RoundedCornerShape(18.dp))
            .padding(16.dp),
        content = content
    )
}

/** Solid pill chip. */
@Composable
private fun PillChip(text: String, fg: Color, bg: Color) {
    Surface(shape = RoundedCornerShape(10.dp), color = bg) {
        Text(
            text = text,
            style = MaterialTheme.typography.labelSmall,
            color = fg,
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp)
        )
    }
}

/** Gradient filled button (Box based, full control of the brush). */
@Composable
private fun GradientButton(
    label: String,
    brush: Brush,
    contentColor: Color,
    modifier: Modifier = Modifier,
    onClick: () -> Unit
) {
    Box(
        modifier = modifier
            .height(46.dp)
            .background(brush, RoundedCornerShape(14.dp))
            .clickable(onClick = onClick),
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = label,
            color = contentColor,
            fontSize = 13.sp,
            fontWeight = FontWeight.Bold,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
private fun FormatChip(label: String) {
    Box(
        modifier = Modifier
            .background(AccentCyan.copy(alpha = 0.10f), RoundedCornerShape(9.dp))
            .border(1.dp, AccentCyan.copy(alpha = 0.35f), RoundedCornerShape(9.dp))
            .padding(horizontal = 10.dp, vertical = 5.dp)
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelLarge,
            color = AccentCyan
        )
    }
}

@Composable
private fun SectionHeader(title: String, trailing: String? = null) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Box(
            modifier = Modifier
                .size(width = 4.dp, height = 14.dp)
                .background(GradientAccent, RoundedCornerShape(2.dp))
        )
        Spacer(Modifier.width(8.dp))
        Text(
            text = title,
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        if (trailing != null) {
            Spacer(Modifier.weight(1f))
            Text(
                text = trailing,
                style = MaterialTheme.typography.labelSmall,
                color = AccentCyan
            )
        }
    }
}

// ---------------------------------------------------------------------------
// Screen
// ---------------------------------------------------------------------------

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

    Scaffold(containerColor = Color.Transparent) { padding ->
        // Layar utama: TANPA scroll/pull (permintaan user). Scroll hanya aktif
        // saat ada isi tambahan (spinner/error/hasil sniff) agar output panjang
        // tetap bisa dibaca, tapi halaman depan tetap diam dan tidak bisa ditarik.
        val showResult = busy || outcome != null || readError != null
        val scrollState = rememberScrollState()
        val verShort = BuildConfig.VERSION_NAME.split(".").take(2).joinToString(".")
        Column(
            modifier = Modifier
                .fillMaxSize()
                .background(GradientPage)
                .padding(padding)
                .then(if (showResult) Modifier.verticalScroll(scrollState) else Modifier)
                .padding(horizontal = 16.dp, vertical = 20.dp)
        ) {
            // ---------------- Hero header ----------------
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    modifier = Modifier
                        .size(52.dp)
                        .background(GradientAccent, RoundedCornerShape(16.dp)),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = "SC",
                        color = Color(0xFF01121A),
                        fontSize = 20.sp,
                        fontWeight = FontWeight.ExtraBold
                    )
                }
                Spacer(Modifier.width(12.dp))
                Column(Modifier.weight(1f)) {
                    Text(
                        text = "SNIFF CONFIG",
                        style = MaterialTheme.typography.headlineMedium,
                        color = AccentCyan,
                        letterSpacing = 2.sp
                    )
                    Text(
                        text = "Ris-Project • Premium Config Sniffer",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = Color.Transparent,
                    modifier = Modifier.border(1.dp, GradientCardBorder, RoundedCornerShape(10.dp))
                ) {
                    Text(
                        text = "PRO v$verShort",
                        style = MaterialTheme.typography.labelMedium,
                        color = AccentCyan,
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp)
                    )
                }
            }
            Spacer(Modifier.height(10.dp))
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(3.dp)
                    .background(GradientAccent, RoundedCornerShape(2.dp))
            )
            Spacer(Modifier.height(12.dp))
            Text(
                text = "Buka paksa config terkunci tanpa buka aplikasi tunnel: payload, host, " +
                    "user, password, UUID, masa aktif — semua field tampil lengkap.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(Modifier.height(18.dp))

            // ---------------- Picker card ----------------
            PremiumCard {
                SectionHeader("PILIH FILE CONFIG", "100% OFFLINE")
                Spacer(Modifier.height(12.dp))
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(50.dp)
                        .background(GradientAccent, RoundedCornerShape(14.dp))
                        .clickable(enabled = !busy) { picker.launch(arrayOf("*/*")) },
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        "PILIH FILE CONFIG",
                        color = Color(0xFF01121A),
                        fontSize = 15.sp,
                        fontWeight = FontWeight.ExtraBold
                    )
                }
                Spacer(Modifier.height(14.dp))
                SectionHeader("FORMAT DIDUKUNG", "28 FORMAT")
                Spacer(Modifier.height(8.dp))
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
                Spacer(Modifier.height(6.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    FormatChip(".ktr")
                    FormatChip(".nad")
                    FormatChip(".xveon")
                    FormatChip(".npvs")
                    FormatChip(".npvt")
                }
                Spacer(Modifier.height(6.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    FormatChip(".1ftnl")
                    FormatChip(".ssc")
                    FormatChip(".sip")
                    FormatChip(".tnl")
                    FormatChip(".v2")
                }
                Spacer(Modifier.height(6.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    FormatChip(".sa/.st")
                    FormatChip(".rr")
                    FormatChip(".nx")
                    FormatChip(".nv")
                    FormatChip(".cld")
                }
                Spacer(Modifier.height(6.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    FormatChip(".pkconfig")
                    FormatChip(".kozel")
                    FormatChip(".lwk")
                    FormatChip(".ct")
                    FormatChip(".idl")
                }
                Spacer(Modifier.height(10.dp))
                Text(
                    text = "Link vmess / vless / trojan / ss / ssr / ssh / hysteria2 / tuic, " +
                        "skema zivpn:// / nad:// / xveon:// / tls:// / 1ftunnel:// / dark:// / " +
                        "npvt-ssh:// / nm-* / svpn4: / nxvpn:// / nv:// / klmpk://, dan " +
                        "config JSON / base64 / teks juga otomatis dibaca lengkap. " +
                        "File .ktr.txt dan .sa.txt dikenali sebagai ekstensi aslinya.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            if (busy) {
                Spacer(Modifier.height(22.dp))
                Column(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(36.dp),
                        color = AccentCyan
                    )
                    Spacer(Modifier.height(8.dp))
                    Text(
                        "Membaca & mendekripsi file…",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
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

            // ---------------- Footer ----------------
            Spacer(Modifier.height(22.dp))
            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
            Spacer(Modifier.height(10.dp))
            Text(
                text = "Ris-Project • Sniff Config v${BuildConfig.VERSION_NAME} • 100% offline",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.fillMaxWidth(),
                textAlign = androidx.compose.ui.text.style.TextAlign.Center
            )
        }
    }
}

// ---------------------------------------------------------------------------
// Share text: premium card wrapped in a ``` code block so Telegram and
// WhatsApp render it as neat monospace with one-tap copy.
// ---------------------------------------------------------------------------

private object ShareFormatter {

    fun sizeLabel(bytes: Int): String = when {
        bytes >= 1024 * 1024 -> String.format("%.1f MB", bytes / (1024f * 1024f))
        bytes >= 1024 -> "${(bytes + 512) / 1024} KB"
        else -> "$bytes B"
    }

    fun buildShareText(result: SniffOutcome): String {
        val sb = StringBuilder()
        val divider = "─".repeat(38)
        sb.append("```\n")
        sb.append("┌$divider\n")
        sb.append("│  🔓 SNIFF CONFIG — HASIL\n")
        sb.append("├$divider\n")
        sb.append("│ File   : ${result.fileName}\n")
        sb.append("│ Ukuran : ${sizeLabel(result.sizeBytes)}\n")
        sb.append("│ Format : ${result.formatName}\n")
        result.keyInfo?.let { sb.append("│ Info   : $it\n") }
        if (result.formatName.contains("dibuka paksa") ||
            result.keyInfo?.contains("dibuka paksa") == true
        ) {
            sb.append("│ Status : TERKUNCI → DIBUKA PAKSA ✅\n")
        }
        if (result.summary.isNotEmpty()) {
            sb.append("├$divider\n")
            result.summary.forEach { (key, value) ->
                val oneLine = value.replace("\n", " ⏎ ").replace("\r", "").take(600)
                sb.append("│ ${key.padEnd(16).take(16)}: $oneLine\n")
            }
        }
        if (result.accounts.isNotEmpty()) {
            sb.append("├$divider\n")
            sb.append("│ AKUN (${result.accounts.size}) — SIAP SALIN:\n")
            result.accounts.forEach { account ->
                sb.append("│ $account\n")
            }
        }
        val json = result.prettyJson
        if (!json.isNullOrEmpty() && json.length <= 3200) {
            sb.append("├$divider\n")
            sb.append("│ JSON:\n")
            json.lines().take(80).forEach { line ->
                if (line.isNotEmpty()) sb.append("│ $line\n")
            }
        }
        sb.append("└$divider\n")
        sb.append("✨ Ris-Project • Sniff Config Premium\n")
        sb.append("```")
        return sb.toString()
    }
}

@Composable
private fun ResultCard(result: SniffOutcome) {
    val context = LocalContext.current

    fun copyText(text: String, toast: String) {
        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText("sniff", text))
        Toast.makeText(context, toast, Toast.LENGTH_SHORT).show()
    }

    fun shareTo(text: String, packageName: String?, appLabel: String) {
        val send = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_TEXT, text)
        }
        if (packageName != null &&
            context.packageManager.getLaunchIntentForPackage(packageName) != null
        ) {
            send.setPackage(packageName)
            try {
                context.startActivity(send)
                return
            } catch (_: Exception) {
                // fall through to the generic chooser
            }
        }
        if (packageName != null) {
            Toast.makeText(
                context,
                "$appLabel tidak terinstall — pilih aplikasi tujuan di menu bagikan",
                Toast.LENGTH_SHORT
            ).show()
        }
        context.startActivity(Intent.createChooser(send, "Bagikan hasil sniff"))
    }

    val shareText = remember(result) { ShareFormatter.buildShareText(result) }
    val accountsText = remember(result) { result.accounts.joinToString("\n") }
    val forcedOpen = result.formatName.contains("dibuka paksa") ||
        result.keyInfo?.contains("dibuka paksa") == true

    PremiumCard {
        // Status row
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            PillChip("🔓 TERBUKA", SuccessGreen, SuccessGreen.copy(alpha = 0.16f))
            if (forcedOpen) {
                PillChip("⚠ TERKUNCI → TERBUKA", WarnAmber, WarnAmber.copy(alpha = 0.16f))
            }
        }

        Spacer(Modifier.height(10.dp))
        Text(
            text = "📂 ${result.fileName}  •  ${ShareFormatter.sizeLabel(result.sizeBytes)}",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Spacer(Modifier.height(4.dp))
        Text(
            text = "🗂 ${result.formatName}",
            style = MaterialTheme.typography.bodySmall,
            color = AccentCyan
        )

        result.keyInfo?.let { key ->
            Spacer(Modifier.height(4.dp))
            Text(
                text = "🔑 $key",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.secondary
            )
        }

        if (result.accounts.isNotEmpty()) {
            Spacer(Modifier.height(14.dp))
            SectionHeader("AKUN SIAP SALIN", "${result.accounts.size} AKUN")
            Spacer(Modifier.height(8.dp))
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = CodeBg,
                modifier = Modifier
                    .fillMaxWidth()
                    .border(1.dp, SuccessGreen.copy(alpha = 0.30f), RoundedCornerShape(12.dp))
            ) {
                SelectionContainer {
                    Column(Modifier.padding(10.dp)) {
                        result.accounts.forEachIndexed { index, account ->
                            val firstLine = account.lines().firstOrNull() ?: account
                            val scheme = when {
                                firstLine.contains("://") -> firstLine.substringBefore("://").uppercase()
                                firstLine.contains("@") -> "SSH"
                                else -> "CFG"
                            }
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.Top
                            ) {
                                PillChip(scheme, AccentCyan, AccentCyan.copy(alpha = 0.10f))
                                Spacer(Modifier.width(8.dp))
                                Text(
                                    text = account,
                                    style = MaterialTheme.typography.bodySmall,
                                    fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace,
                                    color = Color.White,
                                    modifier = Modifier.weight(1f)
                                )
                                Spacer(Modifier.width(8.dp))
                                Box(
                                    modifier = Modifier
                                        .border(1.dp, SuccessGreen.copy(alpha = 0.55f), RoundedCornerShape(8.dp))
                                        .clickable { copyText(account, "Akun ${index + 1} disalin") }
                                        .padding(horizontal = 10.dp, vertical = 6.dp)
                                ) {
                                    Text(
                                        text = "SALIN",
                                        fontSize = 11.sp,
                                        fontWeight = FontWeight.Bold,
                                        color = SuccessGreen
                                    )
                                }
                            }
                            if (index != result.accounts.size - 1) {
                                Spacer(Modifier.height(6.dp))
                            }
                        }
                    }
                }
            }
            Spacer(Modifier.height(10.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                GradientButton(
                    label = "SALIN SEMUA AKUN",
                    brush = GradientAccent,
                    contentColor = Color(0xFF01121A),
                    modifier = Modifier.weight(1.4f)
                ) { copyText(accountsText, "${result.accounts.size} akun disalin — siap ditempel") }
                OutlinedButton(
                    onClick = { shareTo(accountsText, null, "") },
                    modifier = Modifier.weight(1f)
                ) {
                    Text("BAGIKAN AKUN", fontSize = 13.sp, maxLines = 1)
                }
            }
            Spacer(Modifier.height(4.dp))
            Text(
                text = "Ketuk tombol SALIN untuk menyalin satu akun (termasuk Bug SNI/Payload/Proxy).",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }

        if (result.summary.isNotEmpty()) {
            Spacer(Modifier.height(14.dp))
            SectionHeader(
                "DETAIL HASIL SNIFF",
                "${result.summary.size} FIELD • LENGKAP"
            )
            Spacer(Modifier.height(8.dp))
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = CodeBg,
                modifier = Modifier
                    .fillMaxWidth()
                    .border(1.dp, AccentCyan.copy(alpha = 0.18f), RoundedCornerShape(12.dp))
            ) {
                SelectionContainer {
                    Column(Modifier.padding(12.dp)) {
                        result.summary.forEachIndexed { index, (key, value) ->
                            Text(
                                text = "▸ $key",
                                style = MaterialTheme.typography.labelMedium,
                                fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace,
                                color = AccentCyan
                            )
                            Spacer(Modifier.height(2.dp))
                            Text(
                                text = value.take(4000),
                                style = MaterialTheme.typography.bodySmall,
                                fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace,
                                color = Color.White,
                                modifier = Modifier.padding(start = 14.dp)
                            )
                            if (index != result.summary.size - 1) {
                                Spacer(Modifier.height(8.dp))
                            }
                        }
                    }
                }
            }
        }

        result.prettyJson?.let { json ->
            Spacer(Modifier.height(14.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                SectionHeader("HASIL JSON", "${json.length} CHAR")
                Spacer(Modifier.width(10.dp))
                Spacer(Modifier.weight(1f))
                TextButton(
                    onClick = { copyText(json, "JSON disalin") },
                    contentPadding = androidx.compose.foundation.layout.PaddingValues(
                        horizontal = 10.dp, vertical = 2.dp
                    )
                ) {
                    Text("SALIN JSON", fontSize = 11.sp)
                }
            }
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = CodeBg,
                modifier = Modifier
                    .fillMaxWidth()
                    .border(1.dp, AccentPurple.copy(alpha = 0.25f), RoundedCornerShape(12.dp))
            ) {
                SelectionContainer {
                    Text(
                        text = json,
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier
                            .padding(10.dp)
                            .heightIn(max = 420.dp)
                            .verticalScroll(rememberScrollState())
                    )
                }
            }
        }

        Spacer(Modifier.height(14.dp))
        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
        Spacer(Modifier.height(12.dp))

        SectionHeader("BAGIKAN HASIL", "FORMAT KODE PREMIUM")
        Spacer(Modifier.height(10.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            GradientButton(
                label = "TELEGRAM",
                brush = GradientTelegram,
                contentColor = Color(0xFF00202B),
                modifier = Modifier.weight(1f)
            ) { shareTo(shareText, "org.telegram.messenger", "Telegram") }
            GradientButton(
                label = "WHATSAPP",
                brush = GradientWhatsApp,
                contentColor = Color(0xFF052E16),
                modifier = Modifier.weight(1f)
            ) { shareTo(shareText, "com.whatsapp", "WhatsApp") }
        }
        Spacer(Modifier.height(8.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(
                onClick = { copyText(shareText, "Hasil disalin (format kode siap tempel)") },
                modifier = Modifier.weight(1f)
            ) {
                Text("SALIN HASIL", fontSize = 13.sp, maxLines = 1)
            }
            OutlinedButton(
                onClick = { shareTo(shareText, null, "") },
                modifier = Modifier.weight(1f)
            ) {
                Text("APP LAIN", fontSize = 13.sp, maxLines = 1)
            }
        }
    }
}

@Composable
private fun ErrorCard(title: String, message: String, preview: String?) {
    PremiumCard {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            PillChip("⚠ GAGAL", MaterialTheme.colorScheme.error, MaterialTheme.colorScheme.error.copy(alpha = 0.16f))
        }
        Spacer(Modifier.height(8.dp))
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
            SectionHeader("PRATINJAU HEX (UNTUK INVESTIGASI)")
            Spacer(Modifier.height(6.dp))
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = CodeBg,
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(
                    text = raw,
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace,
                    fontSize = 10.sp,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier
                        .padding(10.dp)
                        .heightIn(max = 180.dp)
                        .verticalScroll(rememberScrollState())
                )
            }
        }
    }
}

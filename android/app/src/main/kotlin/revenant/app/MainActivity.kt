package revenant.app

import android.os.Build
import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricManager.Authenticators.DEVICE_CREDENTIAL
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.relocation.bringIntoViewRequester
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONObject
import revenant.protocol.Proto
import java.text.DateFormat
import java.util.Date
import kotlin.coroutines.resume
import kotlin.coroutines.suspendCoroutine

// The web app's palette: pale clinical surround, one dark monitor.
val Scrub = Color(0xFFCBD8D0); val Paper = Color(0xFFEDF1EA); val Ink = Color(0xFF13201C)
val Mute = Color(0xFF46554F); val Rule = Color(0xFF9DB0A6); val Vein = Color(0xFF0F6B5B)
val Screen = Color(0xFF0E2A26); val Phosphor = Color(0xFFBEEBD3); val PhosphorDim = Color(0xFF7FB0A0)
val Arterial = Color(0xFFB4281F); val Amber = Color(0xFF7A4F00)
val Dot = FontFamily.Monospace

class MainActivity : FragmentActivity() {
    private lateinit var vault: Vault
    private val link = mutableStateOf<Link?>(null)
    private val scanLauncher = registerForActivityResult(ScanContract()) { r -> r.contents?.let { pairCode.value = it } }
    private val pairCode = mutableStateOf("")
    private val notifyPermission = registerForActivityResult(androidx.activity.result.contract.ActivityResultContracts.RequestPermission()) { }

    override fun onStart() { super.onStart(); AppState.foreground = true; AlertStore.load(this) }
    override fun onStop() { super.onStop(); AppState.foreground = false }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        Proto.curves = BcCurves
        vault = Vault(this)
        vault.load()?.takeIf { it.confirmed }?.let { link.value = Link(it, vault) }
        AlertStore.load(this)
        AlertWorker.schedule(this)
        if (Build.VERSION.SDK_INT >= 33) notifyPermission.launch(android.Manifest.permission.POST_NOTIFICATIONS)
        // Poll only while the app is on screen; nothing runs in the background.
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                snapshotFlowLink { it.run() }
            }
        }
        setContent {
            val l = link.value
            Box(Modifier.fillMaxSize().background(Scrub).systemBarsPadding().imePadding()) {
                if (l == null) PairScreen(pairCode, onScan = {
                    scanLauncher.launch(ScanOptions().setPrompt("Scan the code on the laptop screen").setBeepEnabled(false).setOrientationLocked(true))
                }, onLinked = { link.value = it }, vault = vault)
                else Main(l, this@MainActivity) { vault.clear(); link.value = null }
            }
        }
    }

    private suspend fun snapshotFlowLink(block: suspend (Link) -> Unit) {
        androidx.compose.runtime.snapshotFlow { link.value }.collectLatest { l -> l?.let { block(it) } }
    }

    /** Fingerprint or device PIN. The phone's own lock decides which. */
    suspend fun confirmIdentity(title: String): Boolean = suspendCoroutine { cont ->
        val prompt = BiometricPrompt(this, ContextCompat.getMainExecutor(this), object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) = cont.resume(true)
            override fun onAuthenticationError(code: Int, msg: CharSequence) = cont.resume(false)
        })
        prompt.authenticate(BiometricPrompt.PromptInfo.Builder().setTitle(title)
            .setAllowedAuthenticators(BIOMETRIC_STRONG or DEVICE_CREDENTIAL).build())
    }
}

// ------------------------------------------------------------------ pairing

@Composable
fun PairScreen(code: MutableState<String>, onScan: () -> Unit, onLinked: (Link) -> Unit, vault: Vault) {
    val scope = rememberCoroutineScope()
    var status by remember { mutableStateOf<String?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var pending by remember { mutableStateOf<Link?>(null) }
    var laptopSas by remember { mutableStateOf("") }

    fun pair(text: String) = scope.launch {
        error = null
        val c = try { Proto.parsePairCode(text) } catch (e: Exception) { error = e.message; return@launch }
        status = "Making keys on this phone"
        val sign = Proto.SignKey.generate(); val dh = Proto.DhKey.generate()
        // A self-hosted relay travels in the link as &r=URL&k=KEY; otherwise the shared one.
        val params = text.substringAfter("#p=", "").split("&").drop(1)
            .mapNotNull { p -> p.split("=", limit = 2).takeIf { it.size == 2 }?.let { it[0] to java.net.URLDecoder.decode(it[1], "UTF-8") } }.toMap()
        val relay = params["r"]?.takeIf { it.startsWith("https://") } ?: DEFAULT_RELAY
        val relayKey = if (relay == DEFAULT_RELAY) DEFAULT_RELAY_KEY else params["k"].orEmpty()
        val rec = LinkRecord(c.token, c.aSign, c.aDh, sign.priv, dh.priv, Proto.sas(c.aSign, c.aDh, sign.pub, dh.pub),
            relayUrl = relay, relayKey = relayKey)
        try {
            status = "Introducing this phone to the laptop"
            val body = Proto.sealPair(Proto.pairKey(dh, c.secret, c.aDh), dh.pub,
                JSONObject().put("sign_pub", Proto.b64u(sign.pub)).put("name", "${Build.MANUFACTURER} ${Build.MODEL}").toString())
            rpc("rv_post", JSONObject().put("p_token", c.token).put("p_dir", 0).put("p_body", body), relay, relayKey)
        } catch (e: RelayException) {
            status = null; error = "The relay does not know this code. It may have expired; run the pair command again."; return@launch
        } catch (e: Exception) {
            status = null; error = "Could not reach the relay. Check this phone's connection."; return@launch
        }
        val l = Link(rec, vault)
        status = "Waiting for the laptop to answer"
        val sas = withTimeoutOrNull(40_000) {
            val job = launch { l.run() }
            l.pairedSas.await().also { job.cancel() }
        }
        status = null
        if (sas == null) { error = "The laptop did not answer. Check that the pair command is still running; the code lasts ten minutes and works once."; return@launch }
        laptopSas = sas; vault.save(rec); pending = l
    }

    LaunchedEffect(code.value) { if (code.value.isNotBlank() && status == null && pending == null) pair(code.value) }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(20.dp)) {
        Text("Revenant", fontFamily = Dot, fontWeight = FontWeight.Black, fontSize = 44.sp, color = Ink, modifier = Modifier.padding(top = 24.dp))
        val p = pending
        when {
            p != null -> {
                Lede("Does the laptop show this code?")
                Monitor { Text(p.rec.sas.chunked(3).joinToString(" "), fontFamily = Dot, fontWeight = FontWeight.Black, fontSize = 56.sp, color = Phosphor, modifier = Modifier.fillMaxWidth(), textAlign = androidx.compose.ui.text.style.TextAlign.Center) }
                Body("The same digits on both screens mean the phone and the laptop agree on each other's keys, and nothing sat in between.")
                if (laptopSas != p.rec.sas) Text("The laptop reported $laptopSas, which does not match. Remove this link.", color = Arterial, fontWeight = FontWeight.Medium, modifier = Modifier.padding(top = 12.dp))
                Btn("The codes match") { p.rec.confirmed = true; p.save(); onLinked(Link(p.rec, vault)) }
                Btn("They differ, remove the link", ghost = true, danger = true) { vault.clear(); pending = null; code.value = "" }
            }
            status != null -> Lede(status!!)
            else -> {
                Lede("No laptop is linked to this phone.")
                Body("1. On the laptop, run  revenant pair\n2. Scan the code it shows.\n3. Check that both screens show the same six digits.")
                Btn("Scan the laptop's code", onClick = onScan)
                var paste by remember { mutableStateOf("") }
                Text("Or paste the pairing code", color = Mute, fontSize = 15.sp, modifier = Modifier.padding(top = 20.dp, bottom = 6.dp))
                Field(paste, { paste = it }, single = false)
                Btn("Link laptop", ghost = true) { if (paste.isNotBlank()) code.value = paste }
            }
        }
        error?.let { Text(it, color = Arterial, fontWeight = FontWeight.Medium, modifier = Modifier.padding(top = 16.dp)) }
    }
}

// ------------------------------------------------------------------ main

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun Main(link: Link, act: MainActivity, onUnlinked: () -> Unit) {
    val keyboardOpen = WindowInsets.isImeVisible
    var tab by remember { mutableStateOf("Pulse") }
    var notice by remember { mutableStateOf<Pair<String, Boolean>?>(null) }
    LaunchedEffect(link) { link.notices.collect { notice = it } }
    // Alerts that arrive while the app is open show as a notice too.
    val alertCount by AlertStore.items.collectAsState()
    var seenCount by remember { mutableStateOf(alertCount.size) }
    LaunchedEffect(alertCount.size) {
        if (alertCount.size > seenCount) alertCount.firstOrNull()?.let { notice = it.optString("text") to true }
        seenCount = alertCount.size
    }
    LaunchedEffect(notice) { if (notice != null) { delay(if (notice!!.second) 9000 else 5000); notice = null } }
    val say: (String, Boolean) -> Unit = { t, bad -> notice = t to bad }

    Column(Modifier.fillMaxSize()) {
        Box(Modifier.weight(1f)) {
            when (tab) {
                "Pulse" -> PulseScreen(link, act, say) { tab = it }
                "Shell" -> ShellScreen(link, say)
                "Files" -> FilesScreen(link)
                "Screen" -> ScreenView(link, act, say)
                "Record" -> RecordScreen(link, act)
                "Link" -> LinkScreen(link, act, onUnlinked)
            }
            notice?.let { (t, bad) ->
                Text(t, color = Paper, fontSize = 15.sp, modifier = Modifier.align(Alignment.BottomCenter).padding(16.dp)
                    .clip(RoundedCornerShape(14.dp)).background(if (bad) Arterial else Ink).padding(14.dp).fillMaxWidth())
            }
        }
        // The tab bar steps aside while the keyboard is up, so typing has the room.
        if (!keyboardOpen) Row(Modifier.fillMaxWidth().background(Paper).border(2.dp, Ink)) {
            for (t in listOf("Pulse", "Shell", "Files", "Screen", "Record", "Link")) {
                val on = t == tab
                Column(Modifier.weight(1f).clickable { tab = t }.padding(vertical = 2.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                    Box(Modifier.fillMaxWidth().height(4.dp).background(if (on) Vein else Color.Transparent))
                    Text(t, color = if (on) Ink else Mute, fontWeight = if (on) FontWeight.Bold else FontWeight.Medium, fontSize = 13.sp, maxLines = 1, modifier = Modifier.padding(vertical = 16.dp))
                }
            }
        }
    }
}

data class Rung(val key: String, val label: String, val hint: String, val op: String?, val verb: String,
                val done: String, val danger: Boolean = false, val args: JSONObject = JSONObject())

val RUNGS = listOf(
    Rung("awake", "Awake", "Session open, screen on", "power.wake", "wake it", "Awake. Holding it up for 30 minutes."),
    Rung("locked", "Locked", "Everything keeps running behind the lock screen", "power.lock", "lock", "Laptop locked."),
    Rung("asleep", "Asleep", "Unreachable until someone wakes it", "power.sleep", "put it to sleep", "Going to sleep."),
    Rung("hibernating", "Hibernating", "Saved to disk, draws no power", "power.hibernate", "hibernate", "Hibernating.", danger = true),
    Rung("off", "Off", "Shut down. Unsaved work is lost", "power.shutdown", "shut down", "Shutting down in 30 seconds.", danger = true, args = JSONObject().put("delay", 30)),
)
/** Asks the laptop for its RustDesk ID, then hands off to the RustDesk app. */
fun openDesktop(act: MainActivity, link: Link, scope: kotlinx.coroutines.CoroutineScope, say: (String, Boolean) -> Unit) = scope.launch {
    if (!link.alive.value) { say("The laptop is silent. Wake it first, then open its desktop.", true); return@launch }
    try {
        val res = link.command("desktop.info")
        val d = res.optJSONObject("data") ?: JSONObject()
        val id = d.optString("id")
        if (!res.optBoolean("ok") || !Regex("\\d{6,12}").matches(id)) { say(d.optString("error", "RustDesk is not set up on the laptop."), true); return@launch }
        val clip = act.getSystemService(android.content.ClipboardManager::class.java)
        clip.setPrimaryClip(android.content.ClipData.newPlainText("RustDesk ID", id))
        val intent = android.content.Intent(android.content.Intent.ACTION_VIEW, android.net.Uri.parse("rustdesk://connection/new/$id"))
        val launched = runCatching { act.startActivity(intent) }.isSuccess ||
            (act.packageManager.getLaunchIntentForPackage("com.carriez.flutter_hbb")?.let { act.startActivity(it); true } ?: false)
        say(if (!d.optBoolean("running")) "RustDesk ID $id copied. RustDesk is not running on the laptop, so start it there first."
            else if (launched) "RustDesk ID $id copied. Paste it if RustDesk asks." else "RustDesk ID $id copied, but the RustDesk app is not installed on this phone.", false)
    } catch (e: NoAnswer) { say("The laptop did not answer.", true) }
}

val EXTRAS = listOf(
    Rung("lockblank", "Lock and blank", "Locks, then turns the screen off. Use this when you leave", "power.lock", "lock and blank the screen", "Locked, screen off."),
    Rung("screen", "Screen off", "Display only. Stays awake and unlocked", "power.display_off", "turn the screen off", "Screen off."),
    Rung("restart", "Restart", "30 second grace, can be cancelled", "power.restart", "restart", "Restarting in 30 seconds.", danger = true, args = JSONObject().put("delay", 30)),
)

@OptIn(androidx.compose.foundation.ExperimentalFoundationApi::class)
@Composable
fun PulseScreen(link: Link, act: MainActivity, say: (String, Boolean) -> Unit, open: (String) -> Unit) {
    val ctx = androidx.compose.ui.platform.LocalContext.current
    val holdArea = remember { androidx.compose.foundation.relocation.BringIntoViewRequester() }
    val alive by link.alive.collectAsState()
    val relayDown by link.relayDown.collectAsState()
    val ev by link.vitals.collectAsState()
    val alarm by link.recordAlarm.collectAsState()
    val v = ev?.optJSONObject("v")?.takeIf { alive }
    val state = when { !alive -> "Silent"; v?.optBoolean("locked") == true -> "Locked"; else -> "Awake" }
    var target by remember { mutableStateOf<Rung?>(null) }
    var abortable by remember { mutableStateOf<String?>(null) }
    val scope = rememberCoroutineScope()
    var tick by remember { mutableStateOf(0L) }
    LaunchedEffect(Unit) { while (true) { tick = System.currentTimeMillis(); delay(1000) } }

    fun send(r: Rung) = scope.launch {
        if (r.danger && !act.confirmIdentity("Confirm: ${r.verb}")) return@launch
        val queued = !alive
        try {
            val res = link.command(r.op!!, r.args, ttl = if (queued) QUEUE_TTL else 60_000, wait = if (queued) 6000 else 15_000)
            if (res.optBoolean("ok") && r.key == "lockblank") runCatching { link.command("power.display_off") }
            if (res.optBoolean("ok")) {
                say(r.done + if (res.optJSONObject("data")?.optBoolean("simulated") == true) " (simulated)" else "", false)
                if (r.key == "off" || r.key == "restart") abortable = r.key.replace("off", "shutdown")
            } else say("The laptop could not ${r.verb}: ${res.optJSONObject("data")?.optString("error")}", true)
        } catch (e: NoAnswer) {
            say(if (queued) "Queued. The laptop carries this out if it checks in within 12 hours." else "Sent, but the laptop has not answered yet.", false)
        } catch (e: Exception) { say("Could not reach the relay. Nothing was sent.", true) }
        target = null
    }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(18.dp)) {
        val unseen by AlertStore.unseen.collectAsState()
        if (unseen > 0) {
            Text("$unseen new alert${if (unseen > 1) "s" else ""}. Tap to see what happened.", color = Paper, fontWeight = FontWeight.Bold,
                modifier = Modifier.fillMaxWidth().padding(bottom = 12.dp).clip(RoundedCornerShape(16.dp)).background(Arterial)
                    .clickable { open("Record") }.padding(16.dp))
        }
        Monitor {
            Text(link.rec.host.ifEmpty { "Linked laptop" }, color = PhosphorDim, fontSize = 15.sp)
            Trace(alive, tick)
            Text(state, fontFamily = Dot, fontWeight = FontWeight.Black, fontSize = 52.sp, color = if (alive) Phosphor else PhosphorDim)
            val sub = when {
                relayDown -> "This phone cannot reach the relay. Check your connection."
                alive -> "Pulse ${ago(link.rec.lastSeenAt)}" + (v?.optString("ssid")?.takeIf { it.isNotEmpty() && it != "null" }?.let { " on $it" } ?: "")
                link.rec.lastSeenAt > 0 -> "Last pulse ${ago(link.rec.lastSeenAt)}. It may be asleep, off or offline."
                else -> "No pulse yet. Is the agent running on the laptop?"
            }
            Text(sub, color = PhosphorDim, fontSize = 15.sp, modifier = Modifier.padding(top = 8.dp))
        }

        @Composable fun HoldArea() {
            Column(Modifier.bringIntoViewRequester(holdArea)) { target?.let { t ->
                val note = when {
                    t.key == "awake" && alive -> "It is already awake. Unlocking takes RustDesk or your hands on the laptop."
                    t.key == "awake" -> "Waking only works if the laptop checks in; on this laptop's sleep mode it usually cannot."
                    !alive -> "The laptop is silent. A queued command is carried out if it checks in within 12 hours."
                    t.key == "screen" -> "Only the display goes dark. Anyone at the laptop can still use it; Lock and blank is safer when you leave."
                    t.danger -> "Asks for your fingerprint first. Shutdown and restart wait 30 seconds and can be cancelled."
                    else -> null
                }
                note?.let { Body(it) }
                if (!(t.key == "awake" && alive)) HoldButton((if (alive) "Hold to " else "Hold to queue: ") + t.verb, danger = t.danger) { send(t) }
            } }
        }
        H2("Send it to")
        Column(Modifier.padding(start = 8.dp).border(width = 0.dp, color = Color.Transparent)) {
            for (r in RUNGS) {
                val isNow = r.label == state
                val picked = target?.key == r.key
                Row(Modifier.fillMaxWidth().clip(RoundedCornerShape(topEnd = 12.dp, bottomEnd = 12.dp))
                    .background(if (picked) Paper else Color.Transparent).clickable { buzz(ctx); target = if (picked) null else r }
                    .padding(vertical = 10.dp)) {
                    Box(Modifier.width(22.dp).padding(top = 12.dp)) {
                        Box(Modifier.width(if (picked) 18.dp else 12.dp).height(if (picked) 3.dp else 2.dp).background(Ink))
                        if (isNow) Box(Modifier.offset(x = (-6).dp, y = (-6).dp).size(14.dp).clip(RoundedCornerShape(7.dp)).background(Vein))
                    }
                    Column {
                        Row(verticalAlignment = Alignment.Bottom) {
                            Text(r.label, fontSize = 22.sp, fontWeight = if (isNow) FontWeight.Bold else FontWeight.Medium, color = Ink)
                            if (isNow) Text("  now", fontSize = 13.sp, fontWeight = FontWeight.Bold, color = Vein, modifier = Modifier.padding(bottom = 3.dp))
                        }
                        Text(r.hint, fontSize = 15.sp, color = Mute)
                    }
                }
            }
        }
        // The hold button appears right under whatever was picked: under the
        // ladder for a power state, under the tiles for a quick action.
        if (target != null && RUNGS.any { it.key == target?.key }) HoldArea()
        H2("Quick actions")
        val pick: (Rung) -> Unit = { r -> buzz(ctx); target = if (target?.key == r.key) null else r }
        TileRow(
            { Tile(EXTRAS[0].label, EXTRAS[0].hint, target?.key == "lockblank", it) { pick(EXTRAS[0]) } },
            { Tile(EXTRAS[1].label, EXTRAS[1].hint, target?.key == "screen", it) { pick(EXTRAS[1]) } })
        TileRow(
            { Tile("View desktop", "Live screen, tap to click. Unlocked only", false, it) { buzz(ctx); open("Screen") } },
            { Tile("RustDesk", "For the lock screen: sign in with your password", false, it) { buzz(ctx); openDesktop(act, link, scope, say) } })
        TileRow(
            { Tile("Laptop → phone", "Copy the laptop's clipboard here", false, it) { buzz(ctx); pullClipboard(act, link, scope, say) } },
            { Tile("Phone → laptop", "Send this phone's clipboard there", false, it) { buzz(ctx); pushClipboard(act, link, scope, say) } })
        TileRow({ Tile(EXTRAS[2].label, EXTRAS[2].hint, target?.key == "restart", it, danger = true) { pick(EXTRAS[2]) } }, null)

        if (target != null && RUNGS.none { it.key == target?.key }) HoldArea()
        // Only quick actions need a scroll; the ladder's button is already in view.
        LaunchedEffect(target) { if (target != null && RUNGS.none { it.key == target?.key }) { delay(50); holdArea.bringIntoView() } }
        abortable?.let { what ->
            Btn("Cancel $what", ghost = true) {
                abortable = null
                scope.launch {
                    val ok = runCatching { link.command("power.abort").optBoolean("ok") }.getOrDefault(false)
                    say(if (ok) "Cancelled the $what." else "The cancel did not get through.", !ok)
                }
            }
        }

        H2("Vitals")
        Chart {
            if (v == null) ChartRow("Readings", if (link.rec.lastSeenAt > 0) "Paused while the laptop is silent" else "Waiting for the first pulse")
            else {
                v.optJSONObject("battery")?.let { b -> ChartRow("Battery", "${b.optInt("pct")}%, ${if (b.optBoolean("plugged")) "on mains" else "on battery"}",
                    if (!b.optBoolean("plugged") && b.optInt("pct") < 20) Amber else Ink) }
                ChartRow("Processor", "${v.optDouble("cpu").toInt()}% busy")
                v.optJSONObject("mem")?.let { ChartRow("Memory", "${gb(it.optLong("used"))} of ${gb(it.optLong("total"))} GB") }
                v.optJSONObject("disk")?.let { ChartRow("Disk", "${gb(it.optLong("free"))} GB free") }
                val net = ev?.optJSONObject("net")?.optString("state")
                ChartRow("Network", v.optString("ssid").takeIf { it.isNotEmpty() && it != "null" } ?: "Connected" +
                    if (net == "captive") ", stuck at sign-in page" else "", if (net == "captive") Amber else Ink)
                ChartRow("Awake for", span(v.optLong("up_s")))
            }
            alarm?.let { ChartRow("Record", it, Arterial) } ?: run { if (link.rec.anchorN > 0) ChartRow("Record", "${link.rec.anchorN} entries, history consistent") }
        }
        if (v != null) {
            H2("Busiest processes")
            val procs = v.optJSONArray("procs")
            for (i in 0 until (procs?.length() ?: 0)) {
                val p = procs!!.getJSONObject(i)
                Row(Modifier.fillMaxWidth().padding(vertical = 6.dp)) {
                    Text(p.optString("name"), Modifier.weight(1f), fontSize = 15.sp, color = Ink, maxLines = 1)
                    Text("%.1f%%".format(p.optDouble("cpu")), Modifier.width(64.dp), fontSize = 15.sp, color = Mute)
                    Text("${gb(p.optLong("mem"))} GB", Modifier.width(64.dp), fontSize = 15.sp, color = Mute)
                }
                Box(Modifier.fillMaxWidth().height(1.dp).background(Rule))
            }
        }
        Spacer(Modifier.height(24.dp))
    }
}

/** A heartbeat that moves only when the laptop has actually checked in. */
@Composable
fun Trace(alive: Boolean, tick: Long) {
    val beat = floatArrayOf(0f, .06f, .11f, .06f, 0f, 0f, -.1f, .55f, 1f, .2f, -.38f, -.1f, 0f, 0f, 0f, .05f, .12f, .18f, .2f, .17f, .1f, .04f, 0f)
    val samples = remember { mutableStateListOf<Float>().apply { repeat(180) { add(0f) } } }
    val queue = remember { ArrayDeque<Float>() }
    LaunchedEffect(tick) { if (alive && queue.isEmpty()) beat.forEach { queue.addLast(it) } }
    LaunchedEffect(Unit) { while (true) { samples.removeAt(0); samples.add(queue.removeFirstOrNull() ?: 0f); delay(16) } }
    Canvas(Modifier.fillMaxWidth().height(92.dp).padding(vertical = 6.dp)) {
        val grid = Phosphor.copy(alpha = .09f)
        var x = 0f; while (x < size.width) { drawLine(grid, Offset(x, 0f), Offset(x, size.height)); x += 18.dp.toPx() }
        var y = 0f; while (y < size.height) { drawLine(grid, Offset(0f, y), Offset(size.width, y)); y += 18.dp.toPx() }
        val step = size.width / (samples.size - 1); val base = size.height * .68f; val amp = size.height * .56f
        val path = Path().apply { samples.forEachIndexed { i, s -> if (i == 0) moveTo(0f, base - s * amp) else lineTo(i * step, base - s * amp) } }
        drawPath(path, if (alive) Phosphor else PhosphorDim, style = Stroke(width = 2.dp.toPx()))
    }
}

// ------------------------------------------------------------------ shell

@Composable
fun ShellScreen(link: Link, say: (String, Boolean) -> Unit) {
    val alive by link.alive.collectAsState()
    val lines = remember { mutableStateListOf<Pair<String, Color>>() }
    var cwd by remember { mutableStateOf("PS >") }
    var input by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    val list = rememberLazyListState()
    LaunchedEffect(lines.size) { if (lines.isNotEmpty()) list.animateScrollToItem(lines.lastIndex) }

    fun exec() {
        val cmd = input.trim(); if (cmd.isEmpty() || busy) return
        if (!alive) { say("The laptop is silent. Shell commands are never queued.", true); return }
        input = ""; busy = true; lines.add("$cwd $cmd" to Color.White)
        scope.launch {
            try {
                val res = link.command("shell.exec", JSONObject().put("cmd", cmd), wait = 45_000)
                val d = res.optJSONObject("data") ?: JSONObject()
                if (!res.optBoolean("ok")) lines.add(d.optString("error", "Refused.") to Color(0xFFFFB4A8))
                else {
                    d.optString("out").takeIf { it.isNotEmpty() }?.let { lines.add(it to Phosphor) }
                    if (d.optBoolean("timed_out")) lines.add("(stopped: ran past its time limit)" to Color(0xFFFFB4A8))
                    else if (!d.isNull("code") && d.optInt("code") != 0) lines.add("(exit code ${d.optInt("code")})" to Color(0xFFFFB4A8))
                    d.optString("cwd").takeIf { it.isNotEmpty() }?.let { cwd = "PS $it>" }
                }
            } catch (e: NoAnswer) { lines.add("No answer from the laptop within 45 seconds." to Color(0xFFFFB4A8)) }
            catch (e: Exception) { lines.add("Could not reach the relay." to Color(0xFFFFB4A8)) }
            busy = false
        }
    }

    Column(Modifier.fillMaxSize().padding(18.dp)) {
        H1("Shell")
        Body("One PowerShell command at a time. Every command is signed by this phone and written to the laptop's record.")
        LazyColumn(Modifier.weight(1f).fillMaxWidth().padding(top = 12.dp).clip(RoundedCornerShape(18.dp)).background(Screen).padding(14.dp), state = list) {
            items(lines) { (t, c) -> Text(t, color = c, fontFamily = FontFamily.Monospace, fontSize = 13.sp) }
        }
        Text(cwd, color = Mute, fontFamily = FontFamily.Monospace, fontSize = 13.sp, modifier = Modifier.padding(top = 10.dp, bottom = 4.dp))
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(Modifier.weight(1f)) { Field(input, { input = it }, mono = true, onDone = ::exec) }
            Spacer(Modifier.width(8.dp))
            Text("Run", color = Paper, fontWeight = FontWeight.Bold, modifier = Modifier.clip(RoundedCornerShape(12.dp))
                .background(if (busy) Rule else Ink).clickable(enabled = !busy) { exec() }.padding(horizontal = 20.dp, vertical = 14.dp))
        }
    }
}

// ------------------------------------------------------------------ record

@Composable
fun RecordScreen(link: Link, act: MainActivity) {
    val alerts by AlertStore.items.collectAsState()
    LaunchedEffect(Unit) { AlertStore.markSeen(act) }
    val photos = remember { mutableStateMapOf<String, androidx.compose.ui.graphics.ImageBitmap?>() }
    var alertNote by remember { mutableStateOf<String?>(null) }
    val alive by link.alive.collectAsState()
    val alarm by link.recordAlarm.collectAsState()
    var verdict by remember { mutableStateOf("Open while the laptop is awake to load the record." to Ink) }
    val rows = remember { mutableStateListOf<Triple<String, String, Boolean>>() }
    val scope = rememberCoroutineScope()

    fun load() = scope.launch {
        if (!alive) { verdict = "The laptop is silent. The record loads when it is awake." to Ink; return@launch }
        verdict = "Loading and checking" to Ink
        try {
            val res = link.command("audit.tail", JSONObject().put("n", 60))
            val d = res.getJSONObject("data"); val arr = d.getJSONArray("entries")
            val entries = (0 until arr.length()).map { arr.getJSONObject(it) }
            val good = Proto.verifyChain(entries.map { Triple(it.getString("prev"), it.getString("b"), it.getString("h")) })
            rows.clear()
            entries.zip(good).reversed().forEach { (e, ok) ->
                val b = runCatching { org.json.JSONArray(e.getString("b")) }.getOrNull()
                val kind = b?.optString(2) ?: "unreadable"
                val data = b?.optJSONObject(3) ?: JSONObject()
                val what = when (kind) {
                    "cmd" -> "Command: ${data.optString("op")}" + (data.optJSONObject("args")?.optString("cmd")?.takeIf { it.isNotEmpty() }?.let { "  $it" } ?: "")
                    "reject" -> "Rejected an envelope: ${data.optString("why")}"
                    "cmd.refused" -> "Refused ${data.optString("op")}: ${data.optString("why")}"
                    "net.portal_login" -> "Redid the Wi-Fi sign-in"
                    "net" -> "Network went from ${data.optString("from")} to ${data.optString("to")}"
                    else -> kind
                }
                rows.add(Triple("${b?.optLong(1)?.let { stamp(it) } ?: ""}, entry ${b?.optInt(0)}", what, ok))
            }
            verdict = when {
                alarm != null -> "This is not the history this phone saw before. The record was rewritten." to Arterial
                good.all { it } && d.optBoolean("intact") -> "Chain intact. ${d.optInt("total")} entries, newest ${entries.size} re-checked on this phone." to Vein
                else -> "Chain broken. Something edited or removed history." to Arterial
            }
        } catch (e: Exception) { verdict = "The laptop did not answer." to Arterial }
    }
    LaunchedEffect(alive) { if (alive && rows.isEmpty()) load() }

    fun showPhoto(id: String) = scope.launch {
        if (!alive) { alertNote = "The laptop is silent. Photos stay on the laptop and load when it is awake."; return@launch }
        alertNote = "Fetching the photo"
        try {
            val res = link.command("alert.photo", JSONObject().put("id", id), wait = 20_000)
            val d = res.optJSONObject("data") ?: JSONObject()
            if (!res.optBoolean("ok")) { alertNote = d.optString("error", "The laptop refused."); return@launch }
            val bytes = Proto.b64uDec(d.getString("img"))
            photos[id] = android.graphics.BitmapFactory.decodeByteArray(bytes, 0, bytes.size)?.asImageBitmap()
            alertNote = null
        } catch (e: Exception) { alertNote = "The laptop did not answer." }
    }

    LazyColumn(Modifier.fillMaxSize().padding(horizontal = 18.dp)) {
        item {
            H1("Alerts")
            Body("Wrong passwords, USB drives and unknown Wi-Fi, reported by the laptop. Photos stay on the laptop until you open them here, through the sealed session.")
            if (alerts.isEmpty()) Text("No alerts yet.", color = Mute, modifier = Modifier.padding(top = 12.dp))
            alertNote?.let { Text(it, color = Mute, fontWeight = FontWeight.Bold, modifier = Modifier.padding(top = 10.dp)) }
        }
        items(alerts.take(20)) { a ->
            val id = a.optString("id")
            Column(Modifier.fillMaxWidth().padding(top = 12.dp).clip(RoundedCornerShape(14.dp)).background(Paper).padding(14.dp)) {
                Text(stamp(a.optLong("ts")), color = Mute, fontSize = 13.sp)
                Text(a.optString("text"), color = if (a.optString("kind") == "test") Ink else Arterial, fontWeight = FontWeight.Medium)
                if (a.optBoolean("photo")) {
                    val img = photos[id]
                    if (img != null) androidx.compose.foundation.Image(img, "Webcam photo", Modifier.padding(top = 10.dp).fillMaxWidth().clip(RoundedCornerShape(10.dp)))
                    else Chip("View photo") { showPhoto(id) }
                }
            }
        }
        item {
            Btn("Send a test alert", ghost = true) {
                scope.launch {
                    if (!alive) { alertNote = "The laptop is silent."; return@launch }
                    alertNote = "Asking the laptop to raise a test alert, with a webcam photo"
                    alertNote = runCatching { link.command("alert.test", wait = 20_000) }.fold(
                        { if (it.optBoolean("ok")) "Sent. It appears above in a few seconds." else it.optJSONObject("data")?.optString("error") },
                        { "The laptop did not answer." })
                }
            }
            Spacer(Modifier.height(20.dp))
            H1("Record")
            Body("Everything the laptop did or refused, each entry chained to the one before by its hash. This phone re-checks every link.")
            Text(verdict.first, color = verdict.second, fontWeight = FontWeight.Bold, modifier = Modifier.padding(vertical = 12.dp))
            Btn("Load again", ghost = true) { load() }
            Spacer(Modifier.height(12.dp))
        }
        items(rows) { (whenText, what, ok) ->
            Row(Modifier.padding(vertical = 6.dp)) {
                Box(Modifier.padding(top = 6.dp, end = 12.dp).size(10.dp).clip(RoundedCornerShape(5.dp)).background(if (ok) Vein else Arterial))
                Column {
                    Text(whenText, color = Mute, fontSize = 13.sp)
                    Text(what, color = if (what.startsWith("Rejected") || what.startsWith("Refused")) Arterial else Ink, fontWeight = FontWeight.Medium)
                }
            }
        }
    }
}

// ------------------------------------------------------------------ link

@Composable
fun LinkScreen(link: Link, act: MainActivity, onUnlinked: () -> Unit) {
    val scope = rememberCoroutineScope()
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(18.dp)) {
        H1("Link")
        Chart {
            ChartRow("Laptop", link.rec.host.ifEmpty { "not yet known" })
            ChartRow("Linked", stamp(link.rec.linkedAt))
            ChartRow("Pairing code", link.rec.sas.chunked(3).joinToString(" "))
            ChartRow("This phone's key", link.signFp)
            ChartRow("Laptop's key", link.laptopFp)
            ChartRow("Session keys", if (link.session != null) "fresh for this session, never stored" else "none open")
            ChartRow("Keys kept", "encrypted by this phone's keystore")
            ChartRow("Relay", link.rec.relayUrl.removePrefix("https://") + if (link.rec.relayUrl == DEFAULT_RELAY) " (shared)" else " (own)")
        }
        Body("The relay stores sealed envelopes and nothing else. It never holds a key, and cannot read or forge a command.")
        HoldButton("Hold to unlink this phone", danger = true) {
            scope.launch {
                if (!act.confirmIdentity("Unlink this phone")) return@launch
                runCatching { link.command("link.revoke", wait = 4000) }
                onUnlinked()
            }
        }
    }
}

// ------------------------------------------------------------------ pieces

@Composable fun H1(t: String) = Text(t, fontSize = 32.sp, fontWeight = FontWeight.Bold, color = Ink, modifier = Modifier.padding(top = 8.dp, bottom = 10.dp))
@Composable fun H2(t: String) = Text(t, fontSize = 17.sp, fontWeight = FontWeight.Bold, color = Ink, modifier = Modifier.padding(top = 28.dp, bottom = 10.dp))
@Composable fun Lede(t: String) = Text(t, fontSize = 22.sp, fontWeight = FontWeight.Medium, color = Ink, modifier = Modifier.padding(vertical = 16.dp))
@Composable fun Body(t: String) = Text(t, fontSize = 15.sp, color = Mute, modifier = Modifier.padding(top = 10.dp))

@Composable
fun Monitor(content: @Composable ColumnScope.() -> Unit) =
    Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(26.dp)).background(Screen).padding(20.dp), content = content)

@Composable
fun Chart(content: @Composable ColumnScope.() -> Unit) =
    Column(Modifier.fillMaxWidth().padding(top = 2.dp)) { Box(Modifier.fillMaxWidth().height(2.dp).background(Ink)); content() }

@Composable
fun ChartRow(term: String, value: String, tone: Color = Ink) {
    Row(Modifier.fillMaxWidth().padding(vertical = 9.dp)) {
        Text(term, color = Mute, fontSize = 15.sp)
        Text(value, color = tone, fontWeight = FontWeight.Medium, modifier = Modifier.weight(1f).padding(start = 8.dp), textAlign = androidx.compose.ui.text.style.TextAlign.End)
    }
    Box(Modifier.fillMaxWidth().height(1.dp).background(Rule))
}

@Composable
fun Btn(t: String, ghost: Boolean = false, danger: Boolean = false, onClick: () -> Unit) {
    val edge = if (danger) Arterial else Ink
    Text(t, color = if (ghost) edge else Paper, fontWeight = FontWeight.Bold, fontSize = 17.sp,
        textAlign = androidx.compose.ui.text.style.TextAlign.Center,
        modifier = Modifier.padding(top = 12.dp).fillMaxWidth().clip(RoundedCornerShape(24.dp))
            .background(if (ghost) Color.Transparent else Ink).border(2.dp, edge, RoundedCornerShape(24.dp))
            .clickable(onClick = onClick).padding(vertical = 15.dp))
}

/**
 * Press and hold for 0.8 s: the bar fills while you hold, the phone ticks when
 * you start and pulses when it fires. Letting go early cancels.
 */
@Composable
fun HoldButton(t: String, danger: Boolean = false, onHeld: () -> Unit) {
    val ctx = androidx.compose.ui.platform.LocalContext.current
    val action by rememberUpdatedState(onHeld)
    val fill = remember { androidx.compose.animation.core.Animatable(0f) }
    val scope = rememberCoroutineScope()
    Box(Modifier.padding(top = 14.dp).fillMaxWidth().clip(RoundedCornerShape(28.dp)).background(Ink)
        .pointerInput(Unit) {
            detectTapGestures(onPress = {
                buzz(ctx)
                val run = scope.launch {
                    fill.snapTo(0f)
                    fill.animateTo(1f, androidx.compose.animation.core.tween(800, easing = androidx.compose.animation.core.LinearEasing))
                    buzz(ctx, strong = true)
                    action()
                }
                tryAwaitRelease()
                if (run.isActive) run.cancel()
                scope.launch { fill.animateTo(0f, androidx.compose.animation.core.tween(150)) }
            })
        }) {
        Box(Modifier.matchParentSize()) {
            Box(Modifier.fillMaxHeight().fillMaxWidth(fill.value).background(if (danger) Arterial else Vein))
        }
        Text(t, color = Paper, fontWeight = FontWeight.Bold, fontSize = 17.sp, textAlign = androidx.compose.ui.text.style.TextAlign.Center,
            modifier = Modifier.fillMaxWidth().padding(vertical = 18.dp))
    }
}

/** Two tiles side by side, the same height. */
@Composable
fun TileRow(a: @Composable (Modifier) -> Unit, b: (@Composable (Modifier) -> Unit)?) {
    Row(Modifier.fillMaxWidth().height(IntrinsicSize.Min).padding(bottom = 10.dp), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
        a(Modifier.weight(1f).fillMaxHeight())
        if (b != null) b(Modifier.weight(1f).fillMaxHeight()) else Spacer(Modifier.weight(1f))
    }
}

@Composable
fun Tile(title: String, hint: String, selected: Boolean, modifier: Modifier, danger: Boolean = false, onClick: () -> Unit) {
    val edge = if (danger) Arterial else Ink
    Column(modifier.clip(RoundedCornerShape(16.dp)).background(Paper)
        .border(if (selected) 2.dp else 1.dp, if (selected) edge else Rule, RoundedCornerShape(16.dp))
        .clickable(onClick = onClick).padding(14.dp)) {
        Text(title, fontWeight = FontWeight.Bold, fontSize = 16.sp, color = if (danger) Arterial else Ink)
        Text(hint, fontSize = 13.sp, color = Mute, modifier = Modifier.padding(top = 3.dp))
    }
}

@Composable
fun Field(value: String, onChange: (String) -> Unit, single: Boolean = true, mono: Boolean = false, onDone: () -> Unit = {}) {
    BasicTextField(value, onChange, singleLine = single, minLines = if (single) 1 else 3,
        textStyle = TextStyle(color = Ink, fontSize = 16.sp, fontFamily = if (mono || !single) FontFamily.Monospace else FontFamily.Default),
        cursorBrush = SolidColor(Vein),
        keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, imeAction = if (single) ImeAction.Send else ImeAction.Default),
        keyboardActions = KeyboardActions(onSend = { onDone() }),
        modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).background(Paper).border(2.dp, Ink, RoundedCornerShape(12.dp)).padding(14.dp))
}

fun gb(b: Long) = if (b > 1e11) "%.0f".format(b / 1073741824.0) else "%.1f".format(b / 1073741824.0)
fun span(s: Long): String { val h = s / 3600; val m = (s % 3600) / 60; return if (h >= 48) "${h / 24} days" else if (h > 0) "$h h $m min" else "$m min" }
fun stamp(ms: Long): String = DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.MEDIUM).format(Date(ms))
fun ago(ms: Long): String { val s = (System.currentTimeMillis() - ms) / 1000; return if (s < 90) "$s s ago" else if (s < 5400) "${s / 60} min ago" else "at ${stamp(ms)}" }

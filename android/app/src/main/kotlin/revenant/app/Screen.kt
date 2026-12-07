package revenant.app

import android.content.pm.ActivityInfo
import android.graphics.BitmapFactory
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import revenant.protocol.Proto

/**
 * Screen view of the unlocked laptop: a fresh screenshot about every second
 * or two through the sealed session. Tap to click, long-press for a right
 * click, double-tap to double-click. The lock screen stays with RustDesk.
 */
@OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)
@Composable
fun ScreenView(link: Link, act: MainActivity, say: (String, Boolean) -> Unit) {
    val ctx = LocalContext.current
    val alive by link.alive.collectAsState()
    var frame by remember { mutableStateOf<ImageBitmap?>(null) }
    var status by remember { mutableStateOf("Starting") }
    var locked by remember { mutableStateOf(false) }
    var running by remember { mutableStateOf(true) }
    var landscape by remember { mutableStateOf(false) }
    var typed by remember { mutableStateOf("") }
    val scope = rememberCoroutineScope()

    DisposableEffect(Unit) {
        onDispose { link.fast = false; act.requestedOrientation = ActivityInfo.SCREEN_ORIENTATION_PORTRAIT }
    }

    LaunchedEffect(running, alive, landscape) {
        link.fast = running && alive
        if (!alive) status = "The laptop is silent."
        while (running && alive) {
            val t0 = System.currentTimeMillis()
            try {
                val res = link.command("screen.frame", JSONObject().put("width", if (landscape) 1280 else 1024), wait = 15_000)
                val d = res.optJSONObject("data") ?: JSONObject()
                if (res.optBoolean("ok")) {
                    val bytes = Proto.b64uDec(d.getString("img"))
                    frame = withContext(Dispatchers.Default) { BitmapFactory.decodeByteArray(bytes, 0, bytes.size)?.asImageBitmap() }
                    locked = false
                    status = "Live, %.1f s per frame".format((System.currentTimeMillis() - t0) / 1000.0)
                } else {
                    locked = d.optString("code") == "locked"
                    status = d.optString("error", "The laptop refused.")
                    delay(3000)
                }
            } catch (e: NoAnswer) { status = "The laptop stopped answering."; delay(2000) }
            catch (e: Exception) { status = "Could not reach the relay."; delay(3000) }
        }
        if (!running) status = "Paused"
    }

    fun input(args: JSONObject) = scope.launch {
        try {
            val res = link.command("screen.input", args, wait = 8000)
            if (!res.optBoolean("ok")) say(res.optJSONObject("data")?.optString("error") ?: "Input refused.", true)
        } catch (e: Exception) { say("That input did not get through.", true) }
    }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(14.dp)) {
        Row(verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
            Text(status, Modifier.weight(1f), color = Mute, fontSize = 14.sp)
            Chip(if (running) "Pause" else "Resume") { running = !running }
            Spacer(Modifier.width(6.dp))
            Chip(if (landscape) "Portrait" else "Landscape") {
                landscape = !landscape
                act.requestedOrientation = if (landscape) ActivityInfo.SCREEN_ORIENTATION_SENSOR_LANDSCAPE else ActivityInfo.SCREEN_ORIENTATION_PORTRAIT
            }
        }
        Spacer(Modifier.height(10.dp))
        if (locked) {
            Monitor {
                Text("Locked", fontFamily = Dot, fontWeight = FontWeight.Black, fontSize = 40.sp, color = Phosphor)
                Text("Windows keeps the lock screen out of reach of ordinary programs. Sign in with RustDesk; the view picks up again once the desktop is unlocked.",
                    color = PhosphorDim, fontSize = 15.sp, modifier = Modifier.padding(top = 8.dp))
            }
            Btn("Open RustDesk") { openDesktop(act, link, scope, say) }
        }
        frame?.let { img ->
            Image(img, "Laptop screen", contentScale = ContentScale.FillBounds,
                modifier = Modifier.fillMaxWidth().aspectRatio(img.width.toFloat() / img.height)
                    .clip(RoundedCornerShape(10.dp)).border(2.dp, Ink, RoundedCornerShape(10.dp))
                    .pointerInput(img.width, img.height) {
                        fun at(kind: String, o: androidx.compose.ui.geometry.Offset) = JSONObject().put("kind", kind)
                            .put("x", (o.x / size.width).toDouble()).put("y", (o.y / size.height).toDouble())
                        detectTapGestures(
                            onTap = { buzz(ctx); input(at("click", it)) },
                            onDoubleTap = { buzz(ctx); input(at("double", it)) },
                            onLongPress = { buzz(ctx, strong = true); input(at("right", it)) },
                        )
                    })
        }
        Body("Tap to click, double-tap to double-click, long-press to right-click. The red ring is the laptop's pointer.")

        H2("Keys")
        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Chip("Scroll up") { input(JSONObject().put("kind", "scroll").put("dy", 3)) }
            Chip("Scroll down") { input(JSONObject().put("kind", "scroll").put("dy", -3)) }
            for ((label, key) in listOf("Enter" to "enter", "Backspace" to "backspace", "Esc" to "esc", "Tab" to "tab",
                    "Win" to "win", "Alt+Tab" to "alt+tab", "Ctrl+C" to "ctrl+c", "Ctrl+V" to "ctrl+v", "Ctrl+Z" to "ctrl+z")) {
                Chip(label) { buzz(ctx); input(JSONObject().put("kind", "key").put("key", key)) }
            }
        }
        H2("Type on the laptop")
        Row(verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
            Box(Modifier.weight(1f)) { Field(typed, { typed = it }, onDone = {
                if (typed.isNotEmpty()) { input(JSONObject().put("kind", "text").put("text", typed)); typed = "" }
            }) }
            Spacer(Modifier.width(8.dp))
            Chip("Send") { if (typed.isNotEmpty()) { input(JSONObject().put("kind", "text").put("text", typed)); typed = "" } }
        }
        Body("Typed text goes straight to whatever window has focus. It is never written to the laptop's record.")
        Spacer(Modifier.height(24.dp))
    }
}

@Composable
fun Chip(t: String, onClick: () -> Unit) =
    Text(t, color = Ink, fontWeight = FontWeight.Bold, fontSize = 14.sp,
        modifier = Modifier.clip(RoundedCornerShape(18.dp)).background(Paper).border(1.dp, Rule, RoundedCornerShape(18.dp))
            .clickable(onClick = onClick).padding(horizontal = 14.dp, vertical = 9.dp))

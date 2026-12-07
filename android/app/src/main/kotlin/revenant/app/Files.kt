package revenant.app

import android.content.ContentValues
import android.content.Context
import android.net.Uri
import android.provider.MediaStore
import android.provider.OpenableColumns
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import revenant.protocol.Proto
import java.io.ByteArrayOutputStream

private const val CHUNK = 48 * 1024
private const val MAX = 25L * 1024 * 1024

data class Entry(val name: String, val dir: Boolean, val size: Long, val path: String, val up: Boolean = false)

fun fileSize(b: Long) = when { b < 1024 -> "$b B"; b < 1048576 -> "${b / 1024} KB"; else -> "%.1f MB".format(b / 1048576.0) }

/** Saves bytes into the phone's Downloads folder (Android 10+, no permission needed). */
private fun saveToDownloads(ctx: Context, name: String, data: ByteArray) {
    val values = ContentValues().apply {
        put(MediaStore.Downloads.DISPLAY_NAME, name)
        put(MediaStore.Downloads.RELATIVE_PATH, "Download/Revenant")
    }
    val uri = ctx.contentResolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values) ?: error("could not create the file")
    ctx.contentResolver.openOutputStream(uri)!!.use { it.write(data) }
}

private fun nameOf(ctx: Context, uri: Uri): String =
    ctx.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use {
        if (it.moveToFirst()) it.getString(0) else null
    } ?: "file"

@Composable
fun FilesScreen(link: Link) {
    val ctx = LocalContext.current
    val alive by link.alive.collectAsState()
    val scope = rememberCoroutineScope()
    var path by remember { mutableStateOf("") }
    val entries = remember { mutableStateListOf<Entry>() }
    var status by remember { mutableStateOf("" to Mute) }
    var busy by remember { mutableStateOf(false) }

    fun load(p: String) = scope.launch {
        if (!alive) { status = "The laptop is silent. Files load when it is awake." to Mute; return@launch }
        try {
            val res = link.command("file.list", JSONObject().put("path", p))
            val d = res.optJSONObject("data") ?: JSONObject()
            if (!res.optBoolean("ok")) { status = d.optString("error", "Could not open that folder.") to Arterial; return@launch }
            path = d.optString("path")
            entries.clear()
            if (path.isNotEmpty()) entries.add(Entry("Up one level", true, 0, d.optString("parent"), up = true))
            val arr = d.getJSONArray("entries")
            for (i in 0 until arr.length()) arr.getJSONObject(i).let {
                entries.add(Entry(it.optString("name"), it.optBoolean("dir"), it.optLong("size"), it.optString("path")))
            }
            status = (if (d.optBoolean("more")) "Showing the first 300 items." else if (arr.length() == 0) "This folder is empty." else "") to Mute
        } catch (e: Exception) { status = "The laptop did not answer." to Arterial }
    }

    /** Fetches piece by piece, checks the SHA-256 the laptop reported, then saves. */
    fun pull(e: Entry) = scope.launch {
        if (busy) return@launch
        if (e.size > MAX) { status = "${e.name} is over the 25 MB limit." to Arterial; return@launch }
        busy = true
        try {
            val out = ByteArrayOutputStream(); var offset = 0L; var sha = ""
            while (true) {
                val res = link.command("file.read", JSONObject().put("path", e.path).put("offset", offset), wait = 30_000)
                val d = res.optJSONObject("data") ?: JSONObject()
                if (!res.optBoolean("ok")) error(d.optString("error", "the laptop refused"))
                val chunk = Proto.b64uDec(d.optString("data")); out.write(chunk); offset += chunk.size
                if (d.has("sha256")) sha = d.getString("sha256")
                status = "Fetching ${e.name}: ${100 * offset / maxOf(1, d.optLong("size"))}%" to Mute
                if (d.optBoolean("eof")) break
                if (chunk.isEmpty()) error("the file changed while it was being read")
            }
            val bytes = out.toByteArray()
            if (sha.isNotEmpty() && Proto.hex(Proto.sha256(bytes)) != sha) error("the copy does not match the original")
            withContext(Dispatchers.IO) { saveToDownloads(ctx, e.name, bytes) }
            status = "Saved ${e.name} to Downloads/Revenant. Checksum matches." to Vein
        } catch (ex: NoAnswer) { status = "Could not fetch ${e.name}: the laptop stopped answering." to Arterial }
        catch (ex: Exception) { status = "Could not fetch ${e.name}: ${ex.message}." to Arterial }
        busy = false
    }

    fun push(uri: Uri) = scope.launch {
        if (busy) return@launch
        if (!alive) { status = "The laptop is silent. Files are never queued." to Arterial; return@launch }
        busy = true
        val name = nameOf(ctx, uri)
        try {
            val buf = withContext(Dispatchers.IO) { ctx.contentResolver.openInputStream(uri)!!.use { it.readBytes() } }
            if (buf.size > MAX) error("it is over the 25 MB limit")
            val sha = Proto.hex(Proto.sha256(buf)); var offset = 0; var saved = ""
            do {
                val end = minOf(buf.size, offset + CHUNK)
                val res = link.command("file.write", JSONObject().put("name", name).put("offset", offset)
                    .put("data", Proto.b64u(buf.copyOfRange(offset, end))).put("final", end >= buf.size).put("sha256", sha), wait = 30_000)
                val d = res.optJSONObject("data") ?: JSONObject()
                if (!res.optBoolean("ok")) error(d.optString("error", "the laptop refused"))
                saved = d.optString("saved"); offset = end
                status = "Sending $name: ${100 * offset / maxOf(1, buf.size)}%" to Mute
            } while (offset < buf.size)
            status = "Sent. The laptop saved it as $saved." to Vein
        } catch (ex: NoAnswer) { status = "Could not send $name: the laptop stopped answering." to Arterial }
        catch (ex: Exception) { status = "Could not send $name: ${ex.message}." to Arterial }
        busy = false
    }

    val picker = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { it?.let(::push) }
    LaunchedEffect(alive) { if (alive && entries.isEmpty()) load("") }

    LazyColumn(Modifier.fillMaxSize().padding(horizontal = 18.dp)) {
        item {
            H1("Files")
            Body("Only the folders shared in the laptop's settings are reachable. Files up to 25 MB travel in pieces through the sealed session and are checked against their checksum.")
            Text(path.ifEmpty { "Shared folders" }, color = Mute, fontFamily = FontFamily.Monospace, fontSize = 13.sp, modifier = Modifier.padding(top = 14.dp, bottom = 6.dp))
            Box(Modifier.fillMaxWidth().height(2.dp).background(Ink))
        }
        items(entries) { e ->
            Row(Modifier.fillMaxWidth().clickable { if (e.dir) load(e.path) else pull(e) }.padding(vertical = 13.dp)) {
                Text(e.name + if (e.dir && !e.up) "/" else "", Modifier.weight(1f), color = Ink,
                    fontWeight = if (e.dir) FontWeight.Bold else FontWeight.Normal)
                if (!e.dir) Text(fileSize(e.size), color = Mute, fontSize = 15.sp)
            }
            Box(Modifier.fillMaxWidth().height(1.dp).background(Rule))
        }
        item {
            if (status.first.isNotEmpty()) Text(status.first, color = status.second, fontWeight = FontWeight.Bold, modifier = Modifier.padding(top = 14.dp))
            Btn("Send a file to the laptop", ghost = true) { picker.launch("*/*") }
            Btn("Reload", ghost = true) { load(path) }
            Spacer(Modifier.height(24.dp))
        }
    }
}

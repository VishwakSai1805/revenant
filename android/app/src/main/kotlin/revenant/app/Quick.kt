package revenant.app

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.VibrationEffect
import android.os.Vibrator
import android.os.VibratorManager
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch
import org.json.JSONObject

/** A short tick when a hold starts, a firm pulse when it fires. */
fun buzz(ctx: Context, strong: Boolean = false) {
    val v = if (Build.VERSION.SDK_INT >= 31) ctx.getSystemService(VibratorManager::class.java)?.defaultVibrator
            else @Suppress("DEPRECATION") ctx.getSystemService(Vibrator::class.java)
    if (v == null || !v.hasVibrator()) return
    v.vibrate(if (strong) VibrationEffect.createOneShot(60, VibrationEffect.DEFAULT_AMPLITUDE)
              else VibrationEffect.createPredefined(VibrationEffect.EFFECT_TICK))
}

/** Copies the laptop's clipboard text onto this phone's clipboard. */
fun pullClipboard(act: MainActivity, link: Link, scope: CoroutineScope, say: (String, Boolean) -> Unit) = scope.launch {
    if (!link.alive.value) { say("The laptop is silent. Clipboard sync needs it awake.", true); return@launch }
    try {
        val res = link.command("clip.get")
        val d = res.optJSONObject("data") ?: JSONObject()
        if (!res.optBoolean("ok")) { say(d.optString("error", "The laptop refused."), true); return@launch }
        val text = d.optString("text")
        if (text.isEmpty()) { say("The laptop's clipboard has no text.", false); return@launch }
        act.getSystemService(ClipboardManager::class.java).setPrimaryClip(ClipData.newPlainText("From laptop", text))
        say("Copied ${text.length} characters from the laptop.", false)
    } catch (e: NoAnswer) { say("The laptop did not answer.", true) }
    catch (e: Exception) { say("Could not reach the relay.", true) }
}

/** Puts this phone's clipboard text onto the laptop's clipboard. */
fun pushClipboard(act: MainActivity, link: Link, scope: CoroutineScope, say: (String, Boolean) -> Unit) = scope.launch {
    if (!link.alive.value) { say("The laptop is silent. Clipboard sync needs it awake.", true); return@launch }
    val clip = act.getSystemService(ClipboardManager::class.java).primaryClip
    val text = clip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(act)?.toString().orEmpty()
    if (text.isEmpty()) { say("This phone's clipboard has no text.", false); return@launch }
    if (text.length > 50_000) { say("That is over 50,000 characters; send it as a file instead.", true); return@launch }
    try {
        val res = link.command("clip.set", JSONObject().put("text", text))
        if (res.optBoolean("ok")) say("Sent ${text.length} characters. Paste on the laptop with Ctrl+V.", false)
        else say(res.optJSONObject("data")?.optString("error") ?: "The laptop refused.", true)
    } catch (e: NoAnswer) { say("The laptop did not answer.", true) }
    catch (e: Exception) { say("Could not reach the relay.", true) }
}

package revenant.app

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import kotlinx.coroutines.flow.MutableStateFlow
import org.json.JSONArray
import org.json.JSONObject
import revenant.protocol.Proto
import java.util.concurrent.TimeUnit

/** True while the app is on screen, so the background check stays out of its way. */
object AppState { @Volatile var foreground = false }

/** The last 50 alerts, kept on the phone. Shared by the app and the background check. */
object AlertStore {
    private const val KEY = "alerts"
    val items = MutableStateFlow<List<JSONObject>>(emptyList())
    val unseen = MutableStateFlow(0)

    private fun prefs(ctx: Context) = ctx.getSharedPreferences("revenant_alerts", Context.MODE_PRIVATE)

    @Synchronized fun load(ctx: Context) {
        val arr = runCatching { JSONArray(prefs(ctx).getString(KEY, "[]")) }.getOrDefault(JSONArray())
        items.value = (0 until arr.length()).map { arr.getJSONObject(it) }
        unseen.value = prefs(ctx).getInt("unseen", 0)
    }

    @Synchronized fun add(ctx: Context, ev: JSONObject) {
        load(ctx)
        if (items.value.any { it.optString("id") == ev.optString("id") }) return
        val entry = JSONObject().put("id", ev.optString("id")).put("kind", ev.optString("kind"))
            .put("text", ev.optString("text")).put("photo", ev.optBoolean("photo")).put("ts", ev.optLong("ts", System.currentTimeMillis()))
        val list = (listOf(entry) + items.value).take(50)
        prefs(ctx).edit().putString(KEY, JSONArray(list).toString()).putInt("unseen", unseen.value + 1).commit()
        items.value = list; unseen.value += 1
    }

    @Synchronized fun markSeen(ctx: Context) {
        prefs(ctx).edit().putInt("unseen", 0).commit(); unseen.value = 0
    }
}

object Notifier {
    private const val CHANNEL = "alerts"

    fun alert(ctx: Context, ev: JSONObject) {
        if (AppState.foreground) return   // the app shows it in its own banner
        if (ContextCompat.checkSelfPermission(ctx, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) return
        val nm = ctx.getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(CHANNEL, "Laptop alerts", NotificationManager.IMPORTANCE_HIGH))
        val open = PendingIntent.getActivity(ctx, 0, Intent(ctx, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val title = when (ev.optString("kind")) {
            "failed_login" -> "Wrong password on your laptop"
            "usb" -> "USB drive plugged into your laptop"
            "wifi" -> "Laptop joined an unknown network"
            else -> "Revenant alert"
        }
        nm.notify(ev.optString("id").hashCode(), NotificationCompat.Builder(ctx, CHANNEL)
            .setSmallIcon(R.drawable.ic_stat_pulse).setContentTitle(title)
            .setContentText(ev.optString("text") + if (ev.optBoolean("photo")) " Photo taken." else "")
            .setPriority(NotificationCompat.PRIORITY_HIGH).setAutoCancel(true).setContentIntent(open).build())
    }
}

/**
 * Every 15 minutes while the app is closed: one fetch from the relay. Alerts
 * arrive under the long-term keys, so no session is needed to read them.
 * Fifteen minutes is the shortest interval Android allows for this.
 */
class AlertWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) {
    override suspend fun doWork(): Result {
        if (AppState.foreground) return Result.success()
        Proto.curves = BcCurves
        val vault = Vault(applicationContext)
        val rec = vault.load()?.takeIf { it.confirmed } ?: return Result.success()
        return runCatching { Link(rec, vault).pollOnce() }.fold({ Result.success() }, { Result.retry() })
    }

    companion object {
        fun schedule(ctx: Context) {
            val req = PeriodicWorkRequestBuilder<AlertWorker>(15, TimeUnit.MINUTES)
                .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build()).build()
            WorkManager.getInstance(ctx).enqueueUniquePeriodicWork("revenant-alerts", ExistingPeriodicWorkPolicy.KEEP, req)
        }
    }
}

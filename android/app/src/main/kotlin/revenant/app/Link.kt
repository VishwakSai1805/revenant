package revenant.app

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.json.JSONObject
import revenant.protocol.Proto
import java.net.HttpURLConnection
import java.net.URL
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

/** The shared relay. A laptop on a self-hosted relay sends its own in the pairing code. */
const val DEFAULT_RELAY = "https://lizohvyhwrrasagxsgom.supabase.co"
const val DEFAULT_RELAY_KEY = "sb_publishable_3sspLOuFb1XKz5IyYlEmLA_e36sMLzS"
const val ALIVE_MS = 12_000L
const val QUEUE_TTL = 12 * 3600 * 1000L
private const val SESSION_MAX_MS = 30 * 60 * 1000L

/** Ops the agent accepts without a session: they must work while it sleeps. */
val STATIC_OPS = setOf("session.open", "ping", "link.revoke", "power.wake", "power.lock", "power.sleep",
    "power.hibernate", "power.shutdown", "power.restart", "power.abort", "power.display_off")

class RelayException(val status: Int, msg: String) : Exception(msg)
class NoAnswer : Exception("no answer yet")
private class Resession : Exception("session ended")

suspend fun rpc(fn: String, payload: JSONObject, relay: String = DEFAULT_RELAY, key: String = DEFAULT_RELAY_KEY): String = withContext(Dispatchers.IO) {
    if (!relay.startsWith("https://")) throw RelayException(0, "relay must use https")
    val c = URL("${relay.trimEnd('/')}/rest/v1/rpc/$fn").openConnection() as HttpURLConnection
    try {
        c.requestMethod = "POST"; c.doOutput = true; c.connectTimeout = 10_000; c.readTimeout = 15_000
        c.setRequestProperty("apikey", key); c.setRequestProperty("Content-Type", "application/json")
        c.outputStream.use { it.write(payload.toString().toByteArray()) }
        if (c.responseCode !in 200..299) throw RelayException(c.responseCode, "relay answered ${c.responseCode}")
        c.inputStream.bufferedReader().readText()
    } finally { c.disconnect() }
}

class Session(val sid: ByteArray, val sidText: String, val p2a: ByteArray, val a2p: ByteArray, val at: Long)

/** One encrypted link to one laptop, through the relay. */
class Link(val rec: LinkRecord, private val vault: Vault) {
    private val sign = Proto.SignKey(rec.signPriv)
    private val dh = Proto.DhKey(rec.dhPriv)
    private val keys = Proto.staticKeys(dh, rec.aSign, rec.aDh, sign.pub)
    private val pending = ConcurrentHashMap<String, Pair<CompletableDeferred<JSONObject>, String?>>()
    private val sendLock = Mutex()
    private val sessLock = Mutex()
    @Volatile var session: Session? = null
    /** Poll faster while the screen view is open. */
    @Volatile var fast = false

    val signFp = Proto.fingerprint(sign.pub)
    val laptopFp = Proto.fingerprint(rec.aSign)

    // What the screens observe.
    val alive = MutableStateFlow(false)
    val relayDown = MutableStateFlow(false)
    val vitals = MutableStateFlow<JSONObject?>(null)
    val notices = MutableSharedFlow<Pair<String, Boolean>>(extraBufferCapacity = 8)
    val recordAlarm = MutableStateFlow<String?>(null)
    private var lastVitals = 0L
    private var lastSessionTry = 0L

    fun save() = vault.save(rec)

    private suspend fun send(op: String, args: JSONObject, ttl: Long, wait: Long, sess: Session?): JSONObject {
        val id = UUID.randomUUID().toString()
        val waiter = CompletableDeferred<JSONObject>()
        // Counter, seal and post happen under one lock, so two commands sent at
        // once reach the relay in counter order and neither is taken for a replay.
        sendLock.withLock {
            val now = System.currentTimeMillis()
            rec.ctr = maxOf(rec.ctr + 1, now)
            save()   // counter on disk before the command leaves
            val cmd = JSONObject().put("id", id).put("ctr", rec.ctr).put("ts", now).put("exp", now + ttl)
                .put("op", op).put("args", args).toString()
            val signed = Proto.signCommand(sign, cmd)
            val body = if (sess != null) Proto.sealSession(sess.p2a, sess.sid, signed) else Proto.seal(keys.p2a, signed)
            pending[id] = waiter to sess?.sidText
            try {
                rpc("rv_post", JSONObject().put("p_token", rec.token).put("p_dir", 0).put("p_body", body), rec.relayUrl, rec.relayKey)
            } catch (e: Exception) { pending.remove(id); throw e }
        }
        try {
            return withTimeout(wait) { waiter.await() }
        } catch (e: kotlinx.coroutines.TimeoutCancellationException) {
            throw NoAnswer()
        } finally { pending.remove(id) }
    }

    /** Forward secrecy: a fresh exchange whose private half is dropped at once. */
    private suspend fun ensureSession(): Session = sessLock.withLock {
        session?.takeIf { System.currentTimeMillis() - it.at < SESSION_MAX_MS }?.let { return it }
        val eph = Proto.DhKey.generate()
        val res = send("session.open", JSONObject().put("epub", Proto.b64u(eph.pub)), 60_000, 12_000, null)
        if (!res.optBoolean("ok")) throw IllegalStateException(res.optJSONObject("data")?.optString("error") ?: "session refused")
        val d = res.getJSONObject("data")
        val sid = Proto.b64uDec(d.getString("sid"))
        val k = Proto.sessionKeys(eph, Proto.b64uDec(d.getString("fpub")), dh, rec.aSign, rec.aDh, sign.pub, sid)
        Session(sid, d.getString("sid"), k.p2a, k.a2p, System.currentTimeMillis()).also { session = it }
    }

    suspend fun command(op: String, args: JSONObject = JSONObject(), ttl: Long = 60_000, wait: Long = 15_000): JSONObject {
        repeat(2) { attempt ->
            val sess = if (op in STATIC_OPS) null else ensureSession()
            try { return send(op, args, ttl, wait, sess) }
            catch (e: Resession) { if (attempt == 1) throw NoAnswer() }
        }
        throw NoAnswer()
    }

    private fun handle(o: JSONObject) {
        when {
            o.has("re") -> pending[o.getString("re")]?.first?.complete(o)
            o.optString("ev") == "session.gone" -> {
                val sid = o.optString("sid")
                if (session?.sidText == sid) session = null
                pending.values.filter { it.second == sid }.forEach { it.first.completeExceptionally(Resession()) }
            }
            o.optString("ev") == "vitals" -> {
                if (System.currentTimeMillis() - o.optLong("ts") > 20_000) return
                lastVitals = System.currentTimeMillis()
                val v = o.getJSONObject("v")
                if (v.optString("host").isNotEmpty()) rec.host = v.optString("host")
                o.optJSONObject("audit")?.let { checkAnchor(it.optInt("n"), it.optString("h")) }
                vitals.value = o
            }
            o.optString("ev") == "alert" -> {
                AlertStore.add(vault.app, o)
                Notifier.alert(vault.app, o)
            }
            o.optString("ev") == "notice" -> notices.tryEmit(o.optString("text") to (o.optString("level") == "error"))
            o.optString("ev") == "paired" -> { rec.host = o.optString("host"); pairedSas.complete(o.optString("sas")) }
        }
    }

    val pairedSas = CompletableDeferred<String>()

    /** Remembers the newest record head; a shorter or different history later means a rewrite. */
    private fun checkAnchor(n: Int, h: String) {
        if (rec.anchorN > 0 && (n < rec.anchorN || (n == rec.anchorN && h != rec.anchorH))) {
            recordAlarm.value = "History changed: was ${rec.anchorN} entries, laptop now shows $n"
        } else if (n != rec.anchorN) { rec.anchorN = n; rec.anchorH = h }
    }

    private suspend fun poll() {
        try {
            val res = JSONObject(rpc("rv_fetch", JSONObject().put("p_token", rec.token).put("p_dir", 1).put("p_after", rec.after), rec.relayUrl, rec.relayKey))
            val envs = res.getJSONArray("env")
            for (i in 0 until envs.length()) {
                val env = envs.getJSONObject(i)
                rec.after = env.getLong("id")
                val body = env.getString("body")
                try {
                    val (type, sid) = Proto.kind(body)
                    val text = when {
                        type != Proto.T_SESS -> Proto.open(keys.a2p, body)
                        sid == session?.sidText -> Proto.openSession(session!!.a2p, body)
                        else -> null   // from a session this app no longer holds
                    }
                    text?.let { handle(JSONObject(it)) }
                } catch (e: Exception) {
                    notices.tryEmit("Dropped an envelope that failed authentication." to true)
                }
            }
            if (envs.length() > 0) save()
            relayDown.value = false
            val age = if (res.isNull("peer_age_ms")) null else res.getLong("peer_age_ms")
            alive.value = age != null && age < ALIVE_MS
            if (alive.value) {
                rec.lastSeenAt = System.currentTimeMillis() - age!!
                val now = System.currentTimeMillis()
                // Telemetry only travels inside a session: open one if needed.
                if ((session == null || now - lastVitals > 12_000) && now - lastSessionTry > 10_000) {
                    lastSessionTry = now
                    session = null
                    bg?.launch { runCatching { ensureSession() } }
                }
            }
        } catch (e: Exception) {
            relayDown.value = true; alive.value = false
        }
    }

    /** Polls once a second for as long as the calling coroutine lives. */
    private var bg: CoroutineScope? = null

    /** One fetch from the relay, for the background alert check. */
    suspend fun pollOnce() = poll()

    suspend fun run() = coroutineScope {
        bg = this
        while (isActive) { poll(); delay(if (fast) 300 else 1000) }
    }
}

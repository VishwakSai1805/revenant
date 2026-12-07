package revenant.app

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import org.json.JSONObject
import revenant.protocol.Proto
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Everything the app remembers about the link. The two private keys are
 * encrypted with an AES key held in the Android Keystore (hardware-backed on
 * most phones), so the stored file alone is useless off this device.
 */
class LinkRecord(
    val token: String,
    val aSign: ByteArray, val aDh: ByteArray,
    val signPriv: ByteArray, val dhPriv: ByteArray,
    val sas: String,
    var host: String = "",
    var confirmed: Boolean = false,
    var ctr: Long = 0,
    var after: Long = 0,
    var lastSeenAt: Long = 0,
    var anchorN: Int = 0, var anchorH: String = "",
    val linkedAt: Long = System.currentTimeMillis(),
    val relayUrl: String = DEFAULT_RELAY,
    val relayKey: String = DEFAULT_RELAY_KEY,
)

class Vault(ctx: Context) {
    val app: Context = ctx.applicationContext
    private val prefs = ctx.getSharedPreferences("revenant", Context.MODE_PRIVATE)
    private val alias = "revenant_wrap"

    private fun wrapKey(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(alias, null) as? SecretKey)?.let { return it }
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
            init(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256).build())
            generateKey()
        }
    }

    private fun wrap(b: ByteArray): String = Cipher.getInstance("AES/GCM/NoPadding").run {
        init(Cipher.ENCRYPT_MODE, wrapKey()); Proto.b64u(iv + doFinal(b))
    }

    private fun unwrap(s: String): ByteArray = Proto.b64uDec(s).let { raw ->
        Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.DECRYPT_MODE, wrapKey(), GCMParameterSpec(128, raw, 0, 12))
            doFinal(raw, 12, raw.size - 12)
        }
    }

    fun load(): LinkRecord? {
        val s = prefs.getString("link", null) ?: return null
        return try {
            val j = JSONObject(s)
            LinkRecord(
                j.getString("token"), Proto.b64uDec(j.getString("aSign")), Proto.b64uDec(j.getString("aDh")),
                unwrap(j.getString("signPriv")), unwrap(j.getString("dhPriv")), j.getString("sas"),
                j.optString("host"), j.optBoolean("confirmed"), j.optLong("ctr"), j.optLong("after"),
                j.optLong("lastSeenAt"), j.optInt("anchorN"), j.optString("anchorH"), j.optLong("linkedAt"),
                j.optString("relayUrl").ifEmpty { DEFAULT_RELAY }, j.optString("relayKey").ifEmpty { DEFAULT_RELAY_KEY },
            )
        } catch (e: Exception) { null }
    }

    @Synchronized
    fun save(r: LinkRecord) {
        val j = JSONObject()
            .put("token", r.token).put("aSign", Proto.b64u(r.aSign)).put("aDh", Proto.b64u(r.aDh))
            .put("signPriv", wrap(r.signPriv)).put("dhPriv", wrap(r.dhPriv)).put("sas", r.sas)
            .put("host", r.host).put("confirmed", r.confirmed).put("ctr", r.ctr).put("after", r.after)
            .put("lastSeenAt", r.lastSeenAt).put("anchorN", r.anchorN).put("anchorH", r.anchorH)
            .put("linkedAt", r.linkedAt).put("relayUrl", r.relayUrl).put("relayKey", r.relayKey)
        prefs.edit().putString("link", j.toString()).commit()
    }

    fun clear() { prefs.edit().remove("link").commit() }
}

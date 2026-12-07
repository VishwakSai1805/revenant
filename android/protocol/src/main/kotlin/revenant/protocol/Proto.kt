package revenant.protocol

// Revenant wire protocol, version 1, Android side.
// Mirrors agent/revenant/protocol.py and app/proto.js byte for byte.

import java.math.BigInteger
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

class ProtocolException(msg: String) : Exception(msg)

object Proto {
    const val VERSION: Byte = 1
    const val T_PAIR: Byte = 1
    const val T_MSG: Byte = 2
    const val T_SESS: Byte = 3
    private val CTX = "revenant/v1".toByteArray()
    private val rng = SecureRandom()

    fun b64u(b: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(b)
    fun b64uDec(s: String): ByteArray =
        try { Base64.getUrlDecoder().decode(s.trim()) } catch (e: IllegalArgumentException) { throw ProtocolException("bad base64") }

    fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }
    fun sha256(vararg parts: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").run { parts.forEach { update(it) }; digest() }
    private fun ctx(s: String) = (String(CTX) + s).toByteArray()
    private fun cat(vararg p: ByteArray): ByteArray {
        val out = ByteArray(p.sumOf { it.size }); var at = 0
        for (x in p) { x.copyInto(out, at); at += x.size }
        return out
    }
    fun random(n: Int) = ByteArray(n).also { rng.nextBytes(it) }
    fun fingerprint(pub: ByteArray) = hex(sha256(pub)).substring(0, 16)

    // ------------------------------------------------------------ keys
    // Curve operations come from a pluggable backend: BouncyCastle on Android,
    // the JDK's own implementation in the JVM test harness.

    lateinit var curves: Curves

    class SignKey(val priv: ByteArray) {
        val pub: ByteArray = curves.edPublic(priv)
        fun sign(msg: ByteArray): ByteArray = curves.edSign(priv, msg)
        companion object { fun generate() = SignKey(random(32)) }
    }

    class DhKey(val priv: ByteArray) {
        val pub: ByteArray = curves.xPublic(priv)
        fun agree(peer: ByteArray): ByteArray {
            if (peer.size != 32) throw ProtocolException("bad peer key")
            return curves.x25519(priv, peer)
        }
        companion object { fun generate() = DhKey(random(32)) }
    }

    /** RFC 5869 HKDF-SHA256, 32-byte output. */
    private fun hkdf(ikm: ByteArray, salt: ByteArray, info: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(salt, "HmacSHA256"))
        val prk = mac.doFinal(ikm)
        mac.init(SecretKeySpec(prk, "HmacSHA256"))
        mac.update(info); mac.update(1)
        return mac.doFinal()
    }

    // ------------------------------------------------------------ pairing

    class PairCode(val token: String, val aSign: ByteArray, val aDh: ByteArray, val secret: ByteArray)

    fun parsePairCode(text: String): PairCode {
        // The code may arrive as a full link with extra fields: ...#p=CODE&r=RELAY&k=KEY
        val code = text.trim().substringAfter("#p=").substringBefore("&")
        val raw = try { b64uDec(code) } catch (e: ProtocolException) { throw ProtocolException("That is not a pairing code.") }
        if (raw.size != 113 || raw[0] != VERSION) throw ProtocolException("That is not a pairing code.")
        return PairCode(b64u(raw.copyOfRange(1, 33)), raw.copyOfRange(33, 65), raw.copyOfRange(65, 97), raw.copyOfRange(97, 113))
    }

    fun pairKey(dh: DhKey, secret: ByteArray, aDh: ByteArray) =
        hkdf(dh.agree(aDh), secret, cat(ctx(" pair"), aDh, dh.pub))

    class DirKeys(val p2a: ByteArray, val a2p: ByteArray)

    fun staticKeys(dh: DhKey, aSign: ByteArray, aDh: ByteArray, pSign: ByteArray): DirKeys {
        val shared = dh.agree(aDh)
        val t = sha256(ctx(" transcript"), aSign, aDh, pSign, dh.pub)
        return DirKeys(hkdf(shared, t, ctx(" p2a")), hkdf(shared, t, ctx(" a2p")))
    }

    fun sas(aSign: ByteArray, aDh: ByteArray, pSign: ByteArray, pDh: ByteArray): String {
        val d = sha256(ctx(" sas"), aSign, aDh, pSign, pDh)
        return BigInteger(1, d.copyOfRange(0, 8)).mod(BigInteger.valueOf(1_000_000)).toString().padStart(6, '0')
    }

    fun sessionKeys(eph: DhKey, fPub: ByteArray, dh: DhKey, aSign: ByteArray, aDh: ByteArray,
                    pSign: ByteArray, sid: ByteArray): DirKeys {
        val salt = sha256(ctx(" sess"), aSign, aDh, pSign, dh.pub, eph.pub, fPub)
        val ikm = cat(eph.agree(fPub), dh.agree(aDh))
        return DirKeys(hkdf(ikm, salt, cat(ctx(" sess p2a"), sid)), hkdf(ikm, salt, cat(ctx(" sess a2p"), sid)))
    }

    // ------------------------------------------------------------ envelopes

    private fun gcm(mode: Int, key: ByteArray, iv: ByteArray, aad: ByteArray, data: ByteArray): ByteArray =
        Cipher.getInstance("AES/GCM/NoPadding").run {
            init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv)); updateAAD(aad); doFinal(data)
        }

    private fun sealWith(header: ByteArray, key: ByteArray, json: String): String {
        val iv = random(12)
        return b64u(cat(header, iv, gcm(Cipher.ENCRYPT_MODE, key, iv, header, json.toByteArray())))
    }

    private fun openWith(raw: ByteArray, hlen: Int, key: ByteArray): String {
        if (raw.size < hlen + 28) throw ProtocolException("short envelope")
        val plain = try {
            gcm(Cipher.DECRYPT_MODE, key, raw.copyOfRange(hlen, hlen + 12), raw.copyOfRange(0, hlen), raw.copyOfRange(hlen + 12, raw.size))
        } catch (e: Exception) { throw ProtocolException("envelope failed authentication") }
        return String(plain)
    }

    fun seal(key: ByteArray, json: String) = sealWith(byteArrayOf(VERSION, T_MSG), key, json)
    fun sealPair(key: ByteArray, pDh: ByteArray, json: String) = sealWith(cat(byteArrayOf(VERSION, T_PAIR), pDh), key, json)
    fun sealSession(key: ByteArray, sid: ByteArray, json: String) = sealWith(cat(byteArrayOf(VERSION, T_SESS), sid), key, json)

    /** Returns (type, session id or null). */
    fun kind(body: String): Pair<Byte, String?> {
        val raw = b64uDec(body)
        if (raw.size < 2 || raw[0] != VERSION) throw ProtocolException("unknown envelope")
        return raw[1] to (if (raw[1] == T_SESS && raw.size >= 10) b64u(raw.copyOfRange(2, 10)) else null)
    }

    fun open(key: ByteArray, body: String) = b64uDec(body).let {
        if (it[1] != T_MSG) throw ProtocolException("not a sealed envelope"); openWith(it, 2, key)
    }
    fun openSession(key: ByteArray, body: String) = b64uDec(body).let {
        if (it[1] != T_SESS) throw ProtocolException("not a session envelope"); openWith(it, 10, key)
    }

    // ------------------------------------------------------------ commands

    /** Wraps the exact command text with its signature: {"c": text, "s": sig}. */
    fun signCommand(key: SignKey, cmdJson: String): String =
        "{\"c\":" + quote(cmdJson) + ",\"s\":\"" + b64u(key.sign(cat(ctx(" cmd"), cmdJson.toByteArray()))) + "\"}"

    fun quote(s: String): String {
        val sb = StringBuilder("\"")
        for (c in s) when {
            c == '"' -> sb.append("\\\"")
            c == '\\' -> sb.append("\\\\")
            c < ' ' -> sb.append("\\u%04x".format(c.code))
            else -> sb.append(c)
        }
        return sb.append('"').toString()
    }

    // ------------------------------------------------------------ record

    const val GENESIS = "0000000000000000000000000000000000000000000000000000000000000000"

    /** Each entry is (prev, body, hash). True where the hash and link check out. */
    fun verifyChain(entries: List<Triple<String, String, String>>): List<Boolean> {
        var prev = entries.firstOrNull()?.first ?: GENESIS
        var broken = false
        return entries.map { (p, body, h) ->
            val good = !broken && p == prev && hex(sha256((p + "\n" + body).toByteArray())) == h
            if (!good) broken = true
            prev = h; good
        }
    }
}

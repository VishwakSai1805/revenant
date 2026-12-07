package revenant.protocol

/** The two curve operations the protocol needs, on raw 32-byte keys. */
interface Curves {
    fun edPublic(priv: ByteArray): ByteArray
    fun edSign(priv: ByteArray, msg: ByteArray): ByteArray
    fun xPublic(priv: ByteArray): ByteArray
    fun x25519(priv: ByteArray, peerPub: ByteArray): ByteArray
}

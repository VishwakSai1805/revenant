package revenant.app

import org.bouncycastle.crypto.agreement.X25519Agreement
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import revenant.protocol.Curves

/** Curve operations from BouncyCastle, which works the same on every Android version. */
object BcCurves : Curves {
    override fun edPublic(priv: ByteArray): ByteArray = Ed25519PrivateKeyParameters(priv, 0).generatePublicKey().encoded
    override fun edSign(priv: ByteArray, msg: ByteArray): ByteArray = Ed25519Signer().run {
        init(true, Ed25519PrivateKeyParameters(priv, 0)); update(msg, 0, msg.size); generateSignature()
    }
    override fun xPublic(priv: ByteArray): ByteArray = X25519PrivateKeyParameters(priv, 0).generatePublicKey().encoded
    override fun x25519(priv: ByteArray, peerPub: ByteArray): ByteArray = ByteArray(32).also {
        X25519Agreement().run {
            init(X25519PrivateKeyParameters(priv, 0))
            calculateAgreement(X25519PublicKeyParameters(peerPub, 0), it, 0)
        }
    }
}

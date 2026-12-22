package com.rex.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest

/** The certificate is read from the APK file itself (signature-killer tools only fake PackageManager). */
class ApkSigTest {
    private fun le32(v: Int) = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(v).array()
    private fun le64(v: Long) = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(v).array()
    private fun lp(vararg parts: ByteArray): ByteArray {
        val body = ByteArrayOutputStream().also { o -> parts.forEach { o.write(it) } }.toByteArray()
        return le32(body.size) + body
    }
    private fun sha(b: ByteArray) = MessageDigest.getInstance("SHA-256").digest(b).joinToString("") { "%02X".format(it) }

    private fun block(id: Int, vararg certs: ByteArray): ByteArray {
        val signers = certs.map { cert ->
            val signed = lp(lp(), lp(lp(cert)), lp())          // digests, certificates, attributes
            lp(signed, lp(), lp(byteArrayOf(1, 2, 3)))         // signed data, signatures, public key
        }
        val value = lp(*signers.toTypedArray())
        val pair = le64(4L + value.size) + le32(id) + value
        val magic = "APK Sig Block 42".toByteArray(Charsets.US_ASCII)
        val size = (pair.size + 8 + 16).toLong()
        return le64(size) + pair + le64(size) + magic
    }

    private fun apk(sigBlock: ByteArray): File {
        val zipEntries = ByteArray(100) { 7 }
        val cd = ByteArray(46) { 9 }
        val cdOff = zipEntries.size + sigBlock.size
        val eocd = le32(0x06054b50) + ByteArray(8) + le32(cd.size) + le32(cdOff) + ByteArray(2)
        val f = File.createTempFile("rxapk", ".apk"); f.deleteOnExit()
        f.writeBytes(zipEntries + sigBlock + cd + eocd)
        return f
    }

    @Test fun readsV2Certificate() {
        val cert = "my-signing-cert".toByteArray()
        assertEquals(listOf(sha(cert)), ApkSig.certDigests(apk(block(0x7109871a, cert))))
    }

    @Test fun readsV3Certificate() {
        val cert = "v3-cert".toByteArray()
        assertEquals(listOf(sha(cert)), ApkSig.certDigests(apk(block(0xf05368c0L.toInt(), cert))))
    }

    @Test fun everySigner() {
        val a = "a".toByteArray(); val b = "b".toByteArray()
        assertEquals(listOf(sha(a), sha(b)), ApkSig.certDigests(apk(block(0x7109871a, a, b))))
    }

    @Test fun noOrBrokenBlockIsEmpty() {
        val f = File.createTempFile("rxapk", ".apk"); f.deleteOnExit(); f.writeBytes(ByteArray(300))
        assertTrue(ApkSig.certDigests(f).isEmpty())                       // v1-only / not an APK
        val good = block(0x7109871a, "c".toByteArray())
        val bad = good.copyOf(); bad[20] = 0x7f                             // corrupted length
        assertTrue(ApkSig.certDigests(apk(bad)).isEmpty())
        assertTrue(ApkSig.certDigests(apk(block(0x12345678, "c".toByteArray()))).isEmpty())   // unknown block only
    }
}

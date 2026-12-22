package com.rex.vpn

import android.content.Context
import java.io.File
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest

/**
 * Extra checks behind Lock.original(), against "signature killer" tools that make a
 * re-signed APK report the original certificate:
 *
 *  1. The signing certificate is read straight from the installed APK file (APK Signature
 *     Scheme v3 / v2 block), not only from PackageManager, which such tools hook.
 *  2. The PackageManager binder must not be a java.lang.reflect.Proxy (how most of them hook it).
 *  3. No known signature-killer classes, and no foreign Application / AppComponentFactory.
 *
 * Any doubt = not original (fail closed): locked configs then never decrypt.
 * Honest limit: code that runs inside the app's own process can in theory defeat any
 * client-side check; these checks stop the common tools, not a determined expert.
 */
object Integrity {

    /** Reason this build looks tampered with, or null when every check passes. */
    fun tampered(c: Context): String? {
        knownKillerClass(c)?.let { return "a signature bypass tool ($it)" }
        apkPathMismatch(c)?.let { return it }
        foreignAppClass(c)?.let { return "a changed app start-up class ($it)" }
        if (pmProxied()) return "a hooked package manager"
        return null
    }

    /** True when the installed APK file itself is signed with [want] (SHA-256 hex, upper case). */
    fun apkSignedBy(c: Context, want: String): Boolean {
        val path = c.applicationInfo.sourceDir ?: return false
        val certs = ApkSig.certDigests(File(path))
        return certs.isNotEmpty() && certs.all { it == want }
    }

    /**
     * Tools that fake the signature on older Android point sourceDir at a copy of the
     * original APK, while the code really runs from the changed one. The APK the process
     * has open (/proc/self/maps) must be the installed one, under the app install folder.
     */
    private fun apkPathMismatch(c: Context): String? {
        val ai = c.applicationInfo
        val src = ai.sourceDir ?: return "no APK path"
        if (!(src.startsWith("/data/app/") || src.startsWith("/mnt/expand/"))) return "an APK outside the install folder"
        fun canon(x: String) = try { java.io.File(x).canonicalPath } catch (e: Exception) { x }
        val own = (listOf(src) + (ai.splitSourceDirs?.toList() ?: emptyList())).flatMap { listOf(it, canon(it)) }.toSet()
        val mapped = mappedApks(c.packageName) ?: return null   // maps not readable here: no verdict from this check
        return if (mapped.any { it !in own && canon(it) !in own }) "a different APK than the installed one" else null
    }

    internal fun mappedApks(pkg: String): Set<String>? = try {
        java.io.File("/proc/self/maps").useLines { lines ->
            lines.mapNotNull { l -> l.substringAfter('/', "").takeIf { it.isNotEmpty() }?.let { "/" + it.trim() } }
                .filter { it.endsWith(".apk") && it.split('/').any { seg -> seg == pkg || seg.startsWith("$pkg-") } }
                .toSet()
        }
    } catch (e: Throwable) { null }

    private val KILLERS = listOf(
        "bin.mt.signature.KillerApplication",
        "bin.mt.apksignaturekillerplus.HookApplication",
        "cc.binmt.signature.PmsHookApplication",
        "com.kiwisec.signaturekiller.KillerApplication",
        "arm.SignatureKiller",
        "np.manager.FuckSign",
        "com.android.hook.SignatureFix",
    )

    private fun knownKillerClass(c: Context): String? {
        val cl = c.classLoader ?: return null
        for (n in KILLERS) {
            try { Class.forName(n, false, cl); return n.substringAfterLast('.') } catch (e: Throwable) { }
        }
        return null
    }

    /** This app has no custom Application / AppComponentFactory: anything set there was injected. */
    private fun foreignAppClass(c: Context): String? {
        val ai = c.applicationInfo
        val own = Integrity::class.java.name.substringBeforeLast('.')   // this app's own package
        fun foreign(n: String?): Boolean = !n.isNullOrEmpty() && n != "android.app.Application" &&
            !n.startsWith("$own.") && !n.startsWith("androidx.")
        ai.className?.let { if (foreign(it)) return it.substringAfterLast('.') }
        if (android.os.Build.VERSION.SDK_INT >= 28) ai.appComponentFactory?.let { if (foreign(it)) return it.substringAfterLast('.') }
        val app = c.applicationContext?.javaClass?.name
        if (app != null && foreign(app)) return app.substringAfterLast('.')
        return null
    }

    /** ActivityThread.sPackageManager replaced by a dynamic proxy = PackageManager calls are hooked. */
    private fun pmProxied(): Boolean = try {
        val at = Class.forName("android.app.ActivityThread")
        val f = at.getDeclaredField("sPackageManager"); f.isAccessible = true
        val pm = f.get(null)
        pm != null && java.lang.reflect.Proxy.isProxyClass(pm.javaClass)
    } catch (e: Throwable) { false }   // field not reachable on this Android: no verdict from this check
}

/**
 * Minimal reader for the APK Signing Block (pure, unit-tested): SHA-256 of every signer's
 * first certificate, from the v3 (or v3.1) block if present, else the v2 block. Empty when
 * the file has no such block or anything is malformed.
 */
object ApkSig {
    private const val V2 = 0x7109871a
    private val V3 = 0xf05368c0L.toInt()
    private const val V31 = 0x1b93ad61
    private val MAGIC = "APK Sig Block 42".toByteArray(Charsets.US_ASCII)

    fun certDigests(f: File): List<String> = try { read(f) } catch (e: Throwable) { emptyList() }

    private fun read(f: File): List<String> {
        RandomAccessFile(f, "r").use { raf ->
            val len = raf.length()
            if (len < 22 || len > 2_000_000_000L) return emptyList()
            val tailLen = minOf(len, 65_557L).toInt()
            val tail = ByteArray(tailLen)
            raf.seek(len - tailLen); raf.readFully(tail)
            val tb = ByteBuffer.wrap(tail).order(ByteOrder.LITTLE_ENDIAN)
            var eocd = -1
            for (i in tailLen - 22 downTo 0) if (tb.getInt(i) == 0x06054b50) { eocd = i; break }
            if (eocd < 0) return emptyList()
            val cdOff = tb.getInt(eocd + 16).toLong() and 0xffffffffL
            if (cdOff < 32 || cdOff > len) return emptyList()
            val foot = ByteArray(24)
            raf.seek(cdOff - 24); raf.readFully(foot)
            if (!foot.copyOfRange(8, 24).contentEquals(MAGIC)) return emptyList()
            val size = ByteBuffer.wrap(foot).order(ByteOrder.LITTLE_ENDIAN).getLong(0)
            if (size < 24 || size > cdOff - 8 || size > 64L * 1024 * 1024) return emptyList()
            val block = ByteArray(size.toInt() + 8)
            raf.seek(cdOff - size - 8); raf.readFully(block)
            return fromBlock(block)
        }
    }

    /** [block] = the whole signing block (leading size … trailing magic). */
    internal fun fromBlock(block: ByteArray): List<String> = try { parseBlock(block) } catch (e: Throwable) { emptyList() }

    private fun parseBlock(block: ByteArray): List<String> {
        val b = ByteBuffer.wrap(block).order(ByteOrder.LITTLE_ENDIAN)
        val first = b.getLong(0)
        if (first != block.size - 8L) return emptyList()
        var p = 8
        val end = block.size - 24
        val found = HashMap<Int, ByteBuffer>()
        while (p + 12 <= end) {
            val l = b.getLong(p); if (l < 4 || l > end - p - 8) return emptyList()
            val id = b.getInt(p + 8)
            found[id] = slice(b, p + 12, (l - 4).toInt())
            p += 8 + l.toInt()
        }
        val v = found[V31] ?: found[V3] ?: found[V2] ?: return emptyList()
        return signers(v)
    }

    private fun slice(b: ByteBuffer, off: Int, n: Int): ByteBuffer {
        require(off >= 0 && n >= 0 && off + n <= b.limit())
        val d = b.duplicate(); d.position(off); d.limit(off + n)
        return d.slice().order(ByteOrder.LITTLE_ENDIAN)
    }

    /** uint32-length-prefixed piece at the buffer's position; position moves past it. */
    private fun lp(b: ByteBuffer): ByteBuffer {
        val n = b.int
        require(n >= 0 && n <= b.remaining())
        val s = slice(b, b.position(), n)
        b.position(b.position() + n)
        return s
    }

    private fun signers(v: ByteBuffer): List<String> {
        val seq = lp(v)
        val out = mutableListOf<String>()
        while (seq.hasRemaining()) {
            val signer = lp(seq)
            val signed = lp(signer)
            lp(signed)                      // digests
            val certs = lp(signed)
            if (!certs.hasRemaining()) return emptyList()
            val cert = lp(certs)
            val der = ByteArray(cert.remaining()); cert.get(der)
            out += MessageDigest.getInstance("SHA-256").digest(der).joinToString("") { "%02X".format(it) }
        }
        return out
    }
}

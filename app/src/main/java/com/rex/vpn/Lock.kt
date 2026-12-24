package com.rex.vpn

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.provider.Settings
import org.json.JSONObject
import java.io.File
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Locked configs (crgtun://, format v2): the real link is encrypted, server details are
 * hidden in the app, and the owner can add rules (device, expiry, root, sniffers, logs, Wi-Fi).
 * Only the CURRENT CRG TUN format runs here: older locked files (rext://) and
 * old-version locked files are refused without decrypting or showing their contents.
 * Note: this stops normal users from copying your server, not a determined reverse engineer.
 */
object Lock {
    const val FORMAT_V = 2
    const val SCHEME = "crgtun://"
    const val OLD_SCHEME = "rexv://"
    const val LEGACY_WHY = "This locked file is from an old version and does not run in CRG TUN. Ask the owner to export it again from the new CRG TUN app"
    const val ORIGINAL_WHY = "This config only runs in the original CRG TUN app"

    /** Any locked link, current or legacy (both are treated as sealed, never edited/shared). */
    fun isLockedLink(link: String): Boolean {
        val s = link.trimStart().lowercase()
        return s.startsWith(SCHEME) || s.startsWith(OLD_SCHEME) || s.startsWith("rext://")
    }

    /** Old-format locked file (pre-v2): refused, contents never opened. */
    fun isLegacyLink(link: String): Boolean = link.trimStart().lowercase().startsWith("rext://")

    /** Pure format gate: only the current CRG TUN locked format is accepted. */
    fun formatOk(o: JSONObject): Boolean = (o.optString("app") == "crgtun" || o.optString("app") == "rexvpn") && o.optInt("v", 0) == FORMAT_V

    /** The build's lock secret is stored split in two masked halves (never as one plain
     *  string in the APK); it is put back together only here, in memory. */
    /** The real lock secret, or null in a build made without it (no weak built-in fallback key:
     *  such a build neither opens nor makes locked configs). */
    private fun lockKey(): String? {
        val a = BuildConfig.LOCK_A; val b = BuildConfig.LOCK_B
        if (a.isEmpty() || a.length != b.length || a.length % 2 != 0) return null
        val k = try {
            String(ByteArray(a.length / 2) { i -> (a.substring(i * 2, i * 2 + 2).toInt(16) xor b.substring(i * 2, i * 2 + 2).toInt(16)).toByte() }, Charsets.UTF_8)
        } catch (e: Exception) { return null }
        return if (k.length == 64 && k.all { it in '0'..'9' || it in 'a'..'f' }) k else null
    }

    private fun key(): SecretKeySpec {
        val k = lockKey() ?: throw IllegalStateException("This build has no lock key: locked configs are off")
        return SecretKeySpec(MessageDigest.getInstance("SHA-256").digest(("rxlock2|rexvpn|" + k).toByteArray()), "AES")
    }

    fun seal(o: JSONObject): String {
        o.put("app", "crgtun").put("v", FORMAT_V)   // version-based file: only this format runs
        val iv = ByteArray(12).also { SecureRandom().nextBytes(it) }
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, key(), GCMParameterSpec(128, iv))
        val ct = c.doFinal(o.toString().toByteArray())
        return SCHEME + java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(iv + ct)
    }

    fun open(link: String): JSONObject? {
        val s = link.trim()
        val low = s.lowercase()
        if (!low.startsWith(SCHEME) && !low.startsWith(OLD_SCHEME)) return null   // legacy rext:// (old version): never opened
        return try {
            val schemeLen = if (low.startsWith(SCHEME)) SCHEME.length else OLD_SCHEME.length
            val b = java.util.Base64.getUrlDecoder().decode(s.substring(schemeLen).substringBefore('#'))
            if (b.size <= 12 + 16) return null   // IV + GCM tag at the very least; anything shorter is tampered/truncated
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, b, 0, 12))
            val o = JSONObject(String(c.doFinal(b, 12, b.size - 12)))
            if (formatOk(o)) o else null   // wrong app / old format version inside: refuse
        } catch (e: Throwable) { null }
    }

    /** Short id of this phone (what a user sends to the config owner for "Lock to device"). */
    fun deviceId(c: Context): String {
        val a = Settings.Secure.getString(c.contentResolver, Settings.Secure.ANDROID_ID) ?: "x"
        val h = MessageDigest.getInstance("SHA-256").digest(("rexdev|" + a).toByteArray()).joinToString("") { "%02X".format(it) }
        return h.take(4) + "-" + h.substring(4, 8) + "-" + h.substring(8, 12) + "-" + h.substring(12, 16)
    }

    private val ROOT_APPS = listOf("com.topjohnwu.magisk", "io.github.vvb2060.magisk", "io.github.huskydg.magisk", "eu.chainfire.supersu",
        "me.weishu.kernelsu", "com.rifsxd.ksunext", "me.bmax.apatch", "com.koushikdutta.superuser", "com.noshufou.android.su", "com.kingroot.kinguser")
    private val SNIFFERS = listOf("com.guoshi.httpcanary", "com.guoshi.httpcanary.premium", "app.greyshirts.sslcapture", "com.emanuelef.remote_capture",
        "jp.co.taosoftware.android.packetcapture", "com.minhui.networkcapture", "com.minhui.networkcapture.pro", "com.reqable.android",
        "com.egorovandreyrm.pcapremote", "com.packagesniffer.frtparlak", "com.evbadroid.wicap", "com.evbadroid.wicapdemo",
        "com.datatheorem.android.trustkit", "tech.httptoolkit.android.v1", "com.hsv.freeadblockerbrowser.capture", "org.proxydroid",
        "com.charlesproxy.mobile", "com.nma.netmonitor", "io.github.muntashirakon.AppManager.debug")

    private fun has(c: Context, p: String) = try { c.packageManager.getPackageInfo(p, 0); true } catch (e: Exception) { false }

    fun rooted(c: Context): Boolean {
        if (Build.TAGS?.contains("test-keys") == true) return true
        for (p in listOf("/system/bin/su", "/system/xbin/su", "/sbin/su", "/su/bin/su", "/system/app/Superuser.apk", "/data/local/xbin/su", "/data/local/bin/su", "/system/sd/xbin/su", "/data/adb/magisk", "/data/adb/ksu"))
            if (File(p).exists()) return true
        return ROOT_APPS.any { has(c, it) }
    }

    fun sniffer(c: Context): String? {
        SNIFFERS.firstOrNull { has(c, it) }?.let { return try { c.packageManager.getApplicationLabel(c.packageManager.getApplicationInfo(it, 0)).toString() } catch (e: Exception) { it } }
        if (!System.getProperty("http.proxyHost").isNullOrEmpty()) return "a Wi-Fi proxy"
        return null
    }

    private fun onWifi(c: Context): Boolean {
        val cm = c.getSystemService(ConnectivityManager::class.java) ?: return false
        val nc = cm.getNetworkCapabilities(cm.activeNetwork) ?: return false
        return nc.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) || nc.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
    }

    /** Cached result of [original], armed at every entry point before any locked config is parsed. */
    @Volatile var verified: Boolean? = null
        private set

    /** Check the signing certificate (again on every app start, screen open and connect,
     *  not only the first time) and remember the answer. Locked configs are only
     *  decrypted when this is true (see Node.parse), so a re-signed / modded APK
     *  never even sees the server details inside a locked config. */
    fun arm(c: Context): Boolean {
        val v = original(c)
        verified = v
        return v
    }

    /** This APK is the original build: its signing certificate fingerprint matches the
     *  one baked in at build time from the official signing key (RX_SIG in CI).
     *  No expected fingerprint (unsigned/debug build) = NOT original: fail closed. */
    fun original(c: Context): Boolean {
        // Accept a fingerprint pasted with colons/spaces; anything that is not a
        // full SHA-256 hex digest (64 chars) is not original: fail closed.
        val want = BuildConfig.SIG.uppercase().filter { it in '0'..'9' || it in 'A'..'F' }
        if (want.length != 64) return false
        return try {
            val pm = c.packageManager
            val certs: Array<out android.content.pm.Signature> = if (Build.VERSION.SDK_INT >= 28) {
                val si = pm.getPackageInfo(c.packageName, android.content.pm.PackageManager.GET_SIGNING_CERTIFICATES).signingInfo ?: return false
                if (si.hasMultipleSigners()) si.apkContentsSigners else si.signingCertificateHistory
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(c.packageName, android.content.pm.PackageManager.GET_SIGNATURES).signatures ?: return false
            }
            val pmOk = certs.any { MessageDigest.getInstance("SHA-256").digest(it.toByteArray()).joinToString("") { b -> "%02X".format(b) } == want }
            // PackageManager can be spoofed by signature-killer tools: the APK file's own
            // signing block must match too, and no hook may be present (see Integrity).
            pmOk && Integrity.apkSignedBy(c, want) && Integrity.tampered(c) == null
        } catch (e: Throwable) { false }
    }

    private fun prop(k: String): String = try {
        Class.forName("android.os.SystemProperties").getMethod("get", String::class.java).invoke(null, k) as? String ?: ""
    } catch (e: Throwable) { "" }

    private val CLONERS = listOf("com.lbe.parallel", "parallel", "com.excelliance", "dualspace", "multiaccount", "multiple", "virtual", "vmos", "sandbox",
        "com.vphonegaga", "io.va.exposed", "com.f1player", "x8zs", "twoaccounts", "clone", "island", "shelter", "app.greyshirts")

    /** Running inside an app cloner / virtual space (VMOS, Parallel Space, Dual Space…) or an emulator. */
    fun virtual(c: Context): String? {
        val dd = c.applicationInfo.dataDir ?: ""
        val ok = Regex("^/data/(user|user_de)/\\d+/" + Regex.escape(c.packageName) + "$").matches(dd) || dd == "/data/data/" + c.packageName ||
            Regex("^/mnt/expand/[^/]+/user/\\d+/" + Regex.escape(c.packageName) + "$").matches(dd)
        if (!ok) return "a cloned / virtual app space"
        val fp = (Build.FINGERPRINT + " " + Build.MODEL + " " + Build.PRODUCT + " " + Build.HARDWARE + " " + Build.BRAND).lowercase()
        if (listOf("vmos", "generic", "goldfish", "ranchu", "vbox", "emulator", "sdk_gphone", "bluestacks", "nox", "ttvm", "andy", "genymotion").any { fp.contains(it) }) return "a virtual phone / emulator"
        if (prop("ro.kernel.qemu") == "1" || prop("ro.boot.qemu") == "1" || prop("ro.vmos.simplest.rom").isNotEmpty() || prop("init.svc.qemud").isNotEmpty()) return "a virtual phone / emulator"
        if (listOf("/data/.bluestacks.prop", "/system/bin/nox-prop", "/system/lib/libvmos.so", "/system/bin/ldinit", "/dev/socket/qemud").any { File(it).exists() }) return "a virtual phone / emulator"
        val me = c.packageName
        if (CLONERS.any { dd.contains(it, true) && !me.contains(it, true) }) return "a cloned / virtual app space"
        return null
    }

    /** Expiry rule (pure): exp is epoch millis, 0/absent = never expires. */
    fun expired(exp: Long, now: Long): Boolean = exp > 0 && now > exp

    /** Device binding (pure): comma-separated ids, case/dash/space-insensitive
     *  (owners paste the id with or without its dashes). Empty list = any device. */
    fun hwMatches(hw: String, deviceId: String): Boolean {
        fun norm(s: String) = s.uppercase().filter { it in '0'..'9' || it in 'A'..'F' }
        if (hw.isBlank()) return true
        val mine = norm(deviceId)
        val list = hw.split(",").map { norm(it) }.filter { it.isNotEmpty() }
        return list.isNotEmpty() && mine in list   // a non-blank but unusable id list fails closed
    }

    /** null = not expired (by the trusted clock, not the phone's own clock alone). */
    fun expiryWhy(c: Context, o: JSONObject): String? {
        val exp = o.optLong("exp", 0)
        return if (expired(exp, TrustedClock.now(c))) "This config expired on " + java.text.DateFormat.getDateInstance().format(java.util.Date(exp)) else null
    }

    /** null = allowed, else why this locked config may not run here. */
    fun check(c: Context, o: JSONObject): String? {
        if (!formatOk(o)) return LEGACY_WHY
        if (!original(c)) return ORIGINAL_WHY
        if (o.optBoolean("vm")) virtual(c)?.let { return "This config does not run in $it" }
        expiryWhy(c, o)?.let { return it }
        if (!hwMatches(o.optString("hw"), deviceId(c))) return "This config is locked to another device"
        if (o.optBoolean("root") && rooted(c)) return "This config does not run on rooted phones"
        if (o.optBoolean("snf")) sniffer(c)?.let { return "Remove $it to use this config" }
        if (o.optBoolean("wifi") && onWifi(c)) return "This config works on mobile data only"
        return null
    }

    fun rules(o: JSONObject): List<String> {
        val l = mutableListOf("Server details hidden", "Original app only")
        if (o.optBoolean("vm")) l.add("No virtual / cloned apps")
        if (o.optString("hw").isNotEmpty()) l.add("Locked to device")
        if (o.optLong("exp") > 0) l.add("Expires " + java.text.DateFormat.getDateInstance().format(java.util.Date(o.optLong("exp"))))
        if (o.optBoolean("root")) l.add("No rooted phones")
        if (o.optBoolean("snf")) l.add("No packet sniffers")
        if (o.optBoolean("log")) l.add("Logs hidden")
        if (o.optBoolean("wifi")) l.add("Mobile data only")
        return l
    }
}

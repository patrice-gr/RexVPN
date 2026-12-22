package com.rex.vpn

import android.app.Activity
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.net.Uri
import android.os.Build
import android.provider.Settings
import android.widget.Toast
import java.io.File
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URL

/** Internet for the app's own requests (update check, update download, server country).
 *  The app is kept out of its own VPN (its engines must go out directly), so while ReX VPN
 *  is connected these requests go THROUGH the tunnel (the app's private loopback test proxy),
 *  never around it. With another VPN app on, Android already sends them through that VPN.
 *  Only OpenVPN configs have no loopback proxy: then the request goes the normal way. */
object Net {
    /** Hosts the app's own requests may reach through the tunnel (updates and the country lookup). */
    internal fun allowed(host: String?): Boolean {
        val h = host?.lowercase()?.trimEnd('.') ?: return false
        return h == "github.com" || h == "api.github.com" || h == "objects.githubusercontent.com" ||
            h == "release-assets.githubusercontent.com" || h == "github-releases.githubusercontent.com" ||
            h == "codeload.github.com" || h == "ipwho.is" || h == "cloudflare-dns.com"
    }

    fun <T> fetch(url: String, ua: String, follow: Boolean = true, tries: Int = 2, block: (HttpURLConnection) -> T): T {
        val tunnel = Core.state == Core.ON && Core.testProxyPort > 0
        // ReX VPN on (or connecting) but no way through it (OpenVPN, still connecting): wait, never go around it.
        if (!tunnel && Core.state != Core.OFF)
            throw Exception(if (Core.state == Core.ON) "not possible through this VPN config right now (OpenVPN)" else "the VPN is still connecting")
        var last: Throwable? = null
        // Connected: through the tunnel only ([tries] times), no silent fallback around the VPN.
        for (route in if (tunnel) List(tries) { "tunnel" } else listOf("direct")) {
            var lp: LocalConnectProxy? = null
            try {
                val h = if (route == "tunnel") {
                    lp = LocalConnectProxy(Core.testProxyPort, Core.testProxyUser, Core.testProxyPass, ::allowed)
                    val p = lp.start()
                    if (p <= 0) throw Exception("no local proxy")
                    URL(url).openConnection(Proxy(Proxy.Type.HTTP, InetSocketAddress("127.0.0.1", p))) as HttpURLConnection
                } else URL(url).openConnection() as HttpURLConnection
                h.connectTimeout = 10_000; h.readTimeout = 20_000
                h.instanceFollowRedirects = follow
                h.setRequestProperty("User-Agent", ua)
                try { return block(h) } finally { h.disconnect() }
            } catch (e: Throwable) { last = e } finally { lp?.stop() }
        }
        throw last ?: Exception("no internet")
    }

    /** Reads at most [max] bytes as UTF-8 text; a longer answer is refused, never kept growing. */
    internal fun readCapped(inp: java.io.InputStream, max: Int): String {
        val out = java.io.ByteArrayOutputStream(); val buf = ByteArray(16384)
        while (true) {
            val k = inp.read(buf); if (k < 0) break
            if (out.size() + k > max) throw Exception("answer too large")
            out.write(buf, 0, k)
        }
        return String(out.toByteArray(), Charsets.UTF_8)
    }
}

/** Update inside the app: download (goes on where it stopped), check, keep the APK in the phone's
 *  Download folder (the user keeps or deletes it), install. */
object Installer {
    /** false = the phone first needs "Install unknown apps" for this app (settings opened). */
    fun allowed(a: Activity): Boolean {
        if (Build.VERSION.SDK_INT >= 26 && !a.packageManager.canRequestPackageInstalls()) {
            Toast.makeText(a, "Allow ReX VPN to install updates, then tap Update again", Toast.LENGTH_LONG).show()
            try { a.startActivity(Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:" + a.packageName))) } catch (e: Exception) { }
            return false
        }
        // Android 8 and 9 ask before an app may write into the Download folder (newer ones do not need it)
        if (Build.VERSION.SDK_INT < 29 && a.checkSelfPermission(android.Manifest.permission.WRITE_EXTERNAL_STORAGE) != android.content.pm.PackageManager.PERMISSION_GRANTED)
            a.requestPermissions(arrayOf(android.Manifest.permission.WRITE_EXTERNAL_STORAGE), 4)
        return true
    }

    /** Update size limit: the real APK is about 70 MB, so anything near this is not ours. */
    const val MAX_APK_BYTES = 200L * 1024 * 1024
    /** The whole download must finish within this time (a trickling server can not hold it open for hours). */
    const val MAX_DOWNLOAD_MS = 20L * 60_000

    /** Why the download must stop now, or null to go on (pure, tested). */
    internal fun downloadProblem(got: Long, total: Long, elapsedMs: Long): String? = when {
        total > MAX_APK_BYTES -> "the file is too large"
        got > MAX_APK_BYTES -> "the file is too large"
        total > 0 && got > total -> "the file is larger than announced"
        elapsedMs > MAX_DOWNLOAD_MS -> "the download took too long"
        else -> null
    }

    /** One update download at a time (Settings and the main screen could start two). */
    private val busy = java.util.concurrent.atomic.AtomicBoolean(false)
    /** A lost connection or a damaged file: this many tries before the user is asked to tap again. */
    private const val TRIES = 6

    /** File name for the Download folder, from the release link. Pure, tested. */
    internal fun fileName(apk: String): String {
        val n = apk.substringBefore('?').substringBefore('#').substringAfterLast('/').replace(Regex("[^A-Za-z0-9._-]"), "")
        return if (n.endsWith(".apk", true) && n.length in 5..80) n else "ReXVPN-update.apk"
    }

    /** Total size from "Content-Range: bytes 100-199/200"; -1 when it is missing or does not start at
     *  [have] (then the piece does not fit and the download starts again). Pure, tested. */
    internal fun rangeTotal(h: String?, have: Long): Long {
        val m = Regex("""^bytes (\d+)-\d+/(\d+)$""").find(h?.trim() ?: return -1) ?: return -1
        return if (m.groupValues[1].toLongOrNull() == have) m.groupValues[2].toLongOrNull() ?: -1 else -1
    }

    private class Bad(m: String) : Exception(m)

    private fun sha256(f: File): String {
        val d = java.security.MessageDigest.getInstance("SHA-256")
        f.inputStream().use { i -> val b = ByteArray(65536); while (true) { val n = i.read(b); if (n < 0) break; d.update(b, 0, n) } }
        return d.digest().joinToString("") { "%02x".format(it) }
    }

    /** Is this file whole and really ReX VPN's? Throws [Bad] with the reason when not. */
    private fun check(a: Activity, f: File, sha: String) {
        if (sha.isNotEmpty() && sha256(f) != sha) throw Bad("the downloaded file is damaged")
        // The file must carry ReX VPN's own signature (APK v2/v3 block), checked here
        // too, before Android's own check: a swapped or v1-only file is refused.
        val want = BuildConfig.SIG.uppercase().filter { it in '0'..'9' || it in 'A'..'F' }
        if (want.length == 64) {
            val certs = ApkSig.certDigests(f)
            if (certs.isEmpty() || certs.any { it != want }) throw Bad("the downloaded file is not signed by ReX VPN")
        }
        val pkg = try { a.packageManager.getPackageArchiveInfo(f.absolutePath, 0)?.packageName } catch (e: Throwable) { null }
        if (pkg != a.packageName) throw Bad("the downloaded file is damaged")
    }

    /** One try: goes on after the bytes [f] already has. */
    private fun download(apk: String, f: File, cancel: () -> Boolean, progress: (Int, Long) -> Unit) {
        Net.fetch(apk, "ReXVPN-Updater", tries = 1) { h ->
            var got = if (f.exists()) f.length() else 0L
            if (got > 0) h.setRequestProperty("Range", "bytes=$got-")
            h.setRequestProperty("Accept-Encoding", "identity")
            val code = h.responseCode
            if (code == 416) { f.delete(); throw Exception("starting again") }
            if (code != 200 && code != 206) throw Exception("HTTP $code")
            var total = h.contentLengthLong
            if (code == 206) {
                total = rangeTotal(h.getHeaderField("Content-Range"), got)
                if (total < 0) { f.delete(); throw Exception("starting again") }
            } else got = 0   // the server sends the whole file: write it from the start
            downloadProblem(got, total, 0)?.let { throw Bad(it) }
            val t0 = android.os.SystemClock.elapsedRealtime()
            h.inputStream.use { inp -> java.io.FileOutputStream(f, code == 206).use { out ->
                val b = ByteArray(65536); var last = -2; var lastMb = -1L
                while (true) {
                    if (cancel()) throw Exception("cancelled")
                    val n = inp.read(b); if (n < 0) break
                    got += n
                    downloadProblem(got, total, android.os.SystemClock.elapsedRealtime() - t0)?.let {
                        // too slow is not a broken file: the next try goes on from here
                        throw if (got > MAX_APK_BYTES || (total > 0 && got > total)) Bad(it) else Exception(it) }
                    out.write(b, 0, n)
                    val pct = if (total > 0) (got * 100 / total).toInt() else -1
                    if (pct != last || (pct < 0 && got shr 20 != lastMb)) { last = pct; lastMb = got shr 20; val g = got; Core.main.post { progress(pct, g) } }
                }
                if (total > 0 && got < total) throw Exception("download cut off")
            } }
        }
    }

    // ---- the copy in the phone's Download folder

    private fun findSaved(c: Context, name: String): Uri? {
        if (Build.VERSION.SDK_INT < 29) return oldFile(c, name).takeIf { it.exists() }?.let { Uri.fromFile(it) }
        val col = android.provider.MediaStore.Downloads.EXTERNAL_CONTENT_URI
        return try {
            c.contentResolver.query(col, arrayOf(android.provider.MediaStore.MediaColumns._ID),
                android.provider.MediaStore.MediaColumns.DISPLAY_NAME + "=? AND " + android.provider.MediaStore.MediaColumns.OWNER_PACKAGE_NAME + "=?",
                arrayOf(name, c.packageName), null)?.use { q -> if (q.moveToFirst()) android.content.ContentUris.withAppendedId(col, q.getLong(0)) else null }
        } catch (e: Throwable) { null }
    }

    /** Android 8 and 9: the public folder when the user allowed it, else the app's own folder. */
    private fun oldFile(c: Context, name: String): File {
        @Suppress("DEPRECATION") val pub = android.os.Environment.getExternalStoragePublicDirectory(android.os.Environment.DIRECTORY_DOWNLOADS)
        val ok = c.checkSelfPermission(android.Manifest.permission.WRITE_EXTERNAL_STORAGE) == android.content.pm.PackageManager.PERMISSION_GRANTED
        return File(if (ok) pub else (c.getExternalFilesDir(android.os.Environment.DIRECTORY_DOWNLOADS) ?: c.filesDir), name)
    }

    private fun dropSaved(c: Context, name: String) = try {
        if (Build.VERSION.SDK_INT < 29) oldFile(c, name).delete()
        else findSaved(c, name)?.let { c.contentResolver.delete(it, null, null) }
        Unit
    } catch (e: Throwable) { }

    /** Keep the checked APK in Download. A problem here never stops the update itself. */
    private fun keep(c: Context, f: File, name: String): Boolean = try {
        dropSaved(c, name)
        if (Build.VERSION.SDK_INT < 29) { val to = oldFile(c, name); to.parentFile?.mkdirs(); f.copyTo(to, overwrite = true) }
        else {
            val v = android.content.ContentValues()
            v.put(android.provider.MediaStore.MediaColumns.DISPLAY_NAME, name)
            v.put(android.provider.MediaStore.MediaColumns.MIME_TYPE, "application/vnd.android.package-archive")
            v.put(android.provider.MediaStore.MediaColumns.RELATIVE_PATH, android.os.Environment.DIRECTORY_DOWNLOADS)
            v.put(android.provider.MediaStore.MediaColumns.IS_PENDING, 1)
            val u = c.contentResolver.insert(android.provider.MediaStore.Downloads.EXTERNAL_CONTENT_URI, v) ?: throw Exception("no Download folder")
            try {
                c.contentResolver.openOutputStream(u)!!.use { o -> f.inputStream().use { it.copyTo(o, 65536) } }
                c.contentResolver.update(u, android.content.ContentValues().also { it.put(android.provider.MediaStore.MediaColumns.IS_PENDING, 0) }, null, null)
            } catch (e: Throwable) { c.contentResolver.delete(u, null, null); throw e }
        }
        true
    } catch (e: Throwable) { Core.log("Note: the update could not be saved in Download: " + (e.message ?: "error")); false }

    /** The file of the last install, so a file Android calls damaged is not used again. */
    @Volatile internal var lastName = ""
    internal fun forget(c: Context) { val n = lastName; if (n.isNotEmpty()) Thread { dropSaved(c.applicationContext, n) }.start() }

    /** Downloads [apk] (progress 0..100, -1 = unknown size), saves it in Download and hands it to the
     *  installer. [note] = short news for the window ("connection lost, going on…"). */
    fun run(a: Activity, apk: String, sha: String, cancel: () -> Boolean, note: (String) -> Unit, progress: (Int, Long) -> Unit, done: (String?) -> Unit) {
        if (!busy.compareAndSet(false, true)) { done("An update is already downloading"); return }
        Thread {
            val name = fileName(apk)
            // the unfinished file stays here between tries and app starts, so nothing is downloaded twice
            val f = File(a.cacheDir, "$name.part")
            fun say(t: String) = Core.main.post { note(t) }
            var err: String? = null
            try {
                a.cacheDir.listFiles()?.forEach { if (it.name != f.name && (it.name.startsWith("update-") || it.name.endsWith(".apk.part"))) it.delete() }
                // Downloaded before and still good: use it, no new download.
                var ready = false
                findSaved(a, name)?.let { u ->
                    try {
                        say("Checking the file in Download…")
                        a.contentResolver.openInputStream(u)!!.use { i -> f.outputStream().use { i.copyTo(it, 65536) } }
                        check(a, f, sha); ready = true
                    } catch (e: Throwable) { f.delete(); dropSaved(a, name) }
                }
                val fromSaved = ready
                var t = 0
                while (!ready) {
                    try { download(apk, f, cancel, progress); say("Checking the file…"); check(a, f, sha); ready = true }
                    catch (e: Throwable) {
                        if (e.message == "cancelled" || cancel()) throw Exception("cancelled")
                        val bad = e is Bad
                        if (bad) f.delete()   // damaged or wrong file: never go on from it
                        if (++t >= TRIES) throw e
                        say(if (bad) "The file was damaged, downloading it again…" else "Connection lost, going on in a moment…")
                        for (i in 1..minOf(30, 3 * t)) { if (cancel()) throw Exception("cancelled"); Thread.sleep(1000) }
                    }
                }
                val saved = fromSaved || keep(a, f, name)
                if (saved) say("Saved in Download · installing…")
                lastName = name
                val pi = a.packageManager.packageInstaller
                val sp = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL)
                sp.setAppPackageName(a.packageName)
                if (Build.VERSION.SDK_INT >= 31) sp.setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_NOT_REQUIRED)
                val sid = pi.createSession(sp)
                pi.openSession(sid).use { s ->
                    s.openWrite("base.apk", 0, f.length()).use { out -> f.inputStream().use { it.copyTo(out, 65536) }; s.fsync(out) }
                    val fl = PendingIntent.FLAG_UPDATE_CURRENT or (if (Build.VERSION.SDK_INT >= 31) PendingIntent.FLAG_MUTABLE else 0)
                    s.commit(PendingIntent.getBroadcast(a, sid, Intent(a, Receiver::class.java), fl).intentSender)
                }
                f.delete()   // the copy in Download stays, only the working copy goes
            } catch (e: Throwable) {
                err = if (e.message == "cancelled") "" else "Update failed: " + (e.message ?: "download error") + ". Tap Update now to go on."
            } finally { busy.set(false) }
            Core.main.post { done(err) }
        }.start()
    }

    /** The installer answers here: ask the user to confirm, or say what went wrong. */
    class Receiver : BroadcastReceiver() {
        override fun onReceive(c: Context, i: Intent) {
            when (val st = i.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)) {
                PackageInstaller.STATUS_PENDING_USER_ACTION -> {
                    @Suppress("DEPRECATION") val confirm = i.getParcelableExtra<Intent>(Intent.EXTRA_INTENT)
                    if (confirm != null) { confirm.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK); try { c.startActivity(confirm) } catch (e: Exception) { } }
                }
                PackageInstaller.STATUS_SUCCESS -> { }
                PackageInstaller.STATUS_FAILURE_INVALID -> {
                    // Android could not read the file: throw it away, the next Update downloads a new one
                    Installer.forget(c)
                    Toast.makeText(c, "The update file was damaged and was removed. Tap Update again to download it fresh.", Toast.LENGTH_LONG).show()
                }
                else -> if (st != PackageInstaller.STATUS_FAILURE_ABORTED)
                    Toast.makeText(c, "Update not installed" + (i.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE)?.let { ": $it" } ?: ""), Toast.LENGTH_LONG).show()
            }
        }
    }
}

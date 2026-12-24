package com.rex.vpn

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.net.URI

/** Checks GitHub Releases for a newer ReX VPN and reports the version + download page. */
object Update {
    // NOT /releases/latest: that endpoint skips pre-releases, and with the Settings
    // "Test updates" toggle ON they must be offered too. OFF (default) filters them
    // out in parse(), so users only ever see public releases.
    private const val API = "https://api.github.com/repos/chaliraza777/ReXVPN/releases?per_page=30"
    private const val PAGE = "https://github.com/chaliraza777/ReXVPN/releases/latest"

    data class Info(val latest: String, val current: String, val newer: Boolean, val url: String, val notes: String, val published: Long = 0, val apk: String = "",
                    val vc: Long = 0, val pre: Boolean = false, val sha: String = "")

    internal fun vcOf(tag: String, body: String): Long {
        Regex("""\bvc:(\d{1,9})\b""").find(body)?.groupValues?.get(1)?.toLongOrNull()?.let { return it }
        val v = parseVer(tag) ?: return 0
        return if (v.first.size == 3 && v.first[0] == 0L && v.first[1] == 1L && v.second.isEmpty()) 100 + v.first[2] else 0
    }

    private const val DL = "https://github.com/chaliraza777/ReXVPN/releases/download/"
    /** The release's APK file, only from this repo's own downloads. */
    internal fun apkOf(o: JSONObject): String {
        val a = o.optJSONArray("assets") ?: return ""
        for (i in 0 until a.length()) {
            val x = a.optJSONObject(i) ?: continue
            val u = x.optString("browser_download_url")
            if (x.optString("name").endsWith(".apk", true) && u.startsWith(DL) && !u.contains("/../")) return u
        }
        return ""
    }

    /** SHA-256 of that APK as GitHub lists it ("sha256:…"), "" when GitHub does not say. */
    internal fun shaOf(o: JSONObject): String {
        val u = apkOf(o); if (u.isEmpty()) return ""
        val a = o.optJSONArray("assets") ?: return ""
        for (i in 0 until a.length()) {
            val x = a.optJSONObject(i) ?: continue
            if (x.optString("browser_download_url") != u) continue
            val d = x.optString("digest").lowercase()
            val h = d.removePrefix("sha256:")
            return if (d.startsWith("sha256:") && h.length == 64 && h.all { it in '0'..'9' || it in 'a'..'f' }) h else ""
        }
        return ""
    }

    private val VER = Regex("""^[vV]?(\d+(?:\.\d+)*)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$""")

    internal fun parseVer(s: String): Pair<List<Long>, String>? {
        val m = VER.matchEntire(s.trim()) ?: return null
        val core = m.groupValues[1].split('.').map { it.toLongOrNull() ?: return null }
        if (core.size == 1 && core[0] > 999) return null
        return core to m.groupValues[2]
    }

    internal fun compareVer(a: String, b: String): Int {
        val x = parseVer(a) ?: return if (parseVer(b) == null) 0 else -1
        val y = parseVer(b) ?: return 1
        for (i in 0 until maxOf(x.first.size, y.first.size)) {
            val p = x.first.getOrElse(i) { 0L }; val q = y.first.getOrElse(i) { 0L }
            if (p != q) return if (p > q) 1 else -1
        }
        if (x.second.isEmpty() != y.second.isEmpty()) return if (x.second.isEmpty()) 1 else -1
        fun chunks(t: String) = Regex("""\d+|\D+""").findAll(t).map { it.value }.toList()
        val xs = chunks(x.second); val ys = chunks(y.second)
        for (i in 0 until maxOf(xs.size, ys.size)) {
            val p = xs.getOrNull(i) ?: return -1; val q = ys.getOrNull(i) ?: return 1
            val pn = p.toLongOrNull(); val qn = q.toLongOrNull()
            val c = if (pn != null && qn != null) pn.compareTo(qn) else p.compareTo(q)
            if (c != 0) return c
        }
        return 0
    }

    internal fun newer(a: String, b: String) = compareVer(a, b) > 0

    internal fun trustedPage(u: String): String {
        val uri = try { URI(u) } catch (e: Exception) { return PAGE }
        val path = uri.path ?: return PAGE
        val ok = uri.scheme == "https" && uri.host == "github.com" && uri.userInfo == null &&
            (path == "/chaliraza777/ReXVPN" || path.startsWith("/chaliraza777/ReXVPN/")) &&
            path.split('/').none { it == ".." || it == "." }
        return if (ok) u else PAGE
    }

    private fun publishedAt(o: JSONObject): Long = try {
        java.time.Instant.parse(o.optString("published_at").ifEmpty { o.optString("created_at") }).toEpochMilli()
    } catch (e: Exception) { 0L }

    private fun infoOf(o: JSONObject, cur: String, includePre: Boolean): Info? {
        if (o.optBoolean("draft")) return null
        if (!includePre && o.optBoolean("prerelease")) return null
        val tag = o.optString("tag_name").trim().ifEmpty { o.optString("name").trim() }
        val v = parseVer(tag) ?: return null
        val latest = v.first.joinToString(".") + if (v.second.isEmpty()) "" else "-" + v.second
        val body = o.optString("body")
        return Info(latest, cur, newer(latest, cur), trustedPage(o.optString("html_url")), body.take(1000), publishedAt(o), apkOf(o),
            vcOf(tag, body), o.optBoolean("prerelease"), shaOf(o))
    }

    internal fun parse(body: String, cur: String, includePre: Boolean = false, curVc: Long = 0): Info? {
        if (parseVer(cur) == null) return null
        return try {
        val t = body.trim()
        val list = when {
            t.startsWith("[") -> JSONArray(t).let { a -> (0 until a.length()).mapNotNull { a.optJSONObject(it) } }
            t.startsWith("{") -> listOf(JSONObject(t))
            else -> listOf()
        }
        val eligible = list.mapNotNull { infoOf(it, cur, includePre) }
        if (curVc > 0 && eligible.isNotEmpty()) {
            val best = eligible.filter { it.vc > 0 }.maxByOrNull { it.vc }
                ?: return eligible.maxWithOrNull { x, y -> compareVer(x.latest, y.latest) }!!.copy(newer = false)
            return best.copy(newer = best.vc > curVc)
        }
        val cand = if (includePre) eligible.maxWithOrNull(
            compareBy<Info> { it.published }.thenComparator { a, b -> compareVer(a.latest, b.latest) })
        else eligible.maxWithOrNull { a, b -> compareVer(a.latest, b.latest) }
        if (cand == null) null else {
        val curPub = list.mapNotNull { infoOf(it, cur, true) }
            .firstOrNull { compareVer(it.latest, cur) == 0 }?.published ?: 0L
        val betaLineAhead = !includePre && (parseVer(cur)?.first?.firstOrNull() ?: 1L) == 0L &&
            list.mapNotNull { infoOf(it, cur, true) }.any { it.published > cand.published && cand.published > 0 }
        val isNewer = cand.latest != cur && !betaLineAhead && !(curVc > 0 && cand.vc in 1..curVc) && when {
            curPub > 0 && cand.published > 0 -> cand.published > curPub
            else -> newer(cand.latest, cur)
        }
        cand.copy(newer = isNewer)
        }
    } catch (e: Throwable) { null }
    }

    internal fun latestFromPage(cur: String): Info? = Net.fetch(PAGE, "ReXVPN", follow = false) { h ->
        val loc = h.getHeaderField("Location") ?: throw Exception("no redirect")
        infoFromTagUrl(loc, cur)
    }
    internal fun infoFromTagUrl(loc: String, cur: String): Info? {
        val tag = loc.substringAfter("/releases/tag/", "").substringBefore('?').substringBefore('#')
        val v = parseVer(tag) ?: return null
        val c = parseVer(cur) ?: return null
        if (v.second.isNotEmpty()) return null
        val latest = v.first.joinToString(".")
        val isNewer = c.first.firstOrNull() != 0L &&
            (if (c.second.isEmpty()) newer(latest, cur) else newer(latest, c.first.joinToString(".")))
        return Info(latest, cur, isNewer, trustedPage("https://github.com/chaliraza777/ReXVPN/releases/tag/$tag"), "", 0,
            DL + tag + "/ReXVPN-" + latest + ".apk")
    }

    const val CHECK_EVERY_MS = 6 * 60 * 60_000L
    const val SNOOZE_MS = 24 * 60 * 60_000L

    // POPUP DESACTIVE POUR CRG TUN - NE JAMAIS AFFICHER
    internal fun shouldPopup(newer: Boolean, latest: String, skipped: String, snoozeUntil: Long, now: Long): Boolean =
        false

    internal fun checkDue(lastCheck: Long, now: Long): Boolean = false

    internal fun highlights(notes: String): String {
        val lines = notes.lines().map { it.trim() }
            .filter { it.startsWith("- ") || it.startsWith("* ") }
            .map { "• " + it.drop(2).replace("**", "").replace("`", "").take(110) }
            .take(4)
        return lines.joinToString("\n")
    }

    /** UPDATE DESACTIVE - ne verifie plus jamais, retourne direct "pas de mise a jour" */
    fun check(c: Context, post: (Info?) -> Unit) {
        Core.main.post { post(null) }
        return
    }
}

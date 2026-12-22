package com.rex.vpn

import org.json.JSONObject
import java.time.DayOfWeek
import java.time.LocalDate
import java.time.format.DateTimeFormatter
import java.time.temporal.TemporalAdjusters
import java.util.Locale

/**
 * Daily usage history behind the Usage card (DAY / WEEK / MONTH).
 *
 * One record per local calendar day: download/upload bytes, connected
 * seconds, longest single session, peak throughput, and bytes split by
 * server (config display name) and by protocol label. TunService records
 * deltas as traffic flows; this object is pure aggregation + JSON so it is
 * unit-tested without Android.
 *
 * Honesty note: history only exists from the version that introduced it
 * (v1.0.14). Older usage lives in each config's all-time total and is NOT
 * back-filled into days we never measured — no invented history, and the
 * recorded deltas are the same bytes added to the per-config totals, so
 * nothing is double counted.
 */
object UsageHist {
    class Day(
        var down: Long = 0, var up: Long = 0,
        var sessSec: Long = 0, var longestSec: Long = 0, var peakBps: Long = 0,
        val servers: MutableMap<String, Long> = mutableMapOf(),
        val protos: MutableMap<String, Long> = mutableMapOf()
    ) {
        val total: Long get() = down + up
        val active: Boolean get() = sessSec > 0 || total > 0
    }

    enum class Period { DAY, WEEK, MONTH }

    private val fmt: DateTimeFormatter = DateTimeFormatter.ISO_LOCAL_DATE
    fun key(d: LocalDate): String = d.format(fmt)
    fun parseKey(k: String): LocalDate? = try { LocalDate.parse(k, fmt) } catch (e: Exception) { null }

    /** Keep a little over a year; older days are pruned on record. */
    const val KEEP_DAYS = 400L

    fun record(
        hist: MutableMap<String, Day>, date: LocalDate,
        down: Long, up: Long, sessSec: Long, longestSec: Long, peakBps: Long,
        server: String, proto: String
    ) {
        if (down <= 0 && up <= 0 && sessSec <= 0 && longestSec <= 0 && peakBps <= 0) return
        val d = hist.getOrPut(key(date)) { Day() }
        d.down += down.coerceAtLeast(0); d.up += up.coerceAtLeast(0)
        d.sessSec += sessSec.coerceAtLeast(0)
        if (longestSec > d.longestSec) d.longestSec = longestSec
        if (peakBps > d.peakBps) d.peakBps = peakBps
        val bytes = down.coerceAtLeast(0) + up.coerceAtLeast(0)
        if (bytes > 0) {
            if (server.isNotBlank()) d.servers[server] = (d.servers[server] ?: 0) + bytes
            if (proto.isNotBlank()) d.protos[proto] = (d.protos[proto] ?: 0) + bytes
        }
        val cutoff = date.minusDays(KEEP_DAYS)
        hist.keys.removeAll { k -> parseKey(k)?.isBefore(cutoff) == true }
    }

    /** Inclusive date range shown for a period containing [today]. */
    fun range(today: LocalDate, period: Period): Pair<LocalDate, LocalDate> = when (period) {
        Period.DAY -> today to today
        Period.WEEK -> today.with(TemporalAdjusters.previousOrSame(DayOfWeek.MONDAY)) to
            today.with(TemporalAdjusters.nextOrSame(DayOfWeek.SUNDAY))
        Period.MONTH -> today.withDayOfMonth(1) to today.with(TemporalAdjusters.lastDayOfMonth())
    }

    class Agg(
        val down: Long, val up: Long, val sessSec: Long,
        val longestSec: Long, val peakBps: Long,
        val servers: Map<String, Long>, val protos: Map<String, Long>
    ) { val total: Long get() = down + up }

    fun aggregate(hist: Map<String, Day>, from: LocalDate, to: LocalDate): Agg {
        var down = 0L; var up = 0L; var sess = 0L; var longest = 0L; var peak = 0L
        val servers = mutableMapOf<String, Long>(); val protos = mutableMapOf<String, Long>()
        var d = from
        while (!d.isAfter(to)) {
            hist[key(d)]?.let { day ->
                down += day.down; up += day.up; sess += day.sessSec
                if (day.longestSec > longest) longest = day.longestSec
                if (day.peakBps > peak) peak = day.peakBps
                day.servers.forEach { (k, v) -> servers[k] = (servers[k] ?: 0) + v }
                day.protos.forEach { (k, v) -> protos[k] = (protos[k] ?: 0) + v }
            }
            d = d.plusDays(1)
        }
        return Agg(down, up, sess, longest, peak, servers, protos)
    }

    /** Consecutive active days ending today (or yesterday, if today has no
     *  usage yet — the streak is not broken until a full day is missed). */
    fun streak(hist: Map<String, Day>, today: LocalDate): Int {
        var d = if (hist[key(today)]?.active == true) today else today.minusDays(1)
        var n = 0
        while (hist[key(d)]?.active == true) { n++; d = d.minusDays(1) }
        return n
    }

    /** Top [n] entries by bytes, the rest folded into "Other". Shares sum to 1. */
    fun breakdown(map: Map<String, Long>, n: Int = 5): List<Pair<String, Long>> {
        val sorted = map.entries.filter { it.value > 0 }
            .sortedWith(compareByDescending<Map.Entry<String, Long>> { it.value }.thenBy { it.key })
        if (sorted.size <= n) return sorted.map { it.key to it.value }
        val top = sorted.take(n).map { it.key to it.value }.toMutableList()
        top.add("Other" to sorted.drop(n).sumOf { it.value })
        return top
    }

    fun share(part: Long, total: Long): Double =
        if (total <= 0) 0.0 else (part.toDouble() / total).coerceIn(0.0, 1.0)

    /** 43s / 1m 43s / 16m 54s / 2h 5m */
    fun fmtDuration(sec: Long): String {
        val s = sec.coerceAtLeast(0)
        return when {
            s < 60 -> "${s}s"
            s < 3600 -> "${s / 60}m ${s % 60}s"
            else -> "${s / 3600}h ${(s % 3600) / 60}m"
        }
    }

    fun rangeLabel(from: LocalDate, to: LocalDate, period: Period): String {
        val f = DateTimeFormatter.ofPattern("MMM d", Locale.US)
        return when (period) {
            Period.DAY -> from.format(DateTimeFormatter.ofPattern("EEE, MMM d", Locale.US))
            Period.WEEK, Period.MONTH -> from.format(f) + " – " + to.format(f)
        }
    }

    // ---- JSON persistence (stored encrypted via Store, names included) ----

    fun encode(hist: Map<String, Day>): String {
        val root = JSONObject()
        for ((k, d) in hist) {
            val o = JSONObject()
                .put("d", d.down).put("u", d.up).put("s", d.sessSec)
                .put("l", d.longestSec).put("p", d.peakBps)
            o.put("srv", JSONObject(d.servers as Map<*, *>))
            o.put("pro", JSONObject(d.protos as Map<*, *>))
            root.put(k, o)
        }
        return root.toString()
    }

    fun decode(json: String): MutableMap<String, Day> {
        val out = mutableMapOf<String, Day>()
        val root = try { JSONObject(json) } catch (e: Exception) { return out }
        for (k in root.keys()) {
            if (parseKey(k) == null) continue
            val o = root.optJSONObject(k) ?: continue
            val day = Day(
                o.optLong("d").coerceAtLeast(0), o.optLong("u").coerceAtLeast(0),
                o.optLong("s").coerceAtLeast(0), o.optLong("l").coerceAtLeast(0),
                o.optLong("p").coerceAtLeast(0)
            )
            o.optJSONObject("srv")?.let { m -> for (n in m.keys()) m.optLong(n).takeIf { it > 0 }?.let { day.servers[n] = it } }
            o.optJSONObject("pro")?.let { m -> for (n in m.keys()) m.optLong(n).takeIf { it > 0 }?.let { day.protos[n] = it } }
            out[k] = day
        }
        return out
    }
}

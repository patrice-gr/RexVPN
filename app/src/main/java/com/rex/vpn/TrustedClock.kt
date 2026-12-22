package com.rex.vpn

import android.content.Context
import android.os.SystemClock

/**
 * The time used for locked-config expiry. Turning the phone's clock back must not bring
 * an expired config back to life, so the answer is never earlier than:
 *  - the latest time this app has already seen (kept on disk, so it survives restarts), and
 *  - the last real time from the internet (an HTTPS "Date" header) plus the time that has
 *    passed since then on the phone's uptime clock, which the user can not change.
 * A real time from the internet also corrects a clock that was set too far ahead.
 */
object TrustedClock {
    private const val P = "tclock"
    private val lock = Any()

    /** The trusted "now" in epoch millis. */
    fun now(c: Context): Long = synchronized(lock) {
        val sp = c.getSharedPreferences(P, Context.MODE_PRIVATE)
        val r = pick(System.currentTimeMillis(), sp.getLong("max", 0L), sp.getLong("net", 0L), sp.getLong("netUp", -1L),
            SystemClock.elapsedRealtime(), sp.getInt("netBoot", -1), bootCount(c))
        if (r > sp.getLong("max", 0L)) sp.edit().putLong("max", r).apply()
        r
    }

    /** Pure rule (unit-tested). net/netUp/netBoot: the last internet time, the uptime then, the boot then. */
    internal fun pick(phone: Long, max: Long, net: Long, netUp: Long, up: Long, netBoot: Int, boot: Int): Long {
        var t = maxOf(phone, max)
        // Same boot (uptime only grows within one boot): internet time + time passed since.
        if (net > 0 && netUp >= 0 && up >= netUp && (boot < 0 || netBoot < 0 || boot == netBoot)) t = maxOf(t, net + (up - netUp))
        return t
    }

    /** A real time from the internet (HTTPS answer "Date" header): remembered, and it also replaces
     *  a "latest seen" time that was only in the future because the clock was set ahead. */
    fun learn(c: Context, dateHeader: String?) {
        val net = parseDate(dateHeader) ?: return
        synchronized(lock) {
            val sp = c.getSharedPreferences(P, Context.MODE_PRIVATE)
            sp.edit().putLong("net", net).putLong("netUp", SystemClock.elapsedRealtime())
                .putInt("netBoot", bootCount(c)).putLong("max", net).apply()
        }
    }

    internal fun parseDate(h: String?): Long? {
        if (h.isNullOrBlank()) return null
        return try {
            val t = java.time.ZonedDateTime.parse(h.trim(), java.time.format.DateTimeFormatter.RFC_1123_DATE_TIME).toInstant().toEpochMilli()
            if (t < 1_700_000_000_000L) null else t   // nonsense / far past: ignore
        } catch (e: Exception) { null }
    }

    /** Asks a fixed HTTPS address (through the tunnel when connected) for the real time. */
    fun sync(c: Context): Boolean = try {
        Net.fetch("https://cloudflare-dns.com/dns-query?name=github.com&type=A", "ReXVPN") { h ->
            h.setRequestProperty("Accept", "application/dns-json")
            h.connectTimeout = 8000; h.readTimeout = 8000
            h.responseCode
            val d = h.getHeaderField("Date")
            learn(c, d)
            d != null
        }
    } catch (e: Throwable) { false }

    private fun bootCount(c: Context): Int = try {
        android.provider.Settings.Global.getInt(c.contentResolver, android.provider.Settings.Global.BOOT_COUNT)
    } catch (e: Throwable) { -1 }
}

package com.rex.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.LocalDate

/** Usage card history: recording, day/week/month aggregation, donut
 *  breakdown, streak, and the capsule-centring + settings-toggle logic. */
class UsageHistTest {
    private val today: LocalDate = LocalDate.of(2026, 12, 13)   // a Sunday

    private fun hist(): MutableMap<String, UsageHist.Day> {
        val h = mutableMapOf<String, UsageHist.Day>()
        // today, yesterday, 3 days ago (gap), earlier this month, last month
        UsageHist.record(h, today, 1_000_000, 200_000, 600, 540, 5_000_000, "Germany 1", "VLESS + TLS")
        UsageHist.record(h, today.minusDays(1), 500_000, 100_000, 300, 300, 3_000_000, "Germany 1", "VLESS + TLS")
        UsageHist.record(h, today.minusDays(1), 100_000, 0, 60, 120, 9_000_000, "Holland", "SSH TLS")
        UsageHist.record(h, today.minusDays(3), 2_000_000, 0, 900, 900, 1_000_000, "Holland", "SSH TLS")
        UsageHist.record(h, LocalDate.of(2026, 12, 1), 4_000_000, 1_000_000, 1800, 1800, 8_000_000, "Germany 2", "Trojan + TLS")
        UsageHist.record(h, LocalDate.of(2026, 11, 30), 7_000_000, 0, 60, 60, 1_000_000, "Old", "VLESS + TLS")
        return h
    }

    @Test fun ranges() {
        assertEquals(today to today, UsageHist.range(today, UsageHist.Period.DAY))
        val (wf, wt) = UsageHist.range(today, UsageHist.Period.WEEK)
        assertEquals(LocalDate.of(2026, 12, 7), wf)    // Monday
        assertEquals(LocalDate.of(2026, 12, 13), wt)   // Sunday
        val (mf, mt) = UsageHist.range(today, UsageHist.Period.MONTH)
        assertEquals(LocalDate.of(2026, 12, 1), mf)
        assertEquals(LocalDate.of(2026, 12, 31), mt)
    }

    @Test fun aggregateDayWeekMonth() {
        val h = hist()
        val day = UsageHist.aggregate(h, today, today)
        assertEquals(1_200_000, day.total); assertEquals(600, day.sessSec)
        assertEquals(540, day.longestSec); assertEquals(5_000_000, day.peakBps)
        val (wf, wt) = UsageHist.range(today, UsageHist.Period.WEEK)
        val week = UsageHist.aggregate(h, wf, wt)
        assertEquals(1_200_000 + 700_000 + 2_000_000, week.total)
        assertEquals(900, week.longestSec)              // max, not sum
        assertEquals(9_000_000, week.peakBps)
        val (mf, mt) = UsageHist.range(today, UsageHist.Period.MONTH)
        val month = UsageHist.aggregate(h, mf, mt)
        assertEquals(week.total + 5_000_000, month.total)   // November excluded
        assertEquals(1800, month.longestSec)
        assertEquals(1_800_000L, month.servers["Germany 1"])
        assertEquals(2_100_000L, month.servers["Holland"])
        assertEquals(1_800_000L, month.protos["VLESS + TLS"])
        assertEquals(2_100_000L, month.protos["SSH TLS"])
    }

    @Test fun streakEndsTodayOrYesterday() {
        val h = hist()
        assertEquals(2, UsageHist.streak(h, today))                 // today + yesterday, gap before
        assertEquals(2, UsageHist.streak(h, today.plusDays(1)))     // today empty: streak still alive
        assertEquals(0, UsageHist.streak(h, today.plusDays(2)))     // full day missed: broken
        assertEquals(0, UsageHist.streak(mutableMapOf(), today))
    }

    @Test fun breakdownTopAndOther() {
        val map = (1..8).associate { "s$it" to (it * 100L) }
        val b = UsageHist.breakdown(map, 5)
        assertEquals(6, b.size)
        assertEquals("s8" to 800L, b[0])
        assertEquals("Other" to 600L, b[5])             // 100+200+300
        assertEquals(map.values.sum(), b.sumOf { it.second })
        val shares = b.map { UsageHist.share(it.second, b.sumOf { x -> x.second }) }
        assertEquals(1.0, shares.sum(), 0.0001)
        assertTrue(UsageHist.breakdown(emptyMap()).isEmpty())
        assertEquals(0.0, UsageHist.share(5, 0), 0.0)
    }

    @Test fun recordIgnoresEmptyAndPrunes() {
        val h = mutableMapOf<String, UsageHist.Day>()
        UsageHist.record(h, today, 0, 0, 0, 0, 0, "X", "Y")
        assertTrue(h.isEmpty())
        UsageHist.record(h, today.minusDays(500), 10, 0, 1, 1, 1, "Old", "P")
        UsageHist.record(h, today, 10, 0, 1, 1, 1, "New", "P")
        assertEquals(setOf(UsageHist.key(today)), h.keys)
    }

    @Test fun jsonRoundTrip() {
        val h = hist()
        val back = UsageHist.decode(UsageHist.encode(h))
        assertEquals(h.keys, back.keys)
        val d = back[UsageHist.key(today)]!!
        assertEquals(1_000_000, d.down); assertEquals(200_000, d.up)
        assertEquals(1_200_000L, d.servers["Germany 1"])
        assertTrue(UsageHist.decode("not json").isEmpty())
        assertTrue(UsageHist.decode("{}").isEmpty())
    }

    @Test fun durationFormat() {
        assertEquals("0s", UsageHist.fmtDuration(0))
        assertEquals("43s", UsageHist.fmtDuration(43))
        assertEquals("1m 43s", UsageHist.fmtDuration(103))
        assertEquals("16m 54s", UsageHist.fmtDuration(1014))
        assertEquals("2h 5m", UsageHist.fmtDuration(7500))
    }

    @Test fun capsuleCentreFitsStatusAndSpeed() {
        for (w in listOf(320, 360, 412)) {
            assertTrue("centre at $w", CapsuleGeo.centerWidth(w) >= 180)
            assertTrue("stack at $w", CapsuleGeo.stackWidth(w) >= 88)
            assertTrue("segment at $w",
                CapsuleGeo.segWidth(w) >= CapsuleGeo.segInset(w) + CapsuleGeo.iconSize(w))
        }
    }

    @Test fun settingsToggleLogic() {
        assertTrue(ToggleUi.next(false)); assertTrue(!ToggleUi.next(true))
        // plain toggles repaint in place; only dependent-row toggles redraw
        for (k in listOf("boot", "nspeed", "kill", "ipv6", "lan", "quic", "sniff", "mux", "game"))
            assertTrue(k, !ToggleUi.needsRedraw(k))
        assertTrue(ToggleUi.needsRedraw("frag"))
        assertTrue(ToggleUi.needsRedraw("share"))
        assertTrue(ToggleUi.needsRedraw("autore"))   // shows / hides Reconnect tries + Wait rows
    }
}

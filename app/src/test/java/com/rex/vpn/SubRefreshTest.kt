package com.rex.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Subscription refresh keeps config ids (chosen config, usage, ping) and the other groups' order. */
class SubRefreshTest {
    private var n = 0
    private fun id() = "new" + (++n)
    // test key: the part before '#' stands for "same config, maybe changed settings"
    private val key: (String) -> String = { it.substringBefore('#') }

    @Test fun sameLinkKeepsIdUsageAndPing() {
        val all = listOf(
            Profile("d1", "default", "vless://a"),
            Profile("s1", "sub", "vless://x#1", ping = 80, used = 500, usedUp = 100, usedDown = 400),
            Profile("s2", "sub", "vless://y#1", ping = 90),
            Profile("d2", "default", "vless://b"))
        val out = Store.mergeGroup(all, "sub", listOf("vless://x#1", "vless://y#1"), key, ::id)
        assertEquals(listOf("d1", "s1", "s2", "d2"), out.map { it.id })
        assertEquals(80, out[1].ping); assertEquals(500L, out[1].used); assertEquals(400L, out[1].usedDown)
    }

    @Test fun changedSettingsKeepIdButResetPing() {
        val all = listOf(Profile("s1", "sub", "vless://x#old", ping = 80, used = 9))
        val out = Store.mergeGroup(all, "sub", listOf("vless://x#new"), key, ::id)
        assertEquals("s1", out[0].id)
        assertEquals("vless://x#new", out[0].link)
        assertEquals(-1, out[0].ping)
        assertEquals(9L, out[0].used)
    }

    @Test fun removedAndAddedConfigs() {
        val all = listOf(Profile("s1", "sub", "vless://x#1"), Profile("s2", "sub", "vless://y#1"))
        val out = Store.mergeGroup(all, "sub", listOf("vless://y#1", "vless://z#1"), key, ::id)
        assertEquals(listOf("s2", "new1"), out.map { it.id })
        assertTrue(out.all { it.group == "sub" })
    }

    @Test fun duplicatesEachKeepTheirOwnId() {
        val all = listOf(Profile("s1", "sub", "vless://x#1"), Profile("s2", "sub", "vless://x#1"))
        val out = Store.mergeGroup(all, "sub", listOf("vless://x#1", "vless://x#1", "vless://x#1"), key, ::id)
        assertEquals(listOf("s1", "s2", "new1"), out.map { it.id })
    }

    @Test fun firstDownloadGoesToTheEnd() {
        val all = listOf(Profile("d1", "default", "vless://a"))
        val out = Store.mergeGroup(all, "sub", listOf("vless://x#1"), key, ::id)
        assertEquals(listOf("d1", "new1"), out.map { it.id })
    }

    @Test fun otherGroupsUntouched() {
        val all = listOf(Profile("o1", "other", "vless://x#1"), Profile("s1", "sub", "vless://q#1"))
        val out = Store.mergeGroup(all, "sub", listOf("vless://x#1"), key, ::id)
        // same link in another group is never taken over
        assertEquals(listOf("o1", "new1"), out.map { it.id })
        assertEquals("other", out[0].group)
    }

    @Test fun retrySettings() {
        assertEquals(3_000L, RetryWait.waitMs("3 s"))
        assertEquals(5_000L, RetryWait.waitMs("5 s"))
        assertEquals(10_000L, RetryWait.waitMs("10 s"))
        assertEquals(3_000L, RetryWait.waitMs("junk"))
        assertEquals(10, RetryWait.maxTries("10"))
        assertEquals(0, RetryWait.maxTries("Unlimited"))
        assertFalse(RetryWait.exhausted(9, 10))
        assertTrue(RetryWait.exhausted(10, 10))
        assertFalse(RetryWait.exhausted(5000, 0))   // unlimited never runs out
        assertFalse(RetryWait.longWait(10))
        assertTrue(RetryWait.longWait(11))
    }

    @Test fun batterySaving() {
        assertEquals(1, Battery.meterSecs(true))
        assertEquals(10, Battery.meterSecs(false))
        assertEquals(5, Battery.healthEvery(true))    // 5 polls × 3 s = 15 s
        assertEquals(12, Battery.healthEvery(false))  // 12 polls × 10 s = 120 s with the screen off
        assertEquals(10L, Battery.pollSecs(false))
    }

    @Test fun moveInsideItsGroupOnly() {
        val all = listOf(Profile("a", "default", "l1"), Profile("s1", "sub", "l2"), Profile("b", "default", "l3"),
            Profile("s2", "sub", "l4"), Profile("c", "default", "l5"))
        assertEquals(listOf("b", "s1", "a", "s2", "c"), Store.moveInGroup(all, "b", -1)!!.map { it.id })
        assertEquals(listOf("a", "s2", "b", "s1", "c"), Store.moveInGroup(all, "s1", 1)!!.map { it.id })
        assertEquals(listOf("c", "s1", "a", "s2", "b"), Store.moveInGroup(all, "c", Int.MIN_VALUE)!!.map { it.id })
        assertEquals(null, Store.moveInGroup(all, "a", -1))   // already first
        assertEquals(null, Store.moveInGroup(all, "s2", 1))   // already last of its group
        assertEquals(null, Store.moveInGroup(all, "nope", 1))
    }

    @Test fun moveInWholeListWhenDefaultShowsAll() {
        val all = listOf(Profile("a", "default", "l1"), Profile("s1", "sub", "l2"), Profile("b", "default", "l3"))
        assertEquals(listOf("s1", "a", "b"), Store.moveInGroup(all, "s1", -1, whole = true)!!.map { it.id })
        assertEquals(listOf("b", "a", "s1"), Store.moveInGroup(all, "b", Int.MIN_VALUE, whole = true)!!.map { it.id })
        assertEquals(null, Store.moveInGroup(all, "b", 1, whole = true))
    }
    @Test fun sameServerConfigsNeverSwap() {
        // two configs of one server (same key), both links change order on the panel
        val all = listOf(Profile("a", "sub", "vless://x#1"), Profile("b", "sub", "vless://x#2"))
        val out = Store.mergeGroup(all, "sub", listOf("vless://x#2", "vless://x#1"), key, ::id)
        assertEquals("vless://x#1", out.first { it.id == "a" }.link)
        assertEquals("vless://x#2", out.first { it.id == "b" }.link)
    }

    @Test fun refreshKeepsManualOrderAndAddsNewAtTheEnd() {
        val all = listOf(Profile("c", "sub", "vless://z#1"), Profile("a", "sub", "vless://x#1"), Profile("b", "sub", "vless://y#1"))
        val out = Store.mergeGroup(all, "sub", listOf("vless://x#1", "vless://y#1", "vless://z#1", "vless://w#1"), key, ::id)
        assertEquals(listOf("c", "a", "b", "new1"), out.map { it.id })
    }
    @Test fun sameNameChangedLinksKeepTheirOwnUsage() {
        // both configs of one server change a setting: each keeps its own usage
        val all = listOf(Profile("a", "sub", "vless://x#path=/aa&v=1", used = 5), Profile("b", "sub", "vless://x#path=/bb&v=1", used = 9))
        val out = Store.mergeGroup(all, "sub", listOf("vless://x#path=/bb&v=2", "vless://x#path=/aa&v=2"), key, ::id)
        assertEquals(5L, out.first { it.link.contains("/aa") }.used)
        assertEquals(9L, out.first { it.link.contains("/bb") }.used)
    }
}

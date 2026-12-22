package com.rex.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Pure logic behind tools/settings/storage: rules, DNS, ports, subscription usage, store round-trips, per-app choice. */
class ToolsTest {

    // ---- Core.ruleList ----

    // ---- proxy tethering: no password any more ----
    @Test fun tetherHasNoPassword() {
        val s = Core.tetherSocksSettings()
        assertEquals("noauth", s.optString("auth"))
        assertFalse(s.has("accounts"))
        assertFalse(Core.tetherHttpSettings().has("accounts"))
    }

    // ---- website ERR_CONNECTION_CLOSED fix (liteapks.com) ----
    @Test fun sniffingSendsDomainToServer() {
        val s = Core.sniffing(true)
        assertTrue(s.optBoolean("enabled"))
        assertFalse(s.optBoolean("routeOnly"))   // domain dest: server resolves, no dead IPv6/CDN IP
        val d = s.optJSONArray("destOverride")!!
        assertEquals(listOf("http", "tls", "quic"), (0 until d.length()).map { d.optString(it) })
        assertFalse(Core.sniffing(false).optBoolean("enabled"))
    }

    @Test fun ipv6OffBlocksIpv6Fast() {
        val r = Core.ipv6BlockRule()
        assertEquals("field", r.optString("type"))
        assertEquals("block", r.optString("outboundTag"))
        assertEquals("::/0", r.optJSONArray("ip")!!.optString(0))
    }

    @Test fun rulesDomainsAndIps() {
        val (d, i) = Core.ruleList("tiktok.com, Example.ORG 192.168.50.0/24 10.0.0.5", geo = false)
        assertEquals(listOf("domain:tiktok.com", "domain:example.org"), d)
        assertEquals(listOf("192.168.50.0/24", "10.0.0.5"), i)
    }

    @Test fun rulesCleanPastedUrlsAndPorts() {
        val (d, _) = Core.ruleList("https://www.mybank.com/login?x=1 example.com:443 *.ads.example.net", geo = false)
        assertEquals(listOf("domain:www.mybank.com", "domain:example.com", "domain:ads.example.net"), d)
    }

    @Test fun rulesDropEntriesXrayWouldReject() {
        val (d, i) = Core.ruleList("999.1.1.1 1.2.3.0/99 fd00::/8 ::1 [2001:db8::1]:443 geoip:ir", geo = true)
        assertEquals(listOf<String>(), d)
        assertEquals(listOf("fd00::/8", "::1", "2001:db8::1"), i)
    }

    @Test fun rulesGeositeNeedsTheList() {
        assertEquals(listOf("geosite:category-ads-all"), Core.ruleList("geosite:category-ads-all", geo = true).first)
        assertEquals(listOf<String>(), Core.ruleList("geosite:category-ads-all", geo = false).first)
        assertEquals(listOf("full:exact.example.com", "regexp:\\.sa$"),
            Core.ruleList("full:exact.example.com regexp:\\.sa$", geo = false).first)
    }

    @Test fun rulesEmptyAndDuplicates() {
        assertEquals(listOf<String>() to listOf<String>(), Core.ruleList("  , ; ", geo = false))
        assertEquals(listOf("domain:a.com"), Core.ruleList("a.com a.com A.COM", geo = false).first)
    }

    // ---- Core DNS / ports / fragment ----

    @Test fun dnsCleaning() {
        assertEquals(listOf("1.1.1.1", "1.0.0.1"), Core.cleanDns(listOf("1.1.1.1", "1.0.0.1")))
        assertEquals(listOf("8.8.8.8"), Core.cleanDns(listOf(" 8.8.8.8 ", "not-an-ip", "")))
        assertEquals(listOf("8.8.8.8", "8.8.4.4"), Core.cleanDns(listOf("", "dns.example.com")))   // never left with none
        assertEquals(listOf("2606:4700:4700::1111"), Core.cleanDns(listOf("2606:4700:4700::1111")))
        assertTrue(Core.isIp("255.255.255.255"))
        assertFalse(Core.isIp("256.1.1.1"))
        assertFalse(Core.isIp("1.2.3"))
        assertTrue(Core.isIp6("::"))
        assertTrue(Core.isIp6("fe80::1"))
        assertFalse(Core.isIp6("1:2:3"))
        assertFalse(Core.isIp6("gggg::1"))
    }

    @Test fun portsAndFragment() {
        assertEquals(10808, Core.portOr("10808", 1))
        assertEquals(10808, Core.portOr("0", 10808))
        assertEquals(10808, Core.portOr("99999", 10808))
        assertEquals(10808, Core.portOr("abc", 10808))
        assertEquals("tlshello", Core.fragPackets("tlshello"))
        assertEquals("tlshello", Core.fragPackets("junk"))
        assertEquals("50-100", Core.fragRange("50-100", "x"))
        assertEquals("50-100", Core.fragRange("100-50", "50-100"))
        assertEquals("50-100", Core.fragRange("abc", "50-100"))
    }

    // ---- Core.parseSubInfo ----

    @Test fun subscriptionUsageHeader() {
        val u = Core.parseSubInfo("upload=100; download=200; total=1000; expire=1893456000")!!
        assertEquals(listOf(100L, 200L, 1000L, 1893456000L), u.toList())
        val partial = Core.parseSubInfo("download=5")!!
        assertEquals(listOf(0L, 5L, 0L, 0L), partial.toList())
        val junk = Core.parseSubInfo("upload=-5; download=abc; total=1e30; expire=")!!
        assertEquals(0L, junk[0]); assertEquals(0L, junk[1]); assertEquals(0L, junk[3])
        assertNull(Core.parseSubInfo(null))
        assertNull(Core.parseSubInfo(""))
        assertNull(Core.parseSubInfo("garbage"))
    }

    // ---- Store round-trips ----

    @Test fun profileRoundTrip() {
        val l = listOf(
            Profile("id1", "default", "vless://x@example.com:443#One", 120, 12345),
            Profile("id2", "grp", "rexssh://ssh/u:p@h:22#Two", -1, 0)
        )
        val back = Store.decodeProfiles(Store.encodeProfiles(l))
        assertEquals(2, back.size)
        assertEquals("id1", back[0].id); assertEquals("default", back[0].group)
        assertEquals(l[0].link, back[0].link); assertEquals(120, back[0].ping); assertEquals(12345L, back[0].used)
        assertEquals("grp", back[1].group)
    }

    @Test fun profileCorruptData() {
        assertTrue(Store.decodeProfiles("").isEmpty())
        assertTrue(Store.decodeProfiles("not json").isEmpty())
        assertTrue(Store.decodeProfiles("""{"a":1}""").isEmpty())
        // half-written / blank / duplicate entries are dropped, good ones survive
        val back = Store.decodeProfiles(
            """[{"id":"a","link":"vless://x"},{"id":"","link":"vless://y"},{"id":"b","link":""},""" +
            """{"id":"a","link":"vless://dup"},{"id":"c","g":"","link":"ss://z","used":-9},42]""")
        assertEquals(listOf("a", "c"), back.map { it.id })
        assertEquals("default", back[1].group)
        assertEquals(0L, back[1].used)
    }

    @Test fun groupRoundTrip() {
        val l = listOf(Group("default", "Default", ""), Group("g1", "Panel", "https://p.example/sub/t", "pin123", 1, 2, 3, 4))
        val back = Store.decodeGroups(Store.encodeGroups(l))
        assertEquals(2, back.size)
        assertEquals("default", back[0].id)
        assertEquals("Panel", back[1].name); assertEquals("pin123", back[1].pin)
        assertEquals(3L, back[1].total); assertEquals(4L, back[1].expire)
        // a stored "default" or duplicate never creates a second Default tab
        val dup = Store.decodeGroups("""[{"id":"default","name":"Fake"},{"id":"g1","name":"A"},{"id":"g1","name":"B"}]""")
        assertEquals(listOf("default", "g1"), dup.map { it.id })
        assertEquals(1, Store.decodeGroups("corrupt").size)
    }

    @Test fun sizeFormatting() {
        assertEquals("0 B", Store.size(0))
        assertEquals("0 B", Store.size(-5))
        assertEquals("512 B", Store.size(512))
        assertEquals("1.00 KB", Store.size(1024))
        assertEquals("1.50 MB", Store.size(1536 * 1024))
    }

    // ---- per-app choice ----

    @Test fun perAppSelection() {
        assertEquals(listOf("a.b", "c.d"), Store.selectedApps("a.b, c.d,,a.b,com.rex.vpn", "com.rex.vpn"))
        assertTrue(Store.onlyModeEmpty("only", "", "com.rex.vpn"))
        assertTrue(Store.onlyModeEmpty("only", "com.rex.vpn", "com.rex.vpn"))
        assertFalse(Store.onlyModeEmpty("only", "a.b", "com.rex.vpn"))
        assertFalse(Store.onlyModeEmpty("bypass", "", "com.rex.vpn"))
        assertFalse(Store.onlyModeEmpty("off", "", "com.rex.vpn"))
    }
}

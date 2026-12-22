package com.rex.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Country flag from config names (+ geo cache / public-IP guard) and subscription Edit logic. */
class FlagSubEditTest {

    // ---- name -> country code ----

    @Test fun flagEmojiAlreadyInName() {
        assertEquals("DE", Geo.codeFromName("🇩🇪 Germany 01"))
        assertEquals("NL", Geo.codeFromName("Server 🇳🇱 fast"))
        assertEquals("GB", Geo.codeFromName("🇬🇧 London"))
    }

    @Test fun countryNamesAndAliases() {
        assertEquals("DE", Geo.codeFromName("Germany - Frankfurt"))
        assertEquals("DE", Geo.codeFromName("Deutschland 2"))
        assertEquals("US", Geo.codeFromName("United States 01"))
        assertEquals("US", Geo.codeFromName("USA West"))
        assertEquals("GB", Geo.codeFromName("United Kingdom"))
        assertEquals("GB", Geo.codeFromName("UK London 3"))
        assertEquals("NL", Geo.codeFromName("Holland server"))
        assertEquals("AE", Geo.codeFromName("UAE Dubai"))
        assertEquals("SG", Geo.codeFromName("Singapore-01"))
        assertEquals("KR", Geo.codeFromName("South Korea"))
        assertEquals("TR", Geo.codeFromName("Türkiye Istanbul"))
        assertEquals("IR", Geo.codeFromName("Iran Tehran"))
        assertEquals("PK", Geo.codeFromName("Pakistan Karachi"))
        assertEquals("CH", Geo.codeFromName("Swiss Zurich"))
    }

    @Test fun explicitCodes() {
        assertEquals("DE", Geo.codeFromName("DE 01"))
        assertEquals("DE", Geo.codeFromName("DEU server"))
        assertEquals("US", Geo.codeFromName("[US] node"))
        assertEquals("NL", Geo.codeFromName("nl-ams-01"))
        assertEquals("DE", Geo.codeFromName("de1"))
        assertEquals("FI", Geo.codeFromName("node 01fi"))
        assertEquals("IT", Geo.codeFromName("IT Milan"))
        assertEquals("GB", Geo.codeFromName("UK 02"))   // UK folds to GB, whose flag it is
    }

    @Test fun serverCities() {
        assertEquals("DE", Geo.codeFromName("Frankfurt 10G"))
        assertEquals("NL", Geo.codeFromName("Amsterdam-2"))
        assertEquals("JP", Geo.codeFromName("Tokyo relay"))
        assertEquals("US", Geo.codeFromName("New York 1"))
        assertEquals("AU", Geo.codeFromName("Sydney"))
    }

    @Test fun unknownNamesStayUnknown() {
        assertNull(Geo.codeFromName("My Server 1"))
        assertNull(Geo.codeFromName("Server in the clouds"))   // prose "in" is not India
        assertNull(Geo.codeFromName("it works fast"))          // prose "it" is not Italy
        assertNull(Geo.codeFromName("Premium node"))
        assertNull(Geo.codeFromName(""))
        assertNull(Geo.codeFromName(null))
    }

    @Test fun flagEmojiRendering() {
        assertEquals("🇩🇪", Geo.flag("DE"))
        assertEquals("🇺🇸", Geo.flag("us"))
        assertEquals("🇬🇧", Geo.flag("UK"))
        assertEquals(Geo.GLOBE, Geo.flag(null))
        assertEquals(Geo.GLOBE, Geo.flag("XX"))
        assertEquals(Geo.GLOBE, Geo.flag(""))
        assertEquals("Germany", Geo.countryName("DE"))
        assertEquals("", Geo.countryName(null))
    }

    // ---- geo cache + lookup guard ----

    @Test fun geoCacheRoundTripAndExpiry() {
        val now = 1_700_000_000_000L
        val hit = Geo.parseCache(Geo.encodeCache("DE", now), now + 86_400_000L)
        assertEquals("DE", hit?.code); assertTrue(hit!!.fresh)
        val stale = Geo.parseCache(Geo.encodeCache("DE", now), now + 31L * 86_400_000L)
        assertEquals("DE", stale?.code); assertFalse(stale!!.fresh)
        val miss = Geo.parseCache(Geo.encodeCache(null, now), now + 3_600_000L)
        assertNull(miss?.code); assertTrue(miss!!.fresh)                 // don't re-ask every row draw
        assertFalse(Geo.parseCache(Geo.encodeCache(null, now), now + 7L * 3_600_000L)!!.fresh)
        assertNull(Geo.parseCache("", now))
        assertNull(Geo.parseCache("garbage", now))
        assertNull(Geo.parseCache(null, now))
        // The cache key never contains the hostname itself.
        assertFalse(Geo.cacheKey("secret.example.com").contains("secret"))
        assertEquals(Geo.cacheKey("Example.COM"), Geo.cacheKey("example.com"))
    }

    @Test fun onlyPublicIpsAreLookedUp() {
        assertTrue(Geo.isPublicIp("8.8.8.8"))
        assertTrue(Geo.isPublicIp("2606:4700:4700::1111"))
        assertFalse(Geo.isPublicIp("192.168.1.1"))
        assertFalse(Geo.isPublicIp("10.0.0.5"))
        assertFalse(Geo.isPublicIp("172.16.0.1"))
        assertFalse(Geo.isPublicIp("127.0.0.1"))
        assertFalse(Geo.isPublicIp("169.254.1.1"))
        assertFalse(Geo.isPublicIp("100.64.0.1"))
        assertFalse(Geo.isPublicIp("224.0.0.1"))
        assertFalse(Geo.isPublicIp("::1"))
        assertFalse(Geo.isPublicIp("fe80::1"))
        assertFalse(Geo.isPublicIp("fd00::1"))
        assertFalse(Geo.isPublicIp("not-an-ip"))
        assertFalse(Geo.isPublicIp(""))
    }

    // ---- subscription Edit ----

    @Test fun subUrlValidation() {
        assertTrue(Store.validSubUrl("https://panel.example.com/sub/abc123"))
        assertTrue(Store.validSubUrl("http://panel.example.com:8080/sub/abc"))
        assertTrue(Store.validSubUrl("  https://panel.example.com/sub/abc  "))
        assertFalse(Store.validSubUrl(""))
        assertFalse(Store.validSubUrl("panel.example.com/sub/abc"))
        assertFalse(Store.validSubUrl("ftp://panel.example.com/sub"))
        assertFalse(Store.validSubUrl("https://"))
        assertFalse(Store.validSubUrl("https://exa mple.com/sub"))
        assertFalse(Store.validSubUrl("javascript:alert(1)"))
        assertFalse(Store.validSubUrl("https://panel.example.com:99999/sub"))
    }

    private fun groups() = mutableListOf(
        Group("default", "Default", ""),
        Group("g1", "Old name", "https://old.example.com/sub/token1", pin = "abc123", up = 10, down = 20, total = 100, expire = 999),
    )

    @Test fun editPreservesIdentityAndUsage() {
        val gs = groups()
        val g = Store.editGroup(gs, "g1", "New name", "https://old.example.com/sub/token2")
        assertEquals("g1", g?.id)
        assertEquals("New name", g?.name)
        assertEquals("https://old.example.com/sub/token2", g?.url)
        assertEquals("abc123", g?.pin)          // same host: certificate pin kept
        assertEquals(10L, g?.up); assertEquals(20L, g?.down)
        assertEquals(100L, g?.total); assertEquals(999L, g?.expire)
        // …and it survives the storage round-trip.
        val back = Store.decodeGroups(Store.encodeGroups(gs)).first { it.id == "g1" }
        assertEquals("New name", back.name)
        assertEquals("https://old.example.com/sub/token2", back.url)
        assertEquals(100L, back.total)
    }

    @Test fun editToNewHostClearsPinAndBlankNameKeepsOld() {
        val gs = groups()
        val g = Store.editGroup(gs, "g1", "  ", "https://new.example.net/sub/x")
        assertEquals("Old name", g?.name)
        assertEquals("", g?.pin)                // a new host must confirm its own certificate
        assertEquals("g1", g?.id)
    }

    @Test fun editRejectsBadUrlAndUnknownGroupWithoutMutating() {
        val gs = groups()
        assertNull(Store.editGroup(gs, "g1", "X", "not a url"))
        assertNull(Store.editGroup(gs, "g1", "X", "ftp://old.example.com/sub"))
        assertNull(Store.editGroup(gs, "missing", "X", "https://old.example.com/sub"))
        assertNull(Store.editGroup(gs, "default", "X", "https://old.example.com/sub"))
        val g = gs.first { it.id == "g1" }
        assertEquals("Old name", g.name)
        assertEquals("https://old.example.com/sub/token1", g.url)
        assertEquals("abc123", g.pin)
    }
}

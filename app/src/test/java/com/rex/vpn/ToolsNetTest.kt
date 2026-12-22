package com.rex.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Pure logic behind the Tools IP + DNS leak test: the leak
 * verdict, and the hand-rolled DNS TXT query/response codec. The network probes
 * themselves need a real server/proxy, so they are exercised on-device, not here.
 */
class ToolsNetTest {




    // ---- ToolsNet.verdict ----

    @Test fun verdictDisconnected() {
        val (ok, detail) = ToolsNet.verdict(false, "PK", "NL", listOf("1.1.1.1"), listOf("1.1.1.1"))
        assertFalse(ok)
        assertTrue(detail.contains("Not protected"))
        assertTrue(detail.contains("real IP"))
    }

    @Test fun verdictCountryAndDnsMatch() {
        val (ok, detail) = ToolsNet.verdict(true, "NL", "NL", listOf("1.1.1.1"), listOf("1.1.1.1", "1.0.0.1"))
        assertTrue(ok)
        assertTrue(detail.contains("No leak detected"))
    }

    @Test fun verdictCountryMismatchIsLeak() {
        val (ok, detail) = ToolsNet.verdict(true, "PK", "NL", listOf("1.1.1.1"), listOf("1.1.1.1"))
        assertFalse(ok)
        assertTrue(detail.contains("PK"))
        assertTrue(detail.contains("NL"))
    }

    @Test fun verdictDnsMismatchIsLeak() {
        val (ok, detail) = ToolsNet.verdict(true, "NL", "NL", listOf("203.0.113.53"), listOf("1.1.1.1"))
        assertFalse(ok)
        assertTrue(detail.contains("203.0.113.53"))
        // one matching resolver among several is enough
        assertTrue(ToolsNet.verdict(true, "NL", "NL",
            listOf("203.0.113.53", "1.0.0.1"), listOf("1.1.1.1", "1.0.0.1")).first)
    }

    @Test fun verdictUnknownServerCountryReliesOnDns() {
        val (ok, detail) = ToolsNet.verdict(true, "NL", null, listOf("1.1.1.1"), listOf("1.1.1.1"))
        assertTrue(ok)
        assertTrue(detail.contains("server country unknown"))
        // blank/garbage server codes are "unknown" too, and DNS can still convict
        val (ok2, detail2) = ToolsNet.verdict(true, "NL", "?", listOf("203.0.113.53"), listOf("1.1.1.1"))
        assertFalse(ok2)
        assertTrue(detail2.contains("server country unknown"))
    }

    @Test fun verdictNormalizationAndMissingData() {
        // case/whitespace-insensitive comparison
        assertTrue(ToolsNet.verdict(true, " nl ", "NL", listOf(" 1.1.1.1 "), listOf("1.1.1.1")).first)
        // no DNS observed / no expectation: nothing to convict on, but the detail says so
        val (ok, detail) = ToolsNet.verdict(true, "NL", "NL", emptyList(), listOf("1.1.1.1"))
        assertTrue(ok)
        assertTrue(detail.contains("no DNS resolver reported"))
        assertTrue(ToolsNet.verdict(true, "NL", "NL", listOf("203.0.113.53"), emptyList()).first)
    }

    // ---- ToolsNet.dnsTxtQuery ----

    @Test fun dnsQueryEncoding() {
        val q = ToolsNet.dnsTxtQuery("whoami.cloudflare", 0x1234)
        val expected = byteArrayOf(
            0x12, 0x34,                         // id
            0x01, 0x00,                         // RD
            0, 1, 0, 0, 0, 0, 0, 0,             // QD=1, AN=NS=AR=0
            6, 'w'.code.toByte(), 'h'.code.toByte(), 'o'.code.toByte(),
            'a'.code.toByte(), 'm'.code.toByte(), 'i'.code.toByte(),
            10, 'c'.code.toByte(), 'l'.code.toByte(), 'o'.code.toByte(),
            'u'.code.toByte(), 'd'.code.toByte(), 'f'.code.toByte(),
            'l'.code.toByte(), 'a'.code.toByte(), 'r'.code.toByte(),
            'e'.code.toByte(),
            0,                                  // root
            0, 16,                              // QTYPE=TXT
            0, 1                                // QCLASS=IN
        )
        assertTrue(expected.contentEquals(q))
        // trailing dot and a different id change nothing else
        val q2 = ToolsNet.dnsTxtQuery("whoami.cloudflare.", 0x1234)
        assertTrue(q.contentEquals(q2))
        assertEquals(0xAB.toByte(), ToolsNet.dnsTxtQuery("a.b", 0xABCD)[0])
        assertEquals(0xCD.toByte(), ToolsNet.dnsTxtQuery("a.b", 0xABCD)[1])
    }

    // ---- ToolsNet.parseDnsTxt ----

    /** Hand-built response: question + TXT (compression pointer, two strings) + A + TXT. */
    private fun dnsResponse(): ByteArray {
        val out = mutableListOf<Byte>()
        fun u16(v: Int) { out += (v shr 8).toByte(); out += v.toByte() }
        fun bytes(s: String) { s.forEach { out += it.code.toByte() } }
        fun label(s: String) { out += s.length.toByte(); bytes(s) }
        u16(0x1234); u16(0x8180)                // id, response + RD + RA
        u16(1); u16(3); u16(0); u16(0)          // QD=1, AN=3
        // question at offset 12; the "cloudflare" label starts at offset 19
        label("whoami"); label("cloudflare"); out += 0
        u16(16); u16(1)
        // answer 1: name = pointer to the question, TXT split over two strings
        out += 0xC0.toByte(); out += 12
        u16(16); u16(1); u16(0); u16(60)        // type, class, TTL
        val txt1 = "203.0."; val txt2 = "113.7"
        u16(1 + txt1.length + 1 + txt2.length)
        out += txt1.length.toByte(); bytes(txt1)
        out += txt2.length.toByte(); bytes(txt2)
        // answer 2: an A record, must be skipped
        out += 0xC0.toByte(); out += 12
        u16(1); u16(1); u16(0); u16(60); u16(4)
        out += 1; out += 2; out += 3; out += 4
        // answer 3: name = "ns1" + pointer to the "cloudflare" label, one TXT string
        label("ns1"); out += 0xC0.toByte(); out += 19
        u16(16); u16(1); u16(0); u16(60)
        val txt3 = "198.51.100.9"
        u16(1 + txt3.length)
        out += txt3.length.toByte(); bytes(txt3)
        return out.toByteArray()
    }

    @Test fun dnsTxtParseWithCompression() {
        assertEquals(listOf("203.0.113.7", "198.51.100.9"), ToolsNet.parseDnsTxt(dnsResponse()))
    }

    @Test fun dnsTxtParseMalformed() {
        assertEquals(emptyList<String>(), ToolsNet.parseDnsTxt(ByteArray(0)))
        assertEquals(emptyList<String>(), ToolsNet.parseDnsTxt(byteArrayOf(1, 2, 3)))
        assertEquals(emptyList<String>(), ToolsNet.parseDnsTxt(ByteArray(64) { 0xFF.toByte() }))
        // truncated mid-answer: whatever parsed cleanly before the cut, no throw
        val full = dnsResponse()
        val cut = ToolsNet.parseDnsTxt(full.copyOf(full.size - 5))
        assertEquals(listOf("203.0.113.7"), cut)
        // header claiming answers that aren't there
        val liar = full.copyOf(12)
        assertEquals(emptyList<String>(), ToolsNet.parseDnsTxt(liar))
    }

}

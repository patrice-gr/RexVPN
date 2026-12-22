package com.rex.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream

/**
 * NetMod-style SSH log lines (SshLog): exact wording, real-value formatting, and the
 * masking rules — passwords never appear, locked payloads are never logged.
 */
class SshLogTest {

    // ---- frame lines ----

    @Test
    fun usingConfigShowsNameAddressProtocol() {
        assertEquals(
            "Using config My Server, address ssh.example.com:443, protocol ssh",
            SshLog.usingConfig("My Server", "ssh.example.com", 443, "ssh", locked = false)
        )
        assertEquals(
            "Using config My Server, address [2001:db8::1]:22, protocol ssh",
            SshLog.usingConfig("My Server", "2001:db8::1", 22, "ssh", locked = false)
        )
    }

    @Test
    fun usingConfigHidesAddressWhenLocked() {
        val line = SshLog.usingConfig("My Server", "ssh.example.com", 443, "ssh", locked = true)
        assertEquals("Using config My Server, address •••, protocol ssh", line)
        assertFalse(line.contains("ssh.example.com"))
    }

    @Test
    fun dnsLines() {
        assertEquals(
            "DNS resolution of outbound connection via (1.1.1.1, 1.0.0.1)",
            SshLog.dnsResolution(listOf("1.1.1.1", "1.0.0.1"))
        )
        assertEquals("Using custom DNS [8.8.8.8, 8.8.4.4]", SshLog.customDns(listOf("8.8.8.8", "8.8.4.4")))
    }

    @Test
    fun sslVersionSpelling() {
        assertEquals("SSL version: TLS 1.3", SshLog.sslVersion("TLSv1.3"))
        assertEquals("SSL version: TLS 1.2", SshLog.sslVersion("TLSv1.2"))
        assertEquals("SSL version: unknown", SshLog.sslVersion(null))
        assertEquals("SSL version: unknown", SshLog.sslVersion(""))
    }

    // ---- response pre request ----

    @Test
    fun responsePreRequestDefaultsToNetModLine() {
        assertEquals(
            "Sending response pre request: HTTP/1.0 200 Connection established",
            SshLog.responsePreRequest("")
        )
    }

    @Test
    fun responsePreRequestUsesExpectedStatus() {
        assertEquals(
            "Sending response pre request: HTTP/1.0 101 Switching Protocols",
            SshLog.responsePreRequest("101 Switching Protocols")
        )
        assertEquals(
            "Sending response pre request: HTTP/1.1 200 OK",
            SshLog.responsePreRequest("HTTP/1.1 200 OK")
        )
    }

    // ---- payload logging + masking ----

    @Test
    fun payloadLinesShowExpandedPayload() {
        val expanded = SshTransport.expandPayload(
            "GET / HTTP/1.1[crlf]Host: [host][crlf][crlf]",
            "ssh.example.com", 443, "proxy.example.com", 8080
        )
        assertEquals(
            listOf("Sending payload:", "GET / HTTP/1.1", "Host: ssh.example.com"),
            SshLog.payloadLines(expanded, locked = false)
        )
        assertEquals(
            listOf("Sending payload (rest):", "GET / HTTP/1.1"),
            SshLog.payloadLines("GET / HTTP/1.1\r\n", locked = false, rest = true)
        )
    }

    @Test
    fun payloadNeverLoggedWhenLocked() {
        assertTrue(SshLog.payloadLines("GET / HTTP/1.1\r\nHost: secret.example.com\r\n\r\n", locked = true).isEmpty())
        assertTrue(SshLog.payloadLines("", locked = false).isEmpty())
    }

    @Test
    fun payloadMasksPassword() {
        val lines = SshLog.payloadLines(
            "GET /?p=hunter2pw HTTP/1.1\r\nX-Auth: hunter2pw\r\n\r\n",
            locked = false, secrets = listOf("hunter2pw")
        )
        assertFalse(lines.joinToString("\n").contains("hunter2pw"))
        assertTrue(lines[1].contains("•••"))
    }

    @Test
    fun maskSecretsReplacesEveryOccurrence() {
        assertEquals("a ••• b •••", SshLog.maskSecrets("a hunter2pw b hunter2pw", listOf("hunter2pw")))
        assertEquals("unchanged", SshLog.maskSecrets("unchanged", listOf("")))
    }

    // ---- server message / banner ----

    @Test
    fun serverMessageLinesSanitizedAndMasked() {
        val lines = SshLog.serverMessageLines("Welcome hunter2pw\r\nSecond line\u0007bell\n\n", listOf("hunter2pw"))
        assertEquals(
            listOf("Server message: Welcome •••", "Server message: Second line·bell"),
            lines
        )
        assertTrue(SshLog.serverMessageLines(null).isEmpty())
        assertTrue(SshLog.serverMessageLines("  \n").isEmpty())
    }

    @Test
    fun bannerSnifferPassesBytesThroughAndReportsLines() {
        val wire = "Panel message here\r\nSSH-2.0-OpenSSH_9.6\r\nBINARY\u0000\u0001DATA"
        val seen = mutableListOf<String>()
        val sniff = SshBannerSniffer(ByteArrayInputStream(wire.toByteArray(Charsets.UTF_8))) { seen.add(it) }
        val out = sniff.readBytes()
        assertEquals(wire, String(out, Charsets.UTF_8))   // transport bytes untouched
        assertEquals(listOf("Panel message here", "SSH-2.0-OpenSSH_9.6"), seen)
        assertTrue(sniff.done)
    }

    @Test
    fun bannerSnifferSingleByteReads() {
        val wire = "SSH-2.0-dropbear_2022.83\nrest"
        val seen = mutableListOf<String>()
        val sniff = SshBannerSniffer(ByteArrayInputStream(wire.toByteArray(Charsets.UTF_8))) { seen.add(it) }
        val sb = StringBuilder()
        while (true) { val v = sniff.read(); if (v < 0) break; sb.append(v.toChar()) }
        assertEquals(wire, sb.toString())
        assertEquals(listOf("SSH-2.0-dropbear_2022.83"), seen)
    }

    // ---- server banner HTML (panels send coloured markup; NetMod renders it) ----

    @Test
    fun bannerHtmlPanelPatternRendersCleanWithColours() {
        val html = "<br><font size=\"6\"><big><big><b>🚀 <font color=\"#0ea5e9\">M</font>" +
            "<font color=\"#14b8a6\">y</font><font color=\"#22c55e\">V</font>" +
            "<font color=\"#eab308\">P</font><font color=\"#f97316\">N</font> " +
            "<font color=\"#8b5cf6\">Panel</font> 🚀</b></big></big></font><br>"
        val p = BannerHtml.parse(html)
        assertEquals("🚀 MyVPN Panel 🚀", p.text)
        assertFalse(p.text.contains("<"))
        // each coloured letter carries its colour + bold + big scale
        val r = p.spans.first { p.text.substring(it.start, it.end) == "M" }
        assertEquals(0xFF0EA5E9.toInt(), r.color)
        assertTrue(r.bold)
        assertTrue(r.scale > 1.5f)
        val panel = p.spans.first { p.text.substring(it.start, it.end) == "Panel" }
        assertEquals(0xFF8B5CF6.toInt(), panel.color)
        assertEquals("🚀 MyVPN Panel 🚀", BannerHtml.plain(html))
    }

    @Test
    fun bannerHtmlPlainUnchangedAndBrBreaks() {
        assertEquals("Welcome to my server", BannerHtml.plain("Welcome to my server"))
        assertEquals("line one\nline two", BannerHtml.plain("line one<br>line two"))
        assertEquals("a\nb", BannerHtml.plain("<br>a<br/>b<br>"))
        assertTrue(BannerHtml.parse("plain").spans.isEmpty())
    }

    @Test
    fun bannerHtmlMalformedAndDangerousDegradeClean() {
        assertEquals("hello", BannerHtml.plain("<b><font color=\"#fff\">hello"))
        assertEquals("hello world", BannerHtml.plain("</b>hello <unknown x=\"1\">world</unknown>"))
        assertEquals("safe", BannerHtml.plain("<script>alert(1)</script>safe"))
        assertEquals("safe", BannerHtml.plain("<style>body{}</style>safe"))
        assertEquals("safe", BannerHtml.plain("<img src=\"https://evil.example/x.png\" onerror=\"alert(1)\">safe"))
        assertEquals("a < b & c", BannerHtml.plain("a &lt; b &amp; c"))
        assertEquals("", BannerHtml.plain("<br><br>"))
        assertEquals("x", BannerHtml.plain("<font color=\"not-a-color\">x</font>"))
    }

    @Test
    fun bannerHtmlCopyLogLineIsPlain() {
        val line = "[17:07:01] Server message: <b><font color=\"#0ea5e9\">MyVPN</font> Panel</b>"
        assertEquals("[17:07:01] Server message: MyVPN Panel", BannerHtml.plainLogLine(line))
        val other = "[17:07:01] Sending payload: GET / HTTP/1.1"
        assertEquals(other, BannerHtml.plainLogLine(other))
    }

    @Test
    fun serverMessageLinesKeepHtmlForRenderingButSkipTagOnly() {
        val lines = SshLog.serverMessageLines("<b><font color=\"#0ea5e9\">MyVPN Panel</font></b>")
        assertEquals(1, lines.size)
        assertTrue(lines[0].startsWith("Server message: "))
        assertEquals("MyVPN Panel", BannerHtml.plain(lines[0].substringAfter("Server message: ")))
        assertTrue(SshLog.serverMessageLines("<br><br>").isEmpty())
    }

    @Test
    fun bannerHtmlNetModColouredAliStyle() {
        // Generic NetMod-style panel banner: nested font/big/b, per-letter colours,
        // emoji, entities — clean text, colours kept, no broken markup.
        val html = "<br><font size=\"6\"><big><b>🚀 <font color=\"#0ea5e9\">A</font>" +
            "<font color=\"#22c55e\">L</font><font color=\"#f97316\">I</font> " +
            "<font color=\"#8b5cf6\">Panel</font> 🚀</b></big></font><br>" +
            "<font color=\"red\">Fast &amp; Free</font> &bull; No logs &#128640;"
        val p = BannerHtml.parse(html)
        assertEquals("🚀 ALI Panel 🚀\nFast & Free • No logs 🚀", p.text)
        assertFalse(p.text.contains("<"))
        assertFalse(p.text.contains("&amp;"))
        assertEquals(0xFF0EA5E9.toInt(),
            p.spans.first { p.text.substring(it.start, it.end) == "A" }.color)
        assertTrue(p.spans.first { p.text.substring(it.start, it.end) == "A" }.bold)
        assertEquals(0xFFE53935.toInt(),
            p.spans.first { p.text.substring(it.start, it.end) == "Fast & Free" }.color)
    }

    @Test
    fun bannerHtmlEntitiesDecodedClean() {
        assertEquals("Fish & Chips", BannerHtml.plain("Fish &amp; Chips"))
        assertEquals("Fish & Chips", BannerHtml.plain("Fish &amp Chips"))       // missing ';'
        assertEquals("a < b > c", BannerHtml.plain("a &lt; b &gt; c"))
        assertEquals("\"quoted\" 'x'", BannerHtml.plain("&quot;quoted&quot; &#39;x&#x27;"))
        assertEquals("🚀", BannerHtml.plain("&#128640;"))
        assertEquals("🚀", BannerHtml.plain("&#x1F680;"))
        assertEquals("R&D fast", BannerHtml.plain("R&D fast"))                   // bare & kept
        assertEquals("Tom &Jerry", BannerHtml.plain("Tom &Jerry"))              // not an entity
        assertEquals("&lt;", BannerHtml.plain("&amp;lt;"))                      // single-pass
        assertEquals("clean", BannerHtml.plain("clean&unknownentity;"))         // unknown dropped
        assertEquals("a b", BannerHtml.plain("a&nbsp;b"))
    }

    @Test
    fun bannerHtmlNestedFontResumesOuterColour() {
        val p = BannerHtml.parse(
            "<font color=\"#111111\">outer <font color=\"#22c55e\">inner</font> back</font>")
        assertEquals("outer inner back", p.text)
        assertEquals(0xFF22C55E.toInt(),
            p.spans.first { p.text.substring(it.start, it.end) == "inner" }.color)
        assertEquals(0xFF111111.toInt(),
            p.spans.first { p.text.substring(it.start, it.end) == " back" }.color)
        // Stray closer does not kill the outer style.
        val q = BannerHtml.parse("<font color=\"#22c55e\">a</b>b</font>")
        assertEquals("ab", q.text)
        assertTrue(q.spans.all { it.color == 0xFF22C55E.toInt() })
    }

    @Test
    fun bannerHtmlBlockTagsAndStrayMarkup() {
        assertEquals("one\ntwo", BannerHtml.plain("<p>one</p><p>two</p>"))
        assertEquals("one\ntwo", BannerHtml.plain("<div>one</div><div>two</div>"))
        assertEquals("Title\nbody", BannerHtml.plain("<h2>Title</h2>body"))
        assertEquals("safe", BannerHtml.plain("<!-- panel note -->safe"))
        assertEquals("safe", BannerHtml.plain("<!DOCTYPE html>safe"))
        // Truncated by a length cap: broken tail dropped, no raw markup.
        assertEquals("Welcome", BannerHtml.plain("Welcome<font color=\"#0ea5e9\""))
        assertEquals("Welcome", BannerHtml.plain("Welcome &am"))
        // '>' inside a quoted attribute does not end the tag.
        assertEquals("x", BannerHtml.plain("<font color=\"#22c55e\" title=\"a>b\">x</font>"))
        // Blank lines capped at one empty line.
        assertEquals("a\n\nb", BannerHtml.plain("a<br><br><br><br>b"))
    }

    @Test
    fun bannerHtmlSpanStyleAndRgbColours() {
        val p = BannerHtml.parse(
            "<span style=\"color: rgb(14,165,233); font-weight: bold\">ALI</span> " +
                "<span style=\"color:#22c55e;font-style:italic;text-decoration:underline\">Panel</span>")
        assertEquals("ALI Panel", p.text)
        val ali = p.spans.first { p.text.substring(it.start, it.end) == "ALI" }
        assertEquals(0xFF0EA5E9.toInt(), ali.color); assertTrue(ali.bold)
        val panel = p.spans.first { p.text.substring(it.start, it.end) == "Panel" }
        assertEquals(0xFF22C55E.toInt(), panel.color)
        assertTrue(panel.italic); assertTrue(panel.underline)
        assertEquals(0xFF0EA5E9.toInt(), BannerHtml.parseColor("&#35;0ea5e9"))
        assertEquals(0xFF29B6F6.toInt(), BannerHtml.parseColor("skyblue"))
    }

    @Test
    fun bannerHtmlReadableColourCorrection() {
        val fallback = 0xFF1E1537.toInt()
        // Near-white on light theme / near-black on dark would be invisible.
        assertEquals(fallback, BannerHtml.readableColor(0xFFFFFFFF.toInt(), lightTheme = true, fallback))
        assertEquals(fallback, BannerHtml.readableColor(0xFF000000.toInt(), lightTheme = false, fallback))
        // Real panel colours kept exactly, and white is fine on dark.
        assertEquals(0xFF0EA5E9.toInt(),
            BannerHtml.readableColor(0xFF0EA5E9.toInt(), lightTheme = true, fallback))
        assertEquals(0xFFFFFFFF.toInt(),
            BannerHtml.readableColor(0xFFFFFFFF.toInt(), lightTheme = false, fallback))
    }

    @Test
    fun displayNameNeverLeaksUsername() {
        val n = Node(); n.type = "ssh"; n.sshMode = "tls"; n.id = "aliuser:secret"; n.addr = "ssh.example.com"
        assertEquals("SSH TLS", n.displayName)
        n.name = "Germany"
        assertEquals("Germany", n.displayName)
        val v = Node(); v.type = "vless"; v.addr = "de.example.com"
        assertFalse(v.displayName.contains("de.example.com"))
        assertFalse(SshLog.usingConfig(n.displayName, n.addr, 443, "ssh", false).contains("config config"))
    }

    // ---- UDP verdict ----

    @Test
    fun udpInfoHonestPerType() {
        assertTrue(SshLog.udpInfo("ssh").contains("not supported"))
        assertTrue(SshLog.udpInfo("dnstt").contains("not supported"))
        assertTrue(SshLog.udpInfo("hy2").contains("support UDP"))
        assertTrue(SshLog.udpInfo("wg").contains("support UDP"))
        assertTrue(SshLog.udpInfo("udp").contains("support UDP"))
        assertTrue(SshLog.udpInfo("ovpn", "udp").contains("support UDP"))
        assertTrue(SshLog.udpInfo("ovpn", "tcp").contains("TCP"))
        assertTrue(SshLog.udpInfo("vless").contains("depends on the server"))
    }
}

package com.rex.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * SshTransport pure helpers: HTTP-custom style payload placeholder expansion and
 * OpenSSH-style SHA256 host-key fingerprints. Both must be JVM-safe (java.util.Base64).
 */
class SshTransportTest {

    private fun expand(template: String): String = SshTransport.expandPayload(
        template,
        host = "ssh.example.com",
        port = 443,
        proxyHost = "proxy.example.com",
        proxyPort = 8080
    )

    // ---- expandPayload ----

    @Test
    fun expandsHostAndPortPlaceholders() {
        assertEquals("ssh.example.com", expand("[host]"))
        assertEquals("443", expand("[port]"))
        assertEquals("ssh.example.com:443", expand("[host_port]"))
        assertEquals(
            "CONNECT ssh.example.com:443 HTTP/1.1",
            expand("CONNECT [host_port] HTTP/1.1")
        )
        assertEquals(
            "Host: ssh.example.com",
            expand("Host: [host]")
        )
    }

    @Test
    fun expandsProxyPlaceholders() {
        assertEquals("proxy.example.com", expand("[proxy_host]"))
        assertEquals("8080", expand("[proxy_port]"))
        assertEquals("proxy.example.com:8080", expand("[proxy_host_port]"))
    }

    @Test
    fun hostAndProxyPlaceholdersDoNotCollide() {
        // [host_port] must not be mangled by the [host] rule, and [proxy_host] /
        // [proxy_port] must not be mangled by the [host] / [port] rules.
        assertEquals(
            "ssh.example.com:443|ssh.example.com|443|proxy.example.com:8080|proxy.example.com|8080",
            expand("[host_port]|[host]|[port]|[proxy_host_port]|[proxy_host]|[proxy_port]")
        )
    }

    @Test
    fun expandsLineEndingPlaceholders() {
        assertEquals("\r\n", expand("[crlf]"))
        assertEquals("\n", expand("[lf]"))
        assertEquals("\r", expand("[cr]"))
        assertEquals("a\r\nb\nc\rd", expand("a[crlf]b[lf]c[cr]d"))
        // [crlf] is one CRLF, not a CR from [cr] plus a leftover "lf]".
        assertEquals("x\r\ny", expand("x[crlf]y"))
    }

    @Test
    fun expandsTypicalPayload() {
        val template = "GET http://[host_port]/ HTTP/1.1[crlf]" +
            "Host: [host][crlf]" +
            "Connection: Upgrade[crlf]" +
            "Upgrade: websocket[crlf][crlf]"
        val expected = "GET http://ssh.example.com:443/ HTTP/1.1\r\n" +
            "Host: ssh.example.com\r\n" +
            "Connection: Upgrade\r\n" +
            "Upgrade: websocket\r\n\r\n"
        assertEquals(expected, expand(template))
    }

    @Test
    fun expandsProxyPayload() {
        val template = "CONNECT [host_port] HTTP/1.1[crlf]Host: [host][crlf]" +
            "Proxy-Connection: Keep-Alive[crlf][crlf]"
        val expected = "CONNECT ssh.example.com:443 HTTP/1.1\r\nHost: ssh.example.com\r\n" +
            "Proxy-Connection: Keep-Alive\r\n\r\n"
        assertEquals(expected, expand(template))

        assertEquals(
            "GET http://proxy.example.com:8080/ HTTP/1.1\r\n\r\n",
            expand("GET http://[proxy_host_port]/ HTTP/1.1[crlf][crlf]")
        )
    }

    @Test
    fun splitPlaceholderIsRemoved() {
        assertEquals("ab", expand("a[split]b"))
        assertEquals("", expand("[split]"))
        assertEquals(
            "GET / HTTP/1.1\r\n\r\n",
            expand("GET / HTTP/1.1[split][crlf][crlf]")
        )
    }

    @Test
    fun repeatedPlaceholdersAllExpand() {
        assertEquals(
            "ssh.example.com ssh.example.com:443 ssh.example.com\r\n\r\n",
            expand("[host] [host_port] [host][crlf][crlf]")
        )
    }

    @Test
    fun templateWithoutPlaceholdersIsUnchanged() {
        assertEquals("", expand(""))
        assertEquals("GET / HTTP/1.1", expand("GET / HTTP/1.1"))
        assertEquals("no placeholders here", expand("no placeholders here"))
    }

    @Test
    fun usesTheGivenHostAndPorts() {
        assertEquals(
            "10.0.0.1:22 via 192.168.1.1:3128\r\n",
            SshTransport.expandPayload(
                "[host_port] via [proxy_host_port][crlf]",
                host = "10.0.0.1",
                port = 22,
                proxyHost = "192.168.1.1",
                proxyPort = 3128
            )
        )
        // Positional argument order: template, host, port, proxyHost, proxyPort.
        assertEquals(
            "h:1 p:2",
            SshTransport.expandPayload("[host_port] [proxy_host_port]", "h", 1, "p", 2)
        )
    }

    @Test
    fun noPlaceholderTextSurvivesExpansion() {
        val out = expand(
            "[host][port][host_port][proxy_host][proxy_port][proxy_host_port][crlf][lf][cr][split]"
        )
        for (placeholder in listOf("[host]", "[port]", "[host_port]", "[proxy_host]",
            "[proxy_port]", "[proxy_host_port]", "[crlf]", "[lf]", "[cr]", "[split]")) {
            assertFalse("$placeholder survived in expansion", out.contains(placeholder))
        }
    }

    // ---- fingerprint ----

    @Test
    fun fingerprintKnownVectors() {
        // "SHA256:" + base64(sha256(key)) with padding stripped (OpenSSH style).
        // Vectors computed independently with python3 hashlib/base64.
        assertEquals(
            "SHA256:LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ",
            SshTransport.fingerprint("hello".toByteArray(Charsets.UTF_8))
        )
        assertEquals(
            "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU",
            SshTransport.fingerprint(ByteArray(0))
        )
        assertEquals(
            "SHA256:ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0",
            SshTransport.fingerprint("abc".toByteArray(Charsets.UTF_8))
        )
        assertEquals(
            "SHA256:BU7ewdAhH2JP7Qy8qdT5QAsOSRxDdCryxbCr6/DJkNg",
            SshTransport.fingerprint(byteArrayOf(0, 1, 2, 3))
        )
        assertEquals(
            "SHA256:QK/y6dLYki5Hr9RkjmlnSXFYeF+9Hahw5xECZr+USIA",
            SshTransport.fingerprint(ByteArray(256) { it.toByte() })
        )
    }

    @Test
    fun fingerprintFormatIsOpenSshStyle() {
        val fp = SshTransport.fingerprint("hello".toByteArray(Charsets.UTF_8))
        assertTrue(fp, fp.startsWith("SHA256:"))
        // No base64 padding.
        assertFalse(fp, fp.endsWith("="))
        assertFalse(fp, fp.contains("="))
        // 7 chars of prefix + 43 chars of unpadded base64 for a 32-byte digest.
        assertEquals(50L, (fp.length).toLong())
        assertEquals(43L, fp.removePrefix("SHA256:").length.toLong())
    }

    @Test
    fun fingerprintIsDeterministicAndInputSensitive() {
        val key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5".toByteArray(Charsets.UTF_8)
        assertEquals(SshTransport.fingerprint(key), SshTransport.fingerprint(key.copyOf()))
        assertNotEquals(
            SshTransport.fingerprint("hello".toByteArray(Charsets.UTF_8)),
            SshTransport.fingerprint("hellp".toByteArray(Charsets.UTF_8))
        )
        assertNotEquals(
            SshTransport.fingerprint(ByteArray(0)),
            SshTransport.fingerprint(byteArrayOf(0))
        )
    }

    @Test
    fun expandsProtocolAndMethodPlaceholders() {
        assertEquals("GET / HTTP/1.1\r\n\r\n", expand("[method] / [protocol][crlf][crlf]"))
        assertEquals("HTTP/1.1", expand("[protocol]"))
    }

    @Test
    fun statusMatchesExpectedOrDefaults() {
        assertTrue(SshTransport.statusMatches("HTTP/1.1 101 Switching Protocols", "101 Switching Protocols"))
        assertTrue(SshTransport.statusMatches("HTTP/1.1 200 Connection established", "200 Connection established"))
        assertFalse(SshTransport.statusMatches("HTTP/1.1 101 Switching Protocols", "200 Connection established"))
        assertTrue(SshTransport.statusMatches("HTTP/1.1 101 Switching Protocols", ""))
        assertTrue(SshTransport.statusMatches("HTTP/1.1 200 OK", ""))
        assertFalse(SshTransport.statusMatches("HTTP/1.1 403 Forbidden", ""))
        assertTrue(SshTransport.statusMatches("HTTP/1.1 200 OK", "", setOf(200)))
        assertFalse(SshTransport.statusMatches("HTTP/1.1 101 Switching Protocols", "", setOf(200)))
        assertFalse(SshTransport.statusMatches("garbage", ""))
    }

    @Test
    fun statusMatchesFullExpectedLine() {
        // The expected text may be a whole status line, not just "200 ...".
        assertTrue(SshTransport.statusMatches("HTTP/1.1 200 OK", "HTTP/1.1 200 Connection established"))
        assertFalse(SshTransport.statusMatches("HTTP/1.1 101 Switching Protocols", "HTTP/1.1 200 Connection established"))
        assertTrue(SshTransport.statusMatches("HTTP/1.0 101 Switching Protocols", "101"))
    }

    @Test
    fun normalizeFingerprintAcceptsBareAndPadded() {
        val fp = "SHA256:LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ"
        assertEquals(fp, SshTransport.normalizeFingerprint(fp))
        assertEquals(fp, SshTransport.normalizeFingerprint("LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ"))
        assertEquals(fp, SshTransport.normalizeFingerprint("$fp="))
        assertEquals(fp, SshTransport.normalizeFingerprint("  $fp  "))
        assertEquals("", SshTransport.normalizeFingerprint(""))
        assertEquals("", SshTransport.normalizeFingerprint("   "))
    }

    @Test
    fun readHttpHeadersStopsAtBlankLineAndConsumesNothingAfter() {
        val inp = java.io.ByteArrayInputStream(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\nSSH-2.0-server\r\n".toByteArray()
        )
        assertEquals("HTTP/1.1 101 Switching Protocols", SshTransport.readHttpHeaders(inp))
        assertEquals("SSH-2.0-server\r\n", inp.readBytes().decodeToString())
    }

    @Test
    fun readHttpHeadersAcceptsLfOnlyAndMixedEndings() {
        // Some proxies/injectors answer with LF-only headers; CRLF-only parsing hung to timeout.
        val lf = java.io.ByteArrayInputStream("HTTP/1.1 200 Connection established\n\nSSH-2.0-x".toByteArray())
        assertEquals("HTTP/1.1 200 Connection established", SshTransport.readHttpHeaders(lf))
        assertEquals("SSH-2.0-x", lf.readBytes().decodeToString())

        val mixed = java.io.ByteArrayInputStream("HTTP/1.1 200 OK\r\nServer: x\n\r\nrest".toByteArray())
        assertEquals("HTTP/1.1 200 OK", SshTransport.readHttpHeaders(mixed))
        assertEquals("rest", mixed.readBytes().decodeToString())
    }

    @Test
    fun readHttpHeadersClosedConnectionThrows() {
        try {
            SshTransport.readHttpHeaders(java.io.ByteArrayInputStream("HTTP/1.1 200 OK\r\n".toByteArray()))
            org.junit.Assert.fail("expected IOException")
        } catch (e: java.io.IOException) {
            assertTrue(e.message!!.contains("closed"))
        }
    }

    @Test
    fun pinNormalizeAcceptsCommonFormsAndDropsGarbage() {
        val hex = "ab".repeat(32)
        assertEquals(hex, Node.pinNormalize(hex.uppercase()))
        assertEquals(hex, Node.pinNormalize("SHA256:" + hex.chunked(2).joinToString(":").uppercase()))
        assertEquals(hex, Node.pinNormalize(" $hex , " + "cd".repeat(32)))
        val b64 = java.util.Base64.getEncoder().encodeToString(ByteArray(32) { 0xAB.toByte() })
        assertEquals(hex, Node.pinNormalize(b64))
        assertEquals("", Node.pinNormalize("not-a-pin"))
        assertEquals("", Node.pinNormalize("abcd"))
        assertEquals("", Node.pinNormalize(""))
    }

    @Test
    fun sshWsTlsProxyLinkPinNormalized() {
        val hex = "ab".repeat(32)
        val n = Node.parse("rexssh://wsproxytls/user:pass@ssh.example.com:443?proxy=127.0.0.1:8080&insecure=1&pcs=SHA256:" +
            hex.chunked(2).joinToString(":").uppercase() + "#t")!!
        assertEquals("wsproxytls", n.sshMode)
        assertTrue(n.insecure)
        assertEquals(hex, n.pcs)
    }

    @Test
    fun hostPortBracketsIpv6() {
        assertEquals("ssh.example.com:443", SshTransport.hostPort("ssh.example.com", 443))
        assertEquals("127.0.0.1:22", SshTransport.hostPort("127.0.0.1", 22))
        assertEquals("[2001:db8::1]:22", SshTransport.hostPort("2001:db8::1", 22))
        assertEquals("[2001:db8::1]:22", SshTransport.hostPort("[2001:db8::1]", 22))
    }

    @Test fun serverFramingFromFirstByte() {
        assertEquals(SshTransport.Framing.RAW, SshTransport.framingOf('S'.code))       // SSH-2.0-OpenSSH
        assertEquals(SshTransport.Framing.HTTP, SshTransport.framingOf('H'.code))      // a second HTTP/1.1 answer
        assertEquals(SshTransport.Framing.WS, SshTransport.framingOf(0x82))            // FIN + binary frame
        assertEquals(SshTransport.Framing.WS, SshTransport.framingOf(0x02))            // first fragment, binary
        assertEquals(SshTransport.Framing.WS, SshTransport.framingOf(0x89))            // ping
        assertEquals(SshTransport.Framing.UNKNOWN, SshTransport.framingOf(0x00))
    }

    @Test fun settingChecks() {
        assertEquals(null, SettingCheck.why("10808", true, 1024..65535))
        assertTrue(SettingCheck.why("80", true, 1024..65535) != null)
        assertTrue(SettingCheck.why("abc", true, 1280..1500) != null)
        assertEquals(null, SettingCheck.why("1.1.1.1", false, SettingCheck.IP))
        assertTrue(SettingCheck.why("dns.google", false, SettingCheck.IP) != null)
        assertTrue(SettingCheck.why("gstatic.com", false, SettingCheck.URL) != null)
    }
}

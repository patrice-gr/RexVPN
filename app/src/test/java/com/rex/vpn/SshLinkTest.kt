package com.rex.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * rexssh:// share links:
 * rexssh://<mode>/<user>:<pass>@<host>:<port>?proxy=<phost>:<pport>&path=<path>&host=<hostheader>
 *          &sni=<sni>&payload=<urlencoded>&raw=1&insecure=1&hk=<fingerprint>#<name>
 *
 * Query params are only present when non-default / non-empty. These tests run on the JVM,
 * so the rexssh parse/serialize path must stay free of android.net.Uri / android.util.Base64.
 */
class SshLinkTest {

    /** A node with the fields that are representative for [mode] filled in. */
    private fun sample(mode: String): Node {
        val n = Node()
        n.type = "ssh"
        n.sshMode = mode
        n.name = "Ali SSH $mode"
        n.addr = "ssh.example.com"
        n.port = 22
        n.id = "ali:secret"
        n.path = "/"
        when (mode) {
            "ssh" -> {
                n.port = 22
                n.payload = "GET / [protocol][crlf]Host: [host][crlf][crlf]"
                n.respStatus = "200 Connection established"
                n.respPos = "pre_request"
            }
            "proxytls" -> {
                n.port = 443
                n.proxyHost = "proxy.example.com"
                n.proxyPort = 3128
                n.sni = "sni.example.com"
                n.insecure = true
            }
            "ws" -> {
                n.port = 80
                n.path = "/ssh-ws"
                n.host = "cdn.example.com"
            }
            "wstls" -> {
                n.port = 443
                n.path = "/ssh-ws"
                n.host = "cdn.example.com"
                n.sni = "sni.example.com"
                n.insecure = true
            }
            "tls" -> {
                n.port = 443
                n.sni = "sni.example.com"
                n.insecure = true
            }
            "proxy" -> {
                n.proxyHost = "proxy.example.com"
                n.proxyPort = 3128
                n.payload = "GET http://[host_port]/ HTTP/1.1[crlf]Host: [host][crlf][crlf]"
            }
            "wsproxy" -> {
                n.port = 80
                n.proxyHost = "proxy.example.com"
                n.proxyPort = 3128
                n.path = "/ssh-ws"
                n.host = "cdn.example.com"
                n.payload = "GET http://[host_port]/ HTTP/1.1[crlf]Host: [host][crlf][crlf]"
            }
            "wsproxytls" -> {
                n.port = 443
                n.proxyHost = "proxy.example.com"
                n.proxyPort = 3128
                n.path = "/ssh-ws"
                n.host = "cdn.example.com"
                n.sni = "sni.example.com"
                n.payload = "GET http://[host_port]/ HTTP/1.1[crlf]Host: [host][crlf][crlf]"
                n.wsRaw = true
                n.insecure = true
                n.hostKey = "SHA256:LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ"
            }
        }
        return n
    }

    private fun assertSameNode(expected: Node, actual: Node?) {
        assertNotNull("parse returned null", actual)
        actual!!
        assertEquals("type", expected.type, actual.type)
        assertEquals("sshMode", expected.sshMode, actual.sshMode)
        assertEquals("name", expected.name, actual.name)
        assertEquals("addr", expected.addr, actual.addr)
        assertEquals("port", expected.port, actual.port)
        assertEquals("id", expected.id, actual.id)
        assertEquals("path", expected.path, actual.path)
        assertEquals("host", expected.host, actual.host)
        assertEquals("sni", expected.sni, actual.sni)
        assertEquals("insecure", expected.insecure, actual.insecure)
        assertEquals("proxyHost", expected.proxyHost, actual.proxyHost)
        assertEquals("proxyPort", expected.proxyPort, actual.proxyPort)
        assertEquals("payload", expected.payload, actual.payload)
        assertEquals("wsRaw", expected.wsRaw, actual.wsRaw)
        assertEquals("hostKey", expected.hostKey, actual.hostKey)
        assertEquals("respStatus", expected.respStatus, actual.respStatus)
        assertEquals("respPos", expected.respPos, actual.respPos)
    }

    @Test
    fun sshModesMapHasAllModesInOrderWithLabels() {
        assertEquals(
            listOf("ssh", "ws", "wstls", "tls", "proxy", "proxytls", "wsproxy", "wsproxytls"),
            Node.SSH_MODES.keys.toList()
        )
        assertEquals("SSH", Node.SSH_MODES["ssh"])
        assertEquals("SSH Proxy TLS", Node.SSH_MODES["proxytls"])
        assertEquals("SSH WS", Node.SSH_MODES["ws"])
        assertEquals("SSH WS TLS", Node.SSH_MODES["wstls"])
        assertEquals("SSH TLS", Node.SSH_MODES["tls"])
        assertEquals("SSH Proxy", Node.SSH_MODES["proxy"])
        assertEquals("SSH WS Proxy", Node.SSH_MODES["wsproxy"])
        assertEquals("SSH WS Proxy TLS", Node.SSH_MODES["wsproxytls"])
        assertEquals(8L, (Node.SSH_MODES.size).toLong())
    }

    @Test
    fun roundTripAllModes() {
        for (mode in listOf("ssh", "ws", "wstls", "tls", "proxy", "proxytls", "wsproxy", "wsproxytls")) {
            val original = sample(mode)
            val link = original.toLink()
            assertTrue("$mode link should start with rexssh://$mode/ but was $link",
                link.startsWith("rexssh://$mode/"))

            val parsed = Node.parse(link)
            assertSameNode(original, parsed)

            // parse -> toLink -> parse is stable, and serializing is idempotent.
            val link2 = parsed!!.toLink()
            assertEquals("$mode link not idempotent", link, link2)
            assertSameNode(original, Node.parse(link2))
        }
    }

    @Test
    fun parsesLiteralLinkWithEveryParam() {
        val link = "rexssh://wsproxytls/ali:secret@ssh.example.com:443" +
            "?proxy=proxy.example.com:3128&path=%2Fssh-ws&host=cdn.example.com&sni=sni.example.com" +
            "&payload=GET%20http%3A%2F%2F%5Bhost_port%5D%2F%20HTTP%2F1.1%5Bcrlf%5D%5Bcrlf%5D" +
            "&raw=1&insecure=1&hk=SHA256%3ALPJNul%2Bwow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ#My%20Server"
        val n = Node.parse(link)
        assertNotNull(n)
        n!!
        assertEquals("ssh", n.type)
        assertEquals("wsproxytls", n.sshMode)
        assertEquals("ali:secret", n.id)
        assertEquals("ssh.example.com", n.addr)
        assertEquals(443L, (n.port).toLong())
        assertEquals("proxy.example.com", n.proxyHost)
        assertEquals(3128L, (n.proxyPort).toLong())
        assertEquals("/ssh-ws", n.path)
        assertEquals("cdn.example.com", n.host)
        assertEquals("sni.example.com", n.sni)
        assertEquals("GET http://[host_port]/ HTTP/1.1[crlf][crlf]", n.payload)
        assertTrue(n.wsRaw)
        assertTrue(n.insecure)
        assertEquals("SHA256:LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ", n.hostKey)
        assertEquals("My Server", n.name)
        // And it survives another trip through toLink unchanged.
        assertSameNode(n, Node.parse(n.toLink()))
    }

    @Test
    fun defaultsWhenParamsAbsent() {
        val n = Node.parse("rexssh://ws/ali:secret@ssh.example.com:80")
        assertNotNull(n)
        n!!
        assertEquals("ssh", n.type)
        assertEquals("ws", n.sshMode)
        assertEquals("ali:secret", n.id)
        assertEquals("ssh.example.com", n.addr)
        assertEquals(80L, (n.port).toLong())
        assertEquals("/", n.path)
        assertEquals(8080L, (n.proxyPort).toLong())
        assertEquals("", n.proxyHost)
        assertEquals("", n.host)
        assertEquals("", n.sni)
        assertEquals("", n.payload)
        assertEquals("", n.hostKey)
        assertFalse(n.wsRaw)
        // No insecure param: SSH TLS cert is not checked by default (insecure=1).
        assertTrue(n.insecure)
    }

    @Test
    fun defaultAndEmptyParamsAreOmittedFromLink() {
        val n = Node()
        n.type = "ssh"
        n.sshMode = "ws"
        n.name = "Plain"
        n.addr = "ssh.example.com"
        n.port = 80
        n.id = "ali:secret"
        n.path = "/"
        // proxyHost empty, proxyPort at its 8080 default, everything else empty/false.
        val link = n.toLink()
        for (param in listOf("proxy=", "path=", "host=", "sni=", "payload=", "raw=", "hk=")) {
            assertFalse("default/empty param $param should be omitted from $link", link.contains(param))
        }
        // insecure is always written explicitly so insecure=0 survives a round-trip.
        assertTrue(link, link.contains("insecure=0"))
        assertSameNode(n, Node.parse(link))
    }

    @Test
    fun nonDefaultParamsArePresentInLink() {
        val link = sample("wsproxytls").toLink()
        assertTrue(link, link.contains("proxy=proxy.example.com:3128"))
        assertTrue(link, link.contains("host=cdn.example.com"))
        assertTrue(link, link.contains("sni=sni.example.com"))
        assertTrue(link, link.contains("raw=1"))
        assertTrue(link, link.contains("insecure=1"))
        assertTrue(link, link.contains("hk="))
        assertTrue(link, link.contains("payload="))
        assertTrue(link, link.contains("path="))
    }

    @Test
    fun passwordWithSpecialCharsRoundTrips() {
        val password = "p@ss:w#rd/ x"
        val n = Node()
        n.type = "ssh"
        n.sshMode = "ws"
        n.name = "Special"
        n.addr = "ssh.example.com"
        n.port = 80
        n.id = "ali:$password"
        n.path = "/"

        val link = n.toLink()
        // The raw special chars must not appear unescaped in the userinfo, or the
        // link would be ambiguous (@ host separator, # fragment, / path, space).
        val userinfo = link.substringAfter("rexssh://ws/").substringBefore('@')
        assertFalse(link, userinfo.contains('#'))
        assertFalse(link, userinfo.contains(' '))
        assertFalse(link, userinfo.contains('/'))

        val parsed = Node.parse(link)
        assertNotNull(parsed)
        assertEquals("ali:$password", parsed!!.id)
        assertEquals("ssh.example.com", parsed.addr)
        assertEquals(80L, (parsed.port).toLong())
        assertSameNode(n, parsed)
    }

    @Test
    fun parsesUrlEncodedPassword() {
        // p@ss:w#rd/ x, URL-encoded
        val n = Node.parse("rexssh://ws/ali:p%40ss%3Aw%23rd%2F%20x@ssh.example.com:80#Special")
        assertNotNull(n)
        assertEquals("ali:p@ss:w#rd/ x", n!!.id)
        assertEquals("ssh.example.com", n.addr)
        assertEquals("Special", n.name)
    }

    @Test
    fun ipv6HostRoundTripsInBrackets() {
        val n = Node()
        n.type = "ssh"
        n.sshMode = "tls"
        n.name = "V6"
        n.addr = "2001:db8::1"
        n.port = 443
        n.id = "ali:secret"
        n.sni = "sni.example.com"
        n.path = "/"

        val link = n.toLink()
        assertTrue("IPv6 host must be bracketed in $link", link.contains("@[2001:db8::1]:443"))

        val parsed = Node.parse(link)
        assertNotNull(parsed)
        assertEquals("2001:db8::1", parsed!!.addr)
        assertEquals(443L, (parsed.port).toLong())
        assertSameNode(n, parsed)

        val literal = Node.parse("rexssh://tls/ali:secret@[2001:db8::1]:443#V6")
        assertNotNull(literal)
        assertEquals("2001:db8::1", literal!!.addr)
        assertEquals(443L, (literal.port).toLong())
        assertEquals("ali:secret", literal.id)
    }

    @Test
    fun freeHostAndSniOnDifferentDomainRoundTrip() {
        // NetMod / HTTP Custom style: Host and SNI may be any hostname, on a
        // completely different domain from the SSH server address.
        for (mode in listOf("ws", "wstls", "tls", "wsproxy", "wsproxytls")) {
            val n = Node()
            n.type = "ssh"
            n.sshMode = mode
            n.name = "Free SNI"
            n.addr = "ssh.myserver.example"
            n.port = 443
            n.id = "ali:secret"
            n.host = "bug.some-other-domain.example"
            n.sni = "cdn.totally-different.example"
            n.path = "/"
            if (mode in Node.SSH_PROXY_MODES) { n.proxyHost = "proxy.example.com"; n.proxyPort = 8080 }

            val link = n.toLink()
            val parsed = Node.parse(link)
            assertNotNull("parse failed for $mode: $link", parsed)
            assertEquals("ssh.myserver.example", parsed!!.addr)
            if (mode in Node.SSH_WS_MODES) assertEquals("bug.some-other-domain.example", parsed.host)
            if (mode in Node.SSH_TLS_MODES) assertEquals("cdn.totally-different.example", parsed.sni)
        }
        // Literal link with a foreign-domain SNI parses as entered.
        val literal = Node.parse("rexssh://tls/ali:secret@ssh.myserver.example:443?sni=cdn.totally-different.example#SSL")
        assertNotNull(literal)
        assertEquals("cdn.totally-different.example", literal!!.sni)
    }

    @Test
    fun nameFragmentRoundTrips() {
        val n = sample("ws")
        n.name = "My Server #1 (fast)"
        val parsed = Node.parse(n.toLink())
        assertNotNull(parsed)
        assertEquals("My Server #1 (fast)", parsed!!.name)

        val literal = Node.parse("rexssh://ws/ali:secret@ssh.example.com:80#My%20Server%20%231")
        assertNotNull(literal)
        assertEquals("My Server #1", literal!!.name)
    }

    @Test
    fun payloadWithCrlfPlaceholdersRoundTrips() {
        val payload = "GET http://[host_port]/ HTTP/1.1[crlf]Host: [host][crlf]" +
            "Connection: Upgrade[crlf]Upgrade: websocket[crlf][crlf]"
        val n = sample("proxy")
        n.payload = payload
        val link = n.toLink()
        // Brackets/spaces/colons of the payload must be encoded inside the query value.
        assertFalse("payload leaked unencoded into $link", link.contains("[crlf]"))
        val parsed = Node.parse(link)
        assertNotNull(parsed)
        assertEquals(payload, parsed!!.payload)
        assertSameNode(n, parsed)
    }

    @Test
    fun rawInsecureAndHostKeyParams() {
        val n = Node.parse(
            "rexssh://wstls/ali:secret@ssh.example.com:443?raw=1&insecure=1" +
                "&hk=SHA256%3ALPJNul%2Bwow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ#Pinned"
        )
        assertNotNull(n)
        n!!
        assertTrue(n.wsRaw)
        assertTrue(n.insecure)
        assertEquals("SHA256:LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ", n.hostKey)

        val link = n.toLink()
        assertTrue(link, link.contains("raw=1"))
        assertTrue(link, link.contains("insecure=1"))
        assertTrue(link, link.contains("hk="))
        assertSameNode(n, Node.parse(link))

        // Absent raw/hk stay off/empty and are not written back; absent insecure
        // defaults to cert-not-checked and is written back as insecure=1.
        val plain = Node.parse("rexssh://wstls/ali:secret@ssh.example.com:443#Plain")
        assertNotNull(plain)
        assertFalse(plain!!.wsRaw)
        assertTrue(plain.insecure)
        assertEquals("", plain.hostKey)
        assertFalse(plain.toLink().contains("raw="))
        assertTrue(plain.toLink().contains("insecure=1"))
        assertFalse(plain.toLink().contains("hk="))
    }

    @Test
    fun invalidModeReturnsNull() {
        assertNull(Node.parse("rexssh://bogus/ali:secret@ssh.example.com:22#X"))
        assertNull(Node.parse("rexssh://ws2/ali:secret@ssh.example.com:22#X"))
        assertNull(Node.parse("rexssh:///ali:secret@ssh.example.com:22#X"))
        assertNull(Node.parse("rexssh://ali:secret@ssh.example.com:22#X"))
    }

    @Test
    fun missingUserOrPasswordReturnsNull() {
        // No userinfo at all.
        assertNull(Node.parse("rexssh://ws/ssh.example.com:80#X"))
        // User without a password (no colon).
        assertNull(Node.parse("rexssh://ws/ali@ssh.example.com:80#X"))
        // Empty user.
        assertNull(Node.parse("rexssh://ws/:secret@ssh.example.com:80#X"))
        // Empty password.
        assertNull(Node.parse("rexssh://ws/ali:@ssh.example.com:80#X"))
        // Empty user and password.
        assertNull(Node.parse("rexssh://ws/:@ssh.example.com:80#X"))
        assertNull(Node.parse("rexssh://ws/@ssh.example.com:80#X"))
    }

    @Test
    fun dropdownCombosMapToModesAndBack() {
        // WS / TLS / Proxy dropdowns (none = false) -> mode, for all 8 combinations.
        val combos = listOf(
            Triple(false, false, false) to "ssh",
            Triple(true, false, false) to "ws",
            Triple(false, true, false) to "tls",
            Triple(true, true, false) to "wstls",
            Triple(false, false, true) to "proxy",
            Triple(false, true, true) to "proxytls",
            Triple(true, false, true) to "wsproxy",
            Triple(true, true, true) to "wsproxytls"
        )
        for ((parts, mode) in combos) {
            assertEquals(mode, Node.sshModeFor(parts.first, parts.second, parts.third))
            assertEquals(parts, Node.sshParts(mode))
        }
    }

    @Test
    fun responseStatusAndPositionRoundTrip() {
        val n = Node.parse("rexssh://ws/ali:secret@ssh.example.com:80" +
            "?payload=GET%20%2F%20%5Bprotocol%5D%5Bcrlf%5D%5Bcrlf%5D" +
            "&resp=200%20Connection%20established&rpos=pre_request#R")!!
        assertEquals("200 Connection established", n.respStatus)
        assertEquals("pre_request", n.respPos)
        assertEquals(n.toLink(), Node.parse(n.toLink())!!.toLink())
        // Defaults stay out of the link.
        val d = Node.parse("rexssh://ws/ali:secret@ssh.example.com:80#D")!!
        assertEquals("", d.respStatus)
        assertEquals("post_request", d.respPos)
        assertFalse(d.toLink().contains("resp="))
        assertFalse(d.toLink().contains("rpos="))
    }

    @Test
    fun payloadAloneDecidesWebSocket() {
        // No WS button: payload written = WS on by itself, payload empty = no WS.
        assertTrue(Node.sshWsAuto("GET / [protocol][crlf][crlf]"))
        assertFalse(Node.sshWsAuto(""))
        assertFalse(Node.sshWsAuto("   "))
        // TLS / Proxy parts are kept; only the WS part follows the payload.
        assertEquals("ws", Node.sshModeWithPayload("ssh", "GET / [protocol][crlf][crlf]"))
        assertEquals("wstls", Node.sshModeWithPayload("tls", "GET / [protocol][crlf][crlf]"))
        assertEquals("wsproxy", Node.sshModeWithPayload("proxy", "GET / [protocol][crlf][crlf]"))
        assertEquals("wsproxytls", Node.sshModeWithPayload("proxytls", "GET / [protocol][crlf][crlf]"))
        assertEquals("ssh", Node.sshModeWithPayload("ws", ""))
        assertEquals("tls", Node.sshModeWithPayload("wstls", ""))
        assertEquals("proxy", Node.sshModeWithPayload("wsproxy", ""))
        assertEquals("proxytls", Node.sshModeWithPayload("wsproxytls", "  "))
    }

    @Test
    fun oldWsConfigPathHostFoldIntoDefaultPayload() {
        // Old WS config, no payload: saved path/Host are preserved in the link and fold
        // into the visible default payload the editor shows, so it stays WS.
        val n = Node.parse("rexssh://ws/ali:secret@ssh.example.com:80?path=%2Fabc&host=cdn.example.net#Old")!!
        assertEquals("/abc", n.path)
        assertEquals("cdn.example.net", n.host)
        assertEquals("", n.payload)
        val payload = Node.sshDefaultPayload(n.path, n.host)
        assertEquals("GET /abc [protocol][crlf]Host: cdn.example.net[crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf][crlf]", payload)
        assertTrue(Node.sshWsAuto(payload))
        // Defaults: path / and [host] placeholder when nothing was saved.
        assertEquals("GET / [protocol][crlf]Host: [host][crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf][crlf]",
            Node.sshDefaultPayload("", ""))
        // Path/Host still round-trip in the link itself (backward compat).
        assertEquals(n.toLink(), Node.parse(n.toLink())!!.toLink())
        assertTrue(n.toLink().contains("path=%2Fabc"))
        assertTrue(n.toLink().contains("host=cdn.example.net"))
    }

    @Test
    fun pcsAndOffDropdownFieldsRoundTripInLink() {
        // QA integration: a link's explicit mode is authoritative on import
        // (payload-decides-WS is the editor rule), and the cert pin survives sharing.
        val pin = "aa".repeat(32)
        val n = Node.parse("rexssh://tls/ali:secret@ssh.example.com:443?sni=cdn.other.net&payload=GET%20%2F%20%5Bprotocol%5D%5Bcrlf%5D%5Bcrlf%5D&pcs=" + pin + "#P")!!
        assertEquals("tls", n.sshMode)
        assertEquals(pin, n.pcs)
        val again = Node.parse(n.toLink())!!
        assertEquals("tls", again.sshMode)
        assertEquals(pin, again.pcs)
        assertEquals(n.toLink(), again.toLink())
        // SNI/host/proxy values are preserved in the link even when their
        // dropdown is off, so editing a config never silently drops them.
        val m = Node.parse("rexssh://ssh/ali:secret@ssh.example.com:22?sni=cdn.other.net&host=h.other.net&proxy=px.other.net:3128#Q")!!
        assertEquals("ssh", m.sshMode)
        assertTrue(m.toLink().contains("sni=cdn.other.net"))
        assertTrue(m.toLink().contains("host=h.other.net"))
        assertTrue(m.toLink().contains("proxy=px.other.net:3128"))
        assertEquals(m.toLink(), Node.parse(m.toLink())!!.toLink())
    }

    @Test
    fun passwordWithColonsSplitsOnFirstColonOnly() {
        // Single user:password field: only the first colon separates user/pass.
        val n = Node.parse("rexssh://tls/ali:p:a:s:s@ssh.example.com:443?sni=cdn.other.net#Colon")!!
        assertEquals("ali:p:a:s:s", n.id)
        assertEquals("ali", n.id.substringBefore(':'))
        assertEquals("p:a:s:s", n.id.substringAfter(':'))
        assertSameNode(n, Node.parse(n.toLink()))
        assertEquals(n.toLink(), Node.parse(n.toLink())!!.toLink())
        // And a node built in the editor (id typed as user:pass:with:colons) round-trips.
        val m = Node()
        m.type = "ssh"; m.sshMode = "ssh"; m.name = "C"; m.addr = "ssh.example.com"; m.port = 22
        m.id = "ali:p:a"; m.path = "/"; m.insecure = true
        assertEquals("ali:p:a", Node.parse(m.toLink())!!.id)
    }

    @Test
    fun insecureDefaultsOnAndExplicitZeroIsPreserved() {
        // Editor has no Skip TLS field: default is cert-not-checked...
        val d = Node.parse("rexssh://tls/ali:secret@ssh.example.com:443?sni=free.other.net#D")!!
        assertTrue(d.insecure)
        assertTrue(d.toLink().contains("insecure=1"))
        assertTrue(Node.parse(d.toLink())!!.insecure)
        // ...but an old link that explicitly asked for verification keeps it.
        val v = Node.parse("rexssh://tls/ali:secret@ssh.example.com:443?insecure=0#V")!!
        assertFalse(v.insecure)
        assertTrue(v.toLink().contains("insecure=0"))
        assertFalse(Node.parse(v.toLink())!!.insecure)
        assertEquals(v.toLink(), Node.parse(v.toLink())!!.toLink())
    }

    @Test
    fun hiddenRawAndHostKeySurviveRoundTrip() {
        // Raw / SHA256 fingerprint are no longer shown in the editor, but an old
        // link carrying them must parse and save back with the values intact.
        val n = Node.parse("rexssh://ws/ali:secret@ssh.example.com:80?raw=1" +
            "&hk=SHA256%3ALPJNul%2Bwow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ#Old")!!
        assertTrue(n.wsRaw)
        assertEquals("SHA256:LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ", n.hostKey)
        val again = Node.parse(n.toLink())!!
        assertTrue(again.wsRaw)
        assertEquals(n.hostKey, again.hostKey)
        assertEquals(n.toLink(), again.toLink())
    }
}

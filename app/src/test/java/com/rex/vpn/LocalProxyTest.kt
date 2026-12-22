package com.rex.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class LocalProxyTest {
    @Test fun connectTarget() {
        assertEquals("api.github.com" to 443, LocalConnectProxy.parseTarget("CONNECT", "api.github.com:443"))
        assertEquals("github.com" to 443, LocalConnectProxy.parseTarget("connect", "github.com:443"))
        assertEquals("::1" to 8443, LocalConnectProxy.parseTarget("CONNECT", "[::1]:8443"))
        assertNull(LocalConnectProxy.parseTarget("CONNECT", "github.com"))
        assertNull(LocalConnectProxy.parseTarget("CONNECT", "github.com:0"))
        assertNull(LocalConnectProxy.parseTarget("CONNECT", ":443"))
    }

    @Test fun absoluteTarget() {
        assertEquals("github.com" to 80, LocalConnectProxy.parseTarget("GET", "http://github.com/x?y=1"))
        assertEquals("github.com" to 8443, LocalConnectProxy.parseTarget("GET", "https://github.com:8443/"))
        assertNull(LocalConnectProxy.parseTarget("GET", "/relative"))
    }

    @Test fun tlsTypeProtocols() {
        assertEquals(listOf("TLSv1.3"), TlsType.protocols("TLSv1.3")?.toList())
        assertEquals(listOf("TLSv1.2"), TlsType.protocols("TLSv1.2")?.toList())
        assertNull(TlsType.protocols("Auto"))
        assertNull(TlsType.protocols(null))
        assertNull(TlsType.protocols("junk"))
    }

    @Test fun allowListIsOnlyTheAppsOwnHosts() {
        assertTrue(Net.allowed("api.github.com"))
        assertTrue(Net.allowed("release-assets.githubusercontent.com"))
        assertTrue(Net.allowed("cloudflare-dns.com"))
        assertFalse(Net.allowed("fast.com"))
        assertFalse(Net.allowed("github.com.evil.example"))
        assertFalse(Net.allowed(null))
    }

    @Test fun stopClosesOpenConnections() {
        // A SOCKS server that accepts and then never answers: the connection would hang open.
        val socks = java.net.ServerSocket(0, 5, java.net.InetAddress.getByName("127.0.0.1"))
        val held = java.util.concurrent.CopyOnWriteArrayList<java.net.Socket>()
        Thread { try { while (true) held.add(socks.accept()) } catch (e: Exception) { } }.apply { isDaemon = true; start() }
        val p = LocalConnectProxy(socks.localPort, "", "") { true }
        val port = p.start()
        assertTrue(port > 0)
        val c = java.net.Socket("127.0.0.1", port)
        c.getOutputStream().write("CONNECT api.github.com:443 HTTP/1.1\r\n\r\n".toByteArray()); c.getOutputStream().flush()
        Thread.sleep(300)
        p.stop()
        c.soTimeout = 3000
        // stop() closed our connection: the proxy may first write its 502 answer, then the end comes
        val bytes = try { c.getInputStream().readBytes() } catch (e: java.net.SocketException) { ByteArray(0) }
        assertTrue(bytes.isEmpty() || String(bytes).startsWith("HTTP/1.1 502"))
        c.close(); socks.close(); held.forEach { it.close() }
    }
}

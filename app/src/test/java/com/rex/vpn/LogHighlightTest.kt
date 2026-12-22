package com.rex.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Log highlighting (LogStyle) + disconnect separator: important lines classify
 * bold/colour by kind, ordinary/payload lines stay normal, the separator is
 * appended once per disconnect, and copy-log text stays clean plain text.
 */
class LogHighlightTest {

    private fun k(body: String) = LogStyle.kind("[12:34:56] " + body)

    @Test
    fun importantLinesClassify() {
        assertEquals(LogStyle.Kind.SUCCESS, k("Connected"))
        assertEquals(LogStyle.Kind.SUCCESS, k("Reconnected"))
        assertEquals(LogStyle.Kind.SUCCESS, k("SSH login OK · someuser (SSH WS TLS)"))
        assertEquals(LogStyle.Kind.KEY, k("Starting · My Server · ssh.example.com:443 SSH WS TLS"))
        assertEquals(LogStyle.Kind.KEY, k("Using config My Server, address ssh.example.com:443, protocol ssh"))
        assertEquals(LogStyle.Kind.KEY, k("Connecting to server ssh.example.com:443 SSH WS TLS"))
        assertEquals(LogStyle.Kind.KEY, k("SSL handshakes · SNI example.com"))
        assertEquals(LogStyle.Kind.KEY, k("SSL version: TLS 1.3 · cipher TLS_AES_256_GCM_SHA384"))
        assertEquals(LogStyle.Kind.KEY, k("Fingerprint: SHA256:abc123"))
        assertEquals(LogStyle.Kind.KEY, k("Server version: SSH-2.0-OpenSSH_9.6"))
        assertEquals(LogStyle.Kind.KEY, k("Server message: Welcome"))
        assertEquals(LogStyle.Kind.INFO, k("INFO: UDP is not supported over this SSH tunnel (TCP only)"))
        assertEquals(LogStyle.Kind.INFO, k("INFO: server support UDP (WireGuard is UDP-based)"))
        assertEquals(LogStyle.Kind.WARN, k("Reconnecting in 3 s… (try 2)"))
        assertEquals(LogStyle.Kind.WARN, k("SSH TLS: certificate verification OFF (insecure=1)"))
        assertEquals(LogStyle.Kind.SEPARATOR, k(Core.DISCONNECT_SEPARATOR))
    }

    @Test
    fun errorsClassifyRed() {
        assertEquals(LogStyle.Kind.ERROR, k("Error: Connection refused"))
        assertEquals(LogStyle.Kind.ERROR, k("Reconnect failed: timeout · again in 3 s (try 1)"))
        assertEquals(LogStyle.Kind.ERROR, k("Ping test failed (the server may still work)"))
        assertEquals(LogStyle.Kind.ERROR, k("Connection lost, reconnecting…"))
        assertEquals(LogStyle.Kind.ERROR, k("tls pin mismatched"))
        assertEquals(LogStyle.Kind.ERROR, k("Locked: this config is locked"))
        assertEquals(LogStyle.Kind.ERROR, k("No config selected"))
    }

    @Test
    fun disconnectedIsNotConnected() {
        // Regression: substring matching painted "Disconnected" green.
        assertEquals(LogStyle.Kind.DISCONNECTED, k("Disconnected by user"))
        assertEquals(LogStyle.Kind.DISCONNECTED, k("Network changed and auto reconnect is off: disconnected"))
    }

    @Test
    fun ordinaryAndPayloadLinesStayNormal() {
        assertEquals(LogStyle.Kind.NORMAL, k("Sending payload:"))
        assertEquals(LogStyle.Kind.NORMAL, k("GET / HTTP/1.1"))
        assertEquals(LogStyle.Kind.NORMAL, k("Host: example.com"))
        // Mentions inside a line do not repaint it.
        assertEquals(LogStyle.Kind.NORMAL, k("Note: error page says Connected users only"))
        assertEquals(LogStyle.Kind.KEY, k("Server message: login failed yesterday"))
        assertEquals(LogStyle.Kind.NORMAL, k("[ping] Reply: status=204 time=42ms"))
        assertFalse(LogStyle.bold("[12:34:56] GET / HTTP/1.1"))
        assertTrue(LogStyle.bold("[12:34:56] Connected"))
        assertTrue(LogStyle.bold("[12:34:56] Error: boom"))
    }

    @Test
    fun separatorAppendedOncePerDisconnect() {
        val logs = mutableListOf("[12:00:00] Connected", "[12:05:00] Disconnected by user")
        assertTrue(Core.addSeparatorTo(logs, "[12:05:00] "))
        assertEquals("[12:05:00] " + Core.DISCONNECT_SEPARATOR, logs.last())
        // Repeated disconnect: no second separator.
        assertFalse(Core.addSeparatorTo(logs, "[12:05:01] "))
        assertEquals(3, logs.size)
        // Next session, next disconnect: separator again, sessions stay apart.
        logs.add("[12:06:00] Starting · My Server")
        logs.add("[12:06:05] Connected")
        logs.add("[12:07:00] Disconnected by user")
        assertTrue(Core.addSeparatorTo(logs, "[12:07:00] "))
        assertEquals(2, logs.count { it.endsWith(Core.DISCONNECT_SEPARATOR) })
    }

    @Test
    fun separatorNotOnEmptyLog() {
        val logs = mutableListOf<String>()
        assertFalse(Core.addSeparatorTo(logs, "[12:05:00] "))
        assertTrue(logs.isEmpty())
    }

    @Test
    fun copyLogStaysPlainWithSeparatorAndBanner() {
        val stored = listOf(
            "[12:00:00] Connected",
            "[12:00:01] Server message: <b><font color=\"#0ea5e9\">ALI</font> Panel &amp; Co 🚀</b>",
            "[12:05:00] Disconnected by user",
            "[12:05:00] " + Core.DISCONNECT_SEPARATOR
        )
        val copied = stored.joinToString("\n") { BannerHtml.plainLogLine(it) }
        assertEquals(
            "[12:00:00] Connected\n" +
                "[12:00:01] Server message: ALI Panel & Co 🚀\n" +
                "[12:05:00] Disconnected by user\n" +
                "[12:05:00] " + Core.DISCONNECT_SEPARATOR,
            copied
        )
        assertFalse(copied.contains("<font"))
        assertFalse(copied.contains("&amp;"))
    }

    private fun hl(body: String): List<String> {
        val line = "[12:04:24] " + body
        return LogStyle.highlights(line).map { line.substring(it.start, it.end) }
    }

    @Test fun importantThingsHighlighted() {
        val a = hl("Using config My Server, address vpn.example.com:443, protocol ssh")
        assertTrue(a.contains("My Server")); assertTrue(a.contains("vpn.example.com:443"))
        assertTrue(hl("Connected").contains("Connected"))
        assertTrue(hl("SSL handshakes · SNI cdn.example.com").contains("cdn.example.com"))
        assertTrue(hl("Using custom DNS [1.1.1.1, 1.0.0.1]").any { it.contains("1.1.1.1") })
        assertTrue(hl("Proxy tethering · Type: HTTP, Address: 10.0.0.5:10809").contains("10.0.0.5:10809"))
        assertTrue(hl("Ping 92 ms").contains("92 ms"))
        assertTrue(hl("INFO: server support UDP (UDPGW port 7300)").contains("port 7300"))
        assertTrue(hl("Server message: hello 1.2.3.4:443").isEmpty())  // banner colours speak
    }
}

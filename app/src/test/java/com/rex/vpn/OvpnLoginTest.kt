package com.rex.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Free .ovpn files from the internet: username / password written in the editor. */
class OvpnLoginTest {
    private val base = "client\ndev tun\nproto tcp\nremote vpn.example.com 443\nauth-user-pass\n<ca>\nX\n</ca>\n"

    @Test fun needsLogin() {
        assertTrue(Node.ovpnNeedsAuth(base))
        assertTrue(Node.ovpnNeedsAuth("client\nauth-user-pass pass.txt\n"))
        assertFalse(Node.ovpnNeedsAuth("client\nremote h 1194\n"))
    }

    @Test fun saveReadAndStripLogin() {
        val t = Node.ovpnWithCreds(base, "vpnbook", "p@ss \"x\"")
        assertEquals("vpnbook" to "p@ss \"x\"", Node.ovpnCreds(t))
        assertNull(Node.ovpnCreds(Node.ovpnStripCreds(t)))
        assertTrue(Node.ovpnStripCreds(t).contains("auth-user-pass\n"))
        // saving again replaces the old login, never two blocks
        val t2 = Node.ovpnWithCreds(t, "other", "pw")
        assertEquals("other" to "pw", Node.ovpnCreds(t2))
        assertEquals(1, Regex("<auth-user-pass>").findAll(t2).count())
        // empty user = no saved login
        assertNull(Node.ovpnCreds(Node.ovpnWithCreds(t, "", "")))
    }

    @Test fun loginAddedWhenFileHasNoDirective() {
        val t = Node.ovpnWithCreds("client\nremote h 1194\n<ca>\nX\n</ca>\n", "u", "p")
        assertTrue(Node.ovpnNeedsAuth(t))
        assertEquals("u" to "p", Node.ovpnCreds(t))
    }

    @Test fun engineGetsBareDirectiveOnly() {
        val t = Node.ovpnWithCreds("client\nremote h 1194\nauth-user-pass pass.txt\n<ca>\nX\n</ca>\n", "u", "p")
        val e = Node.ovpnForEngine(t)
        assertFalse(e.contains("<auth-user-pass>"))
        assertFalse(e.contains("pass.txt"))
        assertFalse(e.contains("\np\n"))
        assertEquals(1, e.lines().count { it.trim() == "auth-user-pass" })
        assertEquals(0, Node.ovpnForEngine("client\nremote h 1194\n").lines().count { it.trim() == "auth-user-pass" })
    }
}

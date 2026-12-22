package com.rex.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Wrong-password clarity + notification Switch begin decision. */
class AuthSwitchTest {

    @Test
    fun authFailuresDetected() {
        assertTrue(AuthFail.isAuth("Auth fail"))
        assertTrue(AuthFail.isAuth("SSH WS TLS login: Auth fail"))
        assertTrue(AuthFail.isAuth("Permission denied (password)"))
        assertTrue(AuthFail.isAuth("AUTH_FAILED"))
        assertTrue(AuthFail.isAuth("407 Proxy Authentication Required"))
        assertTrue(AuthFail.isAuth(AuthFail.message("SSH")))
        assertFalse(AuthFail.isAuth("Connection refused"))
        assertFalse(AuthFail.isAuth("timeout"))
        assertFalse(AuthFail.isAuth("connect to port 4070 timed out"))
        assertTrue(AuthFail.isAuth("HTTP/1.1 407 Proxy Authentication Required"))
        assertFalse(AuthFail.isAuth(null))
        assertFalse(AuthFail.isAuth(""))
    }

    @Test
    fun clearMessageHasNoSecretAndStandsOut() {
        val m = AuthFail.message("SSH WS TLS")
        assertTrue(m.contains("Authentication failed"))
        assertTrue(m.contains("wrong username or password"))
        assertTrue(m.contains("SSH WS TLS"))
        assertEquals(LogStyle.Kind.ERROR, LogStyle.kind("[12:34:56] " + m))
        assertTrue(LogStyle.bold("[12:34:56] " + m))
        assertTrue(LogStyle.highlights("[12:34:56] " + m).isNotEmpty())
        assertEquals(m, AuthFail.clearOrNull("SSH WS TLS", "Auth fail"))
        assertNull(AuthFail.clearOrNull("SSH", "Connection refused"))
    }

    @Test
    fun switchBeginsOnlyAfterTeardownForNewestToken() {
        assertTrue(switchShouldBegin(3, 3, false))    // newest switch, old session off
        assertFalse(switchShouldBegin(2, 3, false))   // superseded by a newer switch / STOP
        assertFalse(switchShouldBegin(3, 3, true))    // something already running
        assertFalse(switchShouldBegin(null, 3, false)) // plain disconnect never restarts
    }
}

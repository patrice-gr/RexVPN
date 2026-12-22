package com.rex.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertFalse
import org.junit.Test

class TetherPortTest {
    @Test fun busyPortMovesToAFreeOne() {
        java.net.ServerSocket(0).use { busy ->
            val p = busy.localPort
            assertFalse(Core.portFree(p))
            val got = Core.freePort(p, setOf())
            assertNotEquals(p, got)
            assertEquals(true, Core.portFree(got))
        }
    }
    @Test fun neverPicksAnAvoidedPort() {
        val a = Core.freePort(20808, setOf())
        val b = Core.freePort(a, setOf(a))
        assertNotEquals(a, b)
    }
}

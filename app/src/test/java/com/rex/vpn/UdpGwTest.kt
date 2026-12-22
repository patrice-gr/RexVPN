package com.rex.vpn

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.net.InetAddress
import kotlin.concurrent.thread

/** badvpn-udpgw codec, Settings port validation, SOCKS UDP relay framing and the
 *  UDP-support probe against a mock udpgw server (loopback TCP, like the real
 *  SSH direct-tcpip channel to 127.0.0.1:7300 on the server). */
class UdpGwTest {

    @Test
    fun portDefaults7300AndValidates() {
        assertEquals(7300, UdpGw.portOr(null))
        assertEquals(7300, UdpGw.portOr(""))
        assertEquals(7300, UdpGw.portOr("abc"))
        assertEquals(7300, UdpGw.portOr("0"))
        assertEquals(7300, UdpGw.portOr("65536"))
        assertEquals(7300, UdpGw.portOr("-1"))
        assertEquals(7300, UdpGw.portOr("7300"))
        assertEquals(7301, UdpGw.portOr(" 7301 "))
        assertEquals(1, UdpGw.portOr("1"))
        assertEquals(65535, UdpGw.portOr("65535"))
    }

    @Test
    fun frameEncodeDecodeIpv4() {
        val payload = "hello udp".toByteArray()
        val wire = UdpGw.encode(0x1234, byteArrayOf(1, 1, 1, 1), 53, payload, rebind = true)
        // length LE, flags rebind, conid LE, addr, port BE
        assertEquals(wire.size - 2, (wire[0].toInt() and 0xFF) or ((wire[1].toInt() and 0xFF) shl 8))
        assertEquals(UdpGw.FLAG_REBIND, wire[2].toInt())
        assertEquals(0x34, wire[3].toInt() and 0xFF)
        assertEquals(0x12, wire[4].toInt() and 0xFF)
        val f = UdpGw.readFrame(ByteArrayInputStream(wire))!!
        assertEquals(0x1234, f.conid)
        assertArrayEquals(byteArrayOf(1, 1, 1, 1), f.addr)
        assertEquals(53, f.port)
        assertArrayEquals(payload, f.payload)
    }

    @Test
    fun frameEncodeDecodeIpv6AndKeepalive() {
        val addr = InetAddress.getByName("2606:4700:4700::1111").address
        val wire = UdpGw.encode(7, addr, 443, byteArrayOf(1, 2, 3))
        assertEquals(UdpGw.FLAG_IPV6, wire[2].toInt())
        val f = UdpGw.readFrame(ByteArrayInputStream(wire))!!
        assertArrayEquals(addr, f.addr)
        assertEquals(443, f.port)
        assertArrayEquals(byteArrayOf(1, 2, 3), f.payload)
        val ka = UdpGw.readFrame(ByteArrayInputStream(UdpGw.keepalive()))!!
        assertTrue(ka.flags and UdpGw.FLAG_KEEPALIVE != 0)
        assertNull(ka.addr)
    }

    @Test
    fun malformedFramesRejected() {
        assertNull(UdpGw.decode(byteArrayOf(0, 1)))
        assertNull(UdpGw.decode(byteArrayOf(0, 1, 0, 1, 2)))          // truncated address
        assertNull(UdpGw.readFrame(ByteArrayInputStream(byteArrayOf(2, 0, 0, 0))))
        assertNull(UdpGw.readFrame(ByteArrayInputStream(ByteArray(0))))
    }

    @Test
    fun socksUdpHeaderRoundTrip() {
        val hdr = UdpRelay.socksUdpHeader(byteArrayOf(8, 8, 8, 8), 53)!!
        val parsed = UdpRelay.parseSocksUdp(hdr + "dns".toByteArray(), hdr.size + 3)!!
        assertArrayEquals(byteArrayOf(8, 8, 8, 8), parsed.first)
        assertEquals(53, parsed.second)
        assertEquals("dns", String(parsed.third))
        // fragmented and domain-name packets are dropped, never resolved outside the tunnel
        val frag = hdr.copyOf(); frag[2] = 1
        assertNull(UdpRelay.parseSocksUdp(frag + byteArrayOf(1), frag.size + 1))
        assertNull(UdpRelay.parseSocksUdp(byteArrayOf(0, 0, 0, 3, 3, 'a'.code.toByte(), 0, 53), 8))
    }

    /** Mock udpgw over in-memory pipes (sandbox JVM TCP is intercepted; the real
     *  path is an SSH channel stream, which is exactly this shape). Reads one frame,
     *  answers with a DNS-reply frame from the asked address. */
    private fun relayToMock(respond: Boolean): UdpRelay {
        val toServer = java.io.PipedOutputStream()
        val serverIn = java.io.PipedInputStream(toServer, 65536)
        val toClient = java.io.PipedOutputStream()
        val clientIn = java.io.PipedInputStream(toClient, 65536)
        thread(isDaemon = true) {
            try {
                val f = UdpGw.readFrame(serverIn)
                if (respond && f != null && f.addr != null) {
                    val reply = f.payload.copyOf()
                    reply[2] = (reply[2].toInt() or 0x80).toByte()   // QR bit: a response
                    toClient.write(UdpGw.encode(f.conid, f.addr, f.port, reply))
                    toClient.flush()
                }
            } catch (e: Exception) {}
        }
        lateinit var r: UdpRelay
        r = UdpRelay {
            UdpGwClient(clientIn, toServer,
                { conid, src, srcPort, payload -> r.onGwPacket(conid, src, srcPort, payload) })
                .also { it.start() }
        }
        return r
    }

    @Test
    fun probeSucceedsAgainstMockUdpgw() {
        val relay = relayToMock(respond = true)
        assertTrue(relay.probe("1.1.1.1", 3000))
        relay.stop()
    }

    @Test
    fun probeFailsWhenUdpgwSilentOrAbsent() {
        val relay = relayToMock(respond = false)
        assertFalse(relay.probe("1.1.1.1", 700))
        relay.stop()
        // nothing listening at all (channel open would fail on a real server)
        val dead = UdpRelay { throw Exception("connect refused") }
        assertFalse(dead.probe("1.1.1.1", 700))
    }

    @Test
    fun dnsProbeQueryAndReplyCheck() {
        val q = UdpGw.dnsProbeQuery()
        assertFalse(UdpGw.isDnsReply(q))
        val r = q.copyOf(); r[2] = (r[2].toInt() or 0x80).toByte()
        assertTrue(UdpGw.isDnsReply(r))
        assertFalse(UdpGw.isDnsReply(byteArrayOf(1, 2, 3)))
    }
}

package com.rex.vpn

import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

/**
 * badvpn-udpgw client: UDP datagrams multiplexed over one TCP stream (an SSH
 * direct-tcpip channel to 127.0.0.1:<udpgw port> on the server, or a SOCKS5
 * CONNECT to the same), exactly like NetMod's UDPGW. This is what makes games /
 * voice / video UDP work over SSH and plain SOCKS configs.
 *
 * Wire format (badvpn udpgw_proto): 2-byte little-endian body length, then
 * flags(1) + conid(2, little-endian) + destination address (4 or 16 bytes,
 * network order) + destination port (2, big-endian) + payload.
 * Flags: keepalive 0x01, rebind 0x02, dns 0x04, ipv6 0x08.
 * The server drops a client after ~20 s of silence, so keepalives go out
 * every 10 s. Pure codec + relay logic are unit-tested in UdpGwTest.
 */
object UdpGw {
    const val FLAG_KEEPALIVE = 0x01
    const val FLAG_REBIND = 0x02
    const val FLAG_DNS = 0x04
    const val FLAG_IPV6 = 0x08
    const val DEFAULT_PORT = 7300
    const val PROBE_CONID = 0xFFFF

    /** Settings value -> usable port (default 7300, validated 1..65535). */
    fun portOr(v: String?): Int =
        v?.trim()?.toIntOrNull()?.takeIf { it in 1..65535 } ?: DEFAULT_PORT

    data class Frame(val flags: Int, val conid: Int, val addr: ByteArray?,
                     val port: Int, val payload: ByteArray)

    /** One framed packet ready for the TCP stream. addr = 4 or 16 raw IP bytes. */
    fun encode(conid: Int, addr: ByteArray, port: Int, payload: ByteArray,
               rebind: Boolean = false): ByteArray {
        require(addr.size == 4 || addr.size == 16) { "udpgw address must be IPv4 or IPv6" }
        val flags = (if (addr.size == 16) FLAG_IPV6 else 0) or (if (rebind) FLAG_REBIND else 0)
        val body = 3 + addr.size + 2 + payload.size
        require(body <= 0xFFFF) { "udpgw packet too large" }
        val out = ByteArray(2 + body)
        out[0] = (body and 0xFF).toByte(); out[1] = ((body shr 8) and 0xFF).toByte()
        out[2] = flags.toByte()
        out[3] = (conid and 0xFF).toByte(); out[4] = ((conid shr 8) and 0xFF).toByte()
        addr.copyInto(out, 5)
        out[5 + addr.size] = ((port shr 8) and 0xFF).toByte()
        out[6 + addr.size] = (port and 0xFF).toByte()
        payload.copyInto(out, 7 + addr.size)
        return out
    }

    fun keepalive(): ByteArray = byteArrayOf(3, 0, FLAG_KEEPALIVE.toByte(), 0, 0)

    /** Decode one frame body (without the 2-byte length prefix); null if malformed. */
    fun decode(body: ByteArray): Frame? {
        if (body.size < 3) return null
        val flags = body[0].toInt() and 0xFF
        val conid = (body[1].toInt() and 0xFF) or ((body[2].toInt() and 0xFF) shl 8)
        if (flags and FLAG_KEEPALIVE != 0) return Frame(flags, conid, null, 0, ByteArray(0))
        val alen = if (flags and FLAG_IPV6 != 0) 16 else 4
        if (body.size < 3 + alen + 2) return null
        val addr = body.copyOfRange(3, 3 + alen)
        val port = ((body[3 + alen].toInt() and 0xFF) shl 8) or (body[4 + alen].toInt() and 0xFF)
        return Frame(flags, conid, addr, port, body.copyOfRange(5 + alen, body.size))
    }

    /** Read exactly [n] bytes or throw EOF. */
    fun readFull(inp: InputStream, buf: ByteArray): Boolean {
        var got = 0
        while (got < buf.size) {
            val k = inp.read(buf, got, buf.size - got)
            if (k < 0) return false
            got += k
        }
        return true
    }

    /** Next frame from the stream, or null on EOF / malformed length. */
    fun readFrame(inp: InputStream): Frame? {
        val hdr = ByteArray(2)
        if (!readFull(inp, hdr)) return null
        val len = (hdr[0].toInt() and 0xFF) or ((hdr[1].toInt() and 0xFF) shl 8)
        if (len < 3 || len > 65535) return null
        val body = ByteArray(len)
        if (!readFull(inp, body)) return null
        return decode(body)
    }

    /** A minimal DNS A query, used to prove UDP really passes through udpgw. */
    fun dnsProbeQuery(id: Int = 0x5258): ByteArray {
        val name = "example.com".split('.')
        val out = ArrayList<Byte>()
        out.add((id shr 8).toByte()); out.add(id.toByte())
        out.add(0x01); out.add(0x00)                 // RD
        out.add(0); out.add(1); out.add(0); out.add(0); out.add(0); out.add(0); out.add(0); out.add(0)
        for (label in name) { out.add(label.length.toByte()); label.forEach { out.add(it.code.toByte()) } }
        out.add(0); out.add(0); out.add(1); out.add(0); out.add(1)   // A / IN
        return out.toByteArray()
    }

    fun isDnsReply(payload: ByteArray, id: Int = 0x5258): Boolean =
        payload.size >= 12 && (payload[0].toInt() and 0xFF) == (id shr 8) &&
            (payload[1].toInt() and 0xFF) == (id and 0xFF) && (payload[2].toInt() and 0x80) != 0
}

/**
 * One live udpgw connection. [onPacket] receives (conid, source IP bytes,
 * source port, payload) for every reply. Thread-safe send; reader + keepalive
 * threads run until [close] or the stream dies ([alive] goes false, [onDead]).
 */
class UdpGwClient(
    private val inp: InputStream,
    private val out: OutputStream,
    private val onPacket: (Int, ByteArray, Int, ByteArray) -> Unit,
    private val onDead: () -> Unit = {},
) {
    @Volatile var alive = true
        private set
    private val writeLock = Any()

    fun start() {
        Thread {
            try {
                while (alive) {
                    val f = UdpGw.readFrame(inp) ?: break
                    if (f.flags and UdpGw.FLAG_KEEPALIVE != 0) continue
                    val addr = f.addr ?: continue
                    try { onPacket(f.conid, addr, f.port, f.payload) } catch (e: Exception) {}
                }
            } catch (e: Exception) {
            } finally {
                val was = alive; alive = false
                if (was) try { onDead() } catch (e: Exception) {}
            }
        }.apply { isDaemon = true }.start()
        Thread {
            while (alive) {
                try { Thread.sleep(10000) } catch (e: Exception) { break }
                if (!alive) break
                try { synchronized(writeLock) { out.write(UdpGw.keepalive()); out.flush() } }
                catch (e: Exception) { alive = false; break }
            }
        }.apply { isDaemon = true }.start()
    }

    fun send(conid: Int, addr: ByteArray, port: Int, payload: ByteArray, rebind: Boolean = false) {
        val frame = UdpGw.encode(conid, addr, port, payload, rebind)
        synchronized(writeLock) { out.write(frame); out.flush() }
    }

    fun close() {
        alive = false
        try { inp.close() } catch (e: Exception) {}
        try { out.close() } catch (e: Exception) {}
    }
}

/**
 * SOCKS5 UDP ASSOCIATE relay on top of a lazily-opened [UdpGwClient]:
 * Xray's SOCKS outbound sends UDP here; each (client, destination) pair gets a
 * udpgw conid, replies come back wrapped in SOCKS UDP headers. Domain-name
 * destinations are dropped (Xray's TUN gives IPs; resolving a name outside the
 * tunnel would leak it) — IP destinations, which is what games use, work.
 */
class UdpRelay(private val openClient: () -> UdpGwClient?) {
    private val nextConid = AtomicInteger(1)
    private val conids = ConcurrentHashMap<String, Int>()          // client|dest -> conid
    private val clients = ConcurrentHashMap<Int, Pair<DatagramSocket, java.net.InetSocketAddress>>()
    @Volatile private var client: UdpGwClient? = null
    @Volatile private var stopped = false
    private val sockets = ConcurrentHashMap.newKeySet<DatagramSocket>()

    @Synchronized
    private fun gw(): UdpGwClient? {
        client?.let { if (it.alive) return it }
        client = null
        val c = try { openClient() } catch (e: Exception) { null } ?: return null
        client = c
        return c
    }

    /** The next connection number that is not in use. */
    private fun freeConid(): Int {
        var id = 1
        for (t in 0 until 0xFFFE) {
            id = nextConid.getAndUpdate { if (it >= 0xFFFE) 1 else it + 1 }
            if (!clients.containsKey(id)) break
        }
        return id
    }
    internal fun flows() = conids.size

    /** Probe: open udpgw and prove a UDP datagram round-trips (DNS query). */
    fun probe(dnsIp: String, timeoutMs: Long = 4000): Boolean {
        val c = gw() ?: return false
        val latch = java.util.concurrent.CountDownLatch(1)
        probeWaiter = { payload -> if (UdpGw.isDnsReply(payload)) latch.countDown() }
        return try {
            val addr = InetAddress.getByName(dnsIp).address
            c.send(UdpGw.PROBE_CONID, addr, 53, UdpGw.dnsProbeQuery(), rebind = true)
            latch.await(timeoutMs, java.util.concurrent.TimeUnit.MILLISECONDS)
        } catch (e: Exception) { false } finally { probeWaiter = null }
    }

    @Volatile private var probeWaiter: ((ByteArray) -> Unit)? = null

    /** Called by the owner's UdpGwClient packet handler. */
    fun onGwPacket(conid: Int, src: ByteArray, srcPort: Int, payload: ByteArray) {
        if (conid == UdpGw.PROBE_CONID) { probeWaiter?.invoke(payload); return }
        val (sock, clientAddr) = clients[conid] ?: return
        val hdr = socksUdpHeader(src, srcPort) ?: return
        try { sock.send(DatagramPacket(hdr + payload, hdr.size + payload.size, clientAddr)) }
        catch (e: Exception) {}
    }

    /**
     * Serve one UDP ASSOCIATE: bind a local UDP socket, return its port for the
     * SOCKS reply, and relay until [stop] or the control connection closes
     * (caller closes the returned socket then).
     */
    fun associate(): Pair<DatagramSocket, Int>? {
        val c = gw() ?: return null
        val sock = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
        sockets.add(sock)
        Thread {
            val buf = ByteArray(65536)
            while (!stopped && !sock.isClosed) {
                val pkt = DatagramPacket(buf, buf.size)
                try { sock.receive(pkt) } catch (e: Exception) { break }
                val parsed = parseSocksUdp(pkt.data, pkt.length) ?: continue
                val (dest, destPort, payload) = parsed
                val clientAddr = java.net.InetSocketAddress(pkt.address, pkt.port)
                val key = clientAddr.toString() + "|" + dest.joinToString(".") { (it.toInt() and 255).toString() } + ":" + destPort
                var isNew = false
                val conid = conids.computeIfAbsent(key) {
                    isNew = true
                    freeConid()
                }
                clients[conid] = sock to clientAddr
                try { (client?.takeIf { it.alive } ?: gw())?.send(conid, dest, destPort, payload, rebind = isNew) }
                catch (e: Exception) { client = null }
            }
            sockets.remove(sock)
            // Forget this flow's numbers. They were kept forever: memory grew, and after 65,000
            // flows an old number was used again and packets went to the wrong app.
            val gone = clients.filterValues { it.first === sock }.keys
            gone.forEach { clients.remove(it) }
            conids.values.removeAll(gone)
        }.apply { isDaemon = true }.start()
        return sock to sock.localPort
    }

    fun stop() {
        stopped = true
        sockets.toList().forEach { try { it.close() } catch (e: Exception) {} }
        sockets.clear()
        client?.close(); client = null
    }

    companion object {
        /** SOCKS UDP header + parse helpers (pure, unit-tested). */
        fun socksUdpHeader(addr: ByteArray, port: Int): ByteArray? {
            if (addr.size != 4 && addr.size != 16) return null
            val out = ByteArray(4 + addr.size + 2)
            out[3] = if (addr.size == 4) 1 else 4
            addr.copyInto(out, 4)
            out[4 + addr.size] = ((port shr 8) and 0xFF).toByte()
            out[5 + addr.size] = (port and 0xFF).toByte()
            return out
        }

        /** (dest IP bytes, dest port, payload) or null for fragmented/domain/garbage. */
        fun parseSocksUdp(data: ByteArray, len: Int): Triple<ByteArray, Int, ByteArray>? {
            if (len < 4 || data[2].toInt() != 0) return null   // FRAG must be 0
            val alen = when (data[3].toInt()) { 1 -> 4; 4 -> 16; else -> return null }
            if (len < 4 + alen + 2) return null
            val addr = data.copyOfRange(4, 4 + alen)
            val port = ((data[4 + alen].toInt() and 0xFF) shl 8) or (data[5 + alen].toInt() and 0xFF)
            return Triple(addr, port, data.copyOfRange(6 + alen, len))
        }
    }
}

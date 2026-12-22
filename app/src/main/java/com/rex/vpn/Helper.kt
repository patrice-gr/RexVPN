package com.rex.vpn

/**
 * A local helper that some config types need before Xray can send traffic: it opens a SOCKS port on 127.0.0.1
 * (SSH over a DNS tunnel, UDP Custom). Xray then sends everything to that port. VLESS, VMess, Trojan, Shadowsocks,
 * Hysteria2 and WireGuard need none: Xray talks to the server itself.
 */
interface Helper {
    val port: Int
    val ports: List<Int> get() = listOf(port)
    val alive: Boolean
    fun start()
    fun stop()
    /** Real UDP-support probe (udpgw round-trip) returning the INFO log line, or null
     *  when this helper has no UDP path to probe (caller logs the static line). */
    fun probeUdp(): String? = null

    companion object {
        fun needs(n: Node) = n.type == "udp" || n.type == "ssh" || n.type in Node.TUNNELS || (n.type == "socks" && n.sec != "tls")
        fun of(c: android.content.Context, n: Node, quiet: Boolean = false): Helper? = when (n.type) {
            "udp" -> UdpCustom(c, n, quiet)
            "socks" -> SocksHelper(c, n, quiet)
            "ssh" -> SshHelper(c, n, quiet)
            "slip" -> DnsSsh(c, n, quiet = quiet)          // Slipstream uses all resolvers itself (multipath)
            "dnstt", "vay", "v2dns" -> if (n.par > 1 && !quiet) Multi(c, n) else DnsSsh(c, n, quiet = quiet)
            else -> null
        }
    }
}

/** Parallel DNS tunnels: N engines (resolvers taken in turn), Xray spreads the connections over their ports. */
class Multi(private val c: android.content.Context, private val n: Node) : Helper {
    private val list = mutableListOf<DnsSsh>()
    private val all = java.util.Collections.synchronizedList(mutableListOf<DnsSsh>())   // every engine started, so stop() can end them even mid-start
    override val port: Int get() = list.firstOrNull()?.port ?: 0
    override val ports: List<Int> get() = list.map { it.port }
    override val alive: Boolean get() = list.isNotEmpty() && list.all { it.alive }

    override fun start() {
        val rs = n.resList
        val errors = java.util.Collections.synchronizedList(mutableListOf<String>())
        val ts = (0 until n.par.coerceIn(1, 4)).map { i ->
            val h = DnsSsh(c, n, rs[i % rs.size], tag = " #" + (i + 1)).also { all.add(it) }
            Thread { try { h.start() } catch (e: Exception) {
                errors.add(e.message ?: "failed")
                Core.log("Tunnel #" + (i + 1) + ": " + (e.message ?: "failed"))
            } } to h
        }
        ts.forEach { it.first.start() }
        ts.forEach { it.first.join(70000) }
        list.clear(); list.addAll(ts.map { it.second }.filter { it.alive })
        if (list.isEmpty()) { stop()
            throw Exception(errors.firstOrNull { AuthFail.isAuth(it) } ?: "No tunnel started") }
        if (list.size < ts.size) Core.log("Using " + list.size + " of " + ts.size + " tunnels")
        ts.map { it.second }.filter { !it.alive }.forEach { it.stop() }
    }

    override fun stop() { all.toList().forEach { try { it.stop() } catch (e: Exception) { } }; all.clear(); list.clear() }
}

/**
 * Plain SOCKS5 config via a local helper (instead of Xray dialling the SOCKS server
 * itself) so UDP can go through badvpn-udpgw on the server — NetMod's "UDPGW port,
 * applies to protocol SOCKS and SSH". TCP CONNECTs are forwarded through the remote
 * SOCKS5 server (with its login when set); UDP ASSOCIATE relays via udpgw at
 * 127.0.0.1:<Settings UDPGW port> reached through that same SOCKS5 server.
 * SOCKS-over-TLS configs keep the Xray path (no helper).
 */
class SocksHelper(private val c: android.content.Context, private val n: Node,
                  private val quiet: Boolean = false) : Helper {
    private var socks: SshSocks? = null
    @Volatile private var running = false
    override var port = 0
        private set
    override val alive: Boolean get() = running

    private fun openTcp(host: String, destPort: Int): TcpConn =
        dial(n.addr, n.port, n.id.substringBefore(':'), n.id.substringAfter(':', ""), host, destPort)

    private val relay: UdpRelay by lazy {
        lateinit var r: UdpRelay
        r = UdpRelay {
            val conn = openTcp("127.0.0.1", Core.udpgwPort(c))
            UdpGwClient(conn.inp, conn.out,
                { conid, src, srcPort, payload -> r.onGwPacket(conid, src, srcPort, payload) },
                { conn.close() }).also { it.start() }
        }
        r
    }

    override fun probeUdp(): String? {
        val port = Core.udpgwPort(c)
        val dns = Core.dns(c).firstOrNull() ?: "1.1.1.1"
        return if (relay.probe(dns))
            "INFO: server support UDP (UDPGW port $port), suitable for connections such as game, voice/video call, etc"
        else
            "INFO: UDP not supported: udpgw unreachable on port $port (server needs badvpn-udpgw on 127.0.0.1:$port, or change Settings → UDPGW port); TCP works, games/voice UDP will not pass"
    }

    override fun start() {
        if (!quiet) Core.log("SOCKS5 · " + (if (n.locked) "•••" else n.addr + ":" + n.port))
        // Wrong SOCKS login must show at connect time, not as a silent dead
        // tunnel later: run the login handshake once now (auth only, the
        // CONNECT target reply does not matter here).
        if (n.id.substringBefore(':').isNotEmpty()) {
            try { openTcp(n.addr, n.port).close() }
            catch (e: Exception) { if (AuthFail.isAuth(e.message)) throw e }
        }
        val ss = SshSocks({ null }, openTcp = { h, p -> openTcp(h, p) }, relay = relay)
        ss.start()
        socks = ss
        port = ss.port
        running = true
    }

    override fun stop() {
        running = false
        try { socks?.stop() } catch (e: Exception) {}
        socks = null
    }

    companion object {
        /** One TCP stream to host:port through the SOCKS5 server at [addr]:[port]. Unit-tested. */
        internal fun dial(addr: String, port: Int, user: String, pw: String, host: String, destPort: Int): TcpConn {
            val s = java.net.Socket()
            try {
                s.tcpNoDelay = true
                s.soTimeout = 15000   // for the handshake only, see the end
                s.connect(java.net.InetSocketAddress(addr, port), 15000)
                val i = s.getInputStream(); val o = s.getOutputStream()
                if (user.isNotEmpty()) {
                    o.write(byteArrayOf(5, 2, 0, 2)); o.flush()
                    val v = i.read(); val m = i.read()
                    if (v != 5) throw Exception("SOCKS5 server did not answer")
                    if (m == 2) {
                        val u = user.toByteArray(Charsets.UTF_8); val p = pw.toByteArray(Charsets.UTF_8)
                        o.write(byteArrayOf(1, u.size.toByte()) + u + byteArrayOf(p.size.toByte()) + p); o.flush()
                        if (i.read() != 1 || i.read() != 0) throw Exception(AuthFail.message("SOCKS5"))
                    } else if (m != 0) throw Exception(AuthFail.message("SOCKS5"))
                } else {
                    o.write(byteArrayOf(5, 1, 0)); o.flush()
                    if (i.read() != 5 || i.read() != 0) throw Exception("SOCKS5 server did not answer")
                }
                // A name goes to the server as it is. It is never looked up on the phone: that question
                // would leave the phone outside the VPN.
                val ip = if (Core.isIp(host)) java.net.InetAddress.getByName(host).address else null
                val dst = if (ip != null) byteArrayOf(if (ip.size == 4) 1 else 4) + ip
                    else host.toByteArray(Charsets.UTF_8).let { h -> if (h.size > 255) throw Exception("name too long"); byteArrayOf(3, h.size.toByte()) + h }
                o.write(byteArrayOf(5, 1, 0) + dst + byteArrayOf((destPort shr 8).toByte(), destPort.toByte())); o.flush()
                val ver = i.read(); val rep = i.read(); i.read()
                if (ver != 5 || rep != 0) throw Exception("SOCKS5 connect failed (reply $rep)")
                when (i.read()) {
                    1 -> repeat(4) { i.read() }
                    3 -> { val len = i.read(); repeat(len) { i.read() } }
                    4 -> repeat(16) { i.read() }
                    else -> throw Exception("SOCKS5 bad reply")
                }
                i.read(); i.read()
                // Connected: no time limit any more. With it, every connection that was quiet for 15 s
                // (chats, notifications, a paused video, the UDP relay) was cut.
                s.soTimeout = 0
                // The app finished sending: tell the server only that, the answer is still coming.
                val half = object : java.io.FilterOutputStream(o) {
                    override fun write(b: ByteArray, off: Int, len: Int) = o.write(b, off, len)
                    override fun close() { try { o.flush(); s.shutdownOutput() } catch (e: Exception) { } }
                }
                return TcpConn(i, half) { try { s.close() } catch (e: Exception) { } }
            } catch (e: Throwable) { try { s.close() } catch (x: Exception) { }; throw e }
        }
    }
}

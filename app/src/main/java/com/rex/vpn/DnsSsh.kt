package com.rex.vpn

import android.content.Context
import com.jcraft.jsch.JSch
import com.jcraft.jsch.Session
import java.io.File
import java.net.InetAddress

/**
 * SSH over a DNS tunnel: the tunnel client (dnstt, VayDNS or Slipstream, run as a small program) gives a local TCP port
 * that reaches the server's SSH; we log in over it and give Xray a local SOCKS5 port (TCP; DNS goes over TCP).
 */
class DnsSsh(private val c: Context, private val n: Node, private val resOne: String? = null, private val quiet: Boolean = false, private val tag: String = "") : Helper {
    private val nm = Node.TUNNELS[n.type] ?: n.type
    private val ssh = n.type != "v2dns"   // V2Ray + DNS: Xray talks VLESS straight into the tunnel
    private var proc: Process? = null
    private var session: Session? = null
    private var socks: SshSocks? = null
    @Volatile private var running = false
    @Volatile private var dead = false   // stop() was called: a start still in progress must not leave anything running
    override var port = 0
        private set
    override val alive: Boolean get() = running && proc?.isAlive == true && (!ssh || session?.isConnected == true)

    /** How the queries reach the resolver: -udp host:53, -dot host:853 or -doh https://… */
    private var mode = n.dnsMode
    private fun transport(res: String, raw: String): List<String> = when (mode) {
        // DoT/DoH keep the resolver HOSTNAME (not the resolved IP) so SNI/certificate
        // verification sees the name the certificate was issued for.
        "dot" -> listOf("-dot", hostPort(raw.removePrefix("https://").substringBefore('/'), 853))
        "doh" -> listOf("-doh", if (raw.startsWith("https://")) raw else "https://" + raw.substringBeforeLast(':').trim('[', ']') + "/dns-query")
        else -> listOf("-udp", res)
    }

    /** host[:port] with [def] filled in when missing or the plain-DNS port 53. */
    private fun hostPort(h: String, def: Int): String {
        val p = h.substringAfterLast(':', "").toIntOrNull()
        return if (p == null || p == 53) h.substringBeforeLast(':').ifEmpty { h } + ":" + def else h
    }

    /** host[:port] or https://host/… → ip:port (looked up once, so the engine does not need DNS itself). */
    private fun resolve(r: String): String {
        val r0 = if (r.startsWith("https://")) r.removePrefix("https://").substringBefore('/') else r
        val rh = (if (r0.contains(':') && !r0.startsWith("[") && r0.count { it == ':' } == 1) r0.substringBeforeLast(':') else r0.substringBeforeLast("]:", r0)).trim('[', ']')
        val rp = (if (r0.contains("]:") || (r0.count { it == ':' } == 1)) r0.substringAfterLast(':', "") else "").toIntOrNull() ?: if (n.type == "slip") 53 else if (n.dnsMode == "dot") 853 else if (n.dnsMode == "doh") 443 else 53   // slipstream resolver is plain UDP DNS
        val rip = InetAddress.getByName(rh).hostAddress ?: rh
        return (if (rip.contains(':')) "[$rip]" else rip) + ":" + rp
    }

    /** VayDNS tuning for slow, far resolvers: longer per-query wait, more workers, bigger queues (fewer drops = faster). */
    private val vayTune = listOf("-udp-timeout", "1500ms", "-udp-workers", "200", "-queue-size", "1024")

    private fun cmd(bin: String, res: List<String>, raw: String, local: Int): List<String> = when {
        n.type == "slip" -> listOf(bin, "--tcp-listen-port", local.toString(), "--tcp-listen-host", "127.0.0.1") +
            res.flatMap { listOf(if (n.authMode) "--authoritative" else "--resolver", it) } +
            listOf("--domain", n.ns, "--keep-alive-interval", n.keep.coerceIn(100, 65000).toString(), "--congestion-control", n.cc.ifEmpty { "bbr" }) +
            (if (n.gso) listOf("--gso") else listOf())
        n.type == "vay" || n.fast -> listOf(bin) + transport(res[0], raw) + listOf("-pubkey", n.pbk, "-domain", n.ns, "-listen", "127.0.0.1:$local", "-log-level", "warning") +
            (if (n.type == "vay") listOf("-record-type", n.rtype) else listOf("-dnstt-compat")) +
            (if (n.qlen > 0 || n.type == "vay") listOf("-max-qname-len", (if (n.qlen > 0) n.qlen else Node.DEFAULT_QLEN).toString()) else listOf()) +
            (if (n.rps > 0) listOf("-rps", n.rps.toString()) else listOf()) + (if (mode == "udp") vayTune else listOf())
        else -> listOf(bin) + transport(res[0], raw) + (if (mode != "udp") listOf("-utls", "Chrome") else listOf()) + listOf("-pubkey", n.pbk, n.ns, "127.0.0.1:$local")
    }

    /** Engine lines that say nothing useful. The certificate one: SSH runs inside this tunnel with its
     *  own encryption and a pinned host key, so the outer certificate does not have to be checked. */
    private fun noise(s: String) = s.contains("debug", true) || s.contains("certificate pinning is disabled", true) || s.contains("initial_max_streams", true)

    private fun say(t: String) { if (!quiet) Core.log(t) }




    override fun start() {
        val lib = when { n.type == "slip" -> "libslipstream.so"; n.type == "vay" || n.fast -> "libvaydns.so"; else -> "libdnstt.so" }
        val bin = File(c.applicationInfo.nativeLibraryDir, lib)
        if (!bin.exists()) throw Exception(nm + " engine is missing in this build")
        if (n.type != "slip" && n.pbk.isEmpty()) throw Exception("The public key is missing")
        val raws = if (n.type == "slip") n.resList else listOf(resOne ?: n.resList[0])
        val res = raws.map { resolve(it) }
        mode = n.dnsMode   // exactly as set in the config (UDP 53 unless DoT / DoH was chosen)
        val local = UdpCustom.freePort()
        say(nm + tag + " · " + n.ns + " via " + res.joinToString(", ") + if (n.fast && n.type != "vay") " (fast engine)" else "")
        val pb = ProcessBuilder(cmd(bin.absolutePath, res, raws[0], local)).redirectErrorStream(true)
        pb.environment()["SSL_CERT_DIR"] = "/system/etc/security/cacerts"   // DoH / DoT: trust the same certificates as the phone
        val p = Procs.add(pb.start())
        proc = p
        if (dead) { Procs.stop(p); throw Exception("stopped") }
        Thread { try { p.inputStream.bufferedReader().forEachLine { l -> val s = Core.plain(l).trim(); if (s.isNotEmpty() && !noise(s)) say(nm + tag + ": " + s.take(160)) } } catch (e: Exception) { } }.start()
        val t0 = System.currentTimeMillis()
        while (!UdpCustom.open(local)) {
            if (!p.isAlive) { stop(); throw Exception(nm + " stopped") }
            if (System.currentTimeMillis() - t0 > 10000) { stop(); throw Exception(nm + " did not start") }
            Thread.sleep(200)
        }
        if (!ssh) {   // V2Ray + DNS: Xray connects VLESS to this port itself
            port = local
            running = true
            say("$nm$tag tunnel ready")
            return
        }
        startSsh(local)
    }

    private fun startSsh(local: Int) {
        if (dead) throw Exception("stopped")
        val user = n.id.substringBefore(':'); val pw = n.id.substringAfter(':', "")
        if (user.isEmpty() || pw.isEmpty()) { stop(); throw Exception("SSH username:password is missing") }
        val jsch = JSch()
        jsch.hostKeyRepository = PinningHostKeyRepository(c, n.ns + ":" + user, n.hostKey, quiet)
        val ses = jsch.getSession(user, "127.0.0.1", local)
        ses.setPassword(pw)
        ses.userInfo = PasswordUserInfo(pw)
        ses.setConfig("StrictHostKeyChecking", "yes")
        ses.setConfig("PreferredAuthentications", "password,keyboard-interactive")
        ses.setConfig("compression.s2c", "none")
        ses.setConfig("compression.c2s", "none")
        // fast ciphers first (AES-GCM uses the phone's AES hardware)
        val ciph = "aes128-gcm@openssh.com,aes256-gcm@openssh.com,aes128-ctr,chacha20-poly1305@openssh.com,aes256-ctr"
        ses.setConfig("cipher.s2c", ciph); ses.setConfig("cipher.c2s", ciph)
        ses.setServerAliveInterval(30000)   // battery: fewer radio wake-ups, still well inside NAT timeouts
        ses.setServerAliveCountMax(3)
        session = ses   // before connect, so stop() can interrupt a login still in progress
        try { ses.connect(45000) } catch (e: Exception) { session = null; stop()
            throw Exception(AuthFail.clearOrNull("SSH over " + nm, e.message) ?: ("SSH login over " + nm + ": " + (e.message ?: "failed"))) }
        if (dead) { ses.disconnect(); throw Exception("stopped") }
        say("SSH login OK$tag · $user (" + nm + ")")
        val ss = SshSocks({ session })
        ss.start()
        socks = ss
        port = ss.port
        running = true
    }

    override fun stop() {
        dead = true
        running = false
        try { socks?.stop() } catch (e: Exception) { }
        try { session?.disconnect() } catch (e: Exception) { }
        val p = proc; proc = null
        Procs.stop(p)
    }

}

package com.rex.vpn

import android.content.Context
import org.json.JSONObject
import java.io.File
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket

/**
 * UDP Custom: the Hysteria v1 client (libhy1.so, built from apernet/hysteria v1.3.5 with HTTP Custom's login format)
 * runs as a small program and gives a SOCKS5 port (TCP + UDP) on 127.0.0.1. It is not in the VPN (this app is left out).
 */
class UdpCustom(private val c: Context, private val n: Node, private val quiet: Boolean = false) : Helper {
    private var proc: Process? = null
    @Volatile private var dead = false
    private var cfgFile: File? = null
    override var port = 0
        private set
    override val alive: Boolean get() = proc?.isAlive == true

    override fun start() {
        val bin = File(c.applicationInfo.nativeLibraryDir, "libhy1.so")
        if (!bin.exists()) throw Exception("UDP Custom engine is missing in this build")
        // Go here can not read the phone's DNS: give it the server's IP.
        val ip = InetAddress.getByName(n.addr).hostAddress ?: throw Exception("Could not find " + n.addr)
        port = freePort()
        val up = Store.str(c, "udp_up", "50").toIntOrNull() ?: 50
        val down = Store.str(c, "udp_down", "10").toIntOrNull() ?: 10
        val cfg = configJson(n, ip, port, up, down, Store.flag(c, "udp_pmtu", false))
        // own file per engine: with one shared file, "Ping all" over several UDP Custom configs mixed them up
        val f = File(c.filesDir, "hy1-$port.json").also { cfgFile = it }
        c.filesDir.listFiles()?.forEach { if (it.name.startsWith("hy1") && it.name.endsWith(".json") && System.currentTimeMillis() - it.lastModified() > 120_000) it.delete() }
        f.writeText(cfg.toString())
        val pb = ProcessBuilder(bin.absolutePath, "-c", f.absolutePath, "client").redirectErrorStream(true)
        pb.environment()["HY1_EPRO_AUTH"] = "1"
        val p = Procs.add(pb.start())
        proc = p
        if (dead) { Procs.stop(p); throw Exception("stopped") }
        Thread {
            try { p.inputStream.bufferedReader().forEachLine { l -> line(l) } } catch (e: Exception) { }
        }.start()
        val t0 = System.currentTimeMillis()
        while (System.currentTimeMillis() - t0 < 12000) {
            if (!p.isAlive) { stop(); throw Exception(if (authFailed) AuthFail.message("UDP Custom") else "UDP Custom stopped (wrong user, password or server?)") }
            if (dead) throw Exception("stopped")
            if (open(port) && connected) return
            Thread.sleep(200)
        }
        stop()
        throw Exception(if (authFailed) AuthFail.message("UDP Custom") else "UDP Custom did not connect")
    }

    @Volatile private var connected = false
    @Volatile private var authFailed = false

    /** Hysteria's log: keep the useful lines, mark when it is connected. */
    private fun line(l: String) {
        val s = l.replace(Regex("\\u001B\\[[0-9;]*m"), "").trim()
        if (s.isEmpty()) return
        if (s.contains("Connected", true) && !s.contains("Disconnected", true)) connected = true
        val msg = Regex("msg=\"?([^\"]+)\"?").find(s)?.groupValues?.get(1) ?: s
        if (AuthFail.isAuth(s)) { authFailed = true; if (!quiet) Core.log(AuthFail.message("UDP Custom")) }
        else if (s.contains("Failed", true) || s.contains("error", true) || s.contains("Connected", true)) if (!quiet) Core.log("UDP Custom: " + msg.take(160))
    }

    override fun stop() {
        dead = true
        val p = proc; proc = null
        Procs.stop(p)
        try { cfgFile?.delete() } catch (e: Exception) { }   // holds the login: do not leave it behind
    }

    companion object {
        /** The Hysteria v1 client config. Speeds are clamped: 0 or negative makes the engine refuse to start. */
        fun configJson(n: Node, ip: String, port: Int, up: Int, down: Int, pmtu: Boolean): JSONObject = JSONObject()
            .put("server", (if (ip.contains(':')) "[$ip]" else ip) + ":" + n.port)
            .put("protocol", "udp")
            .put("obfs", "2023@ePro.Dev.Team")
            .put("auth_str", n.id)
            .put("alpn", "h3")
            .put("server_name", n.addr)
            .put("insecure", true)
            .put("up_mbps", up.coerceIn(1, 10000)).put("down_mbps", down.coerceIn(1, 10000))
            .put("disable_mtu_discovery", pmtu)
            .put("retry", 3).put("retry_interval", 2)
            .put("socks5", JSONObject().put("listen", "127.0.0.1:$port").put("timeout", 300))

        fun freePort(): Int = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { it.localPort }
        fun open(p: Int): Boolean = try { Socket().use { it.connect(InetSocketAddress("127.0.0.1", p), 300) }; true } catch (e: Exception) { false }
    }
}

package com.rex.vpn

import android.content.Context
import android.os.Handler
import android.os.Looper
import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** VPN state, the log, and the Xray config builder. One process, so the screens read this directly. */
object Core {
    const val OFF = 0
    const val CONNECTING = 1
    const val ON = 2
    /** Kill switch holding traffic: VPN dropped, TUN stays up blackholing until reconnect/manual stop. */
    const val BLOCKED = 3

    @Volatile var state = OFF
    @Volatile var since = 0L
    var name = ""
    val logs = ArrayList<String>()
    private val listeners = ArrayList<() -> Unit>()
    val main: Handler by lazy { Handler(Looper.getMainLooper()) }   // lazy: pure helpers stay JVM-unit-testable
    /** Thread-safe clock for log lines (SimpleDateFormat shared by many threads garbled times),
     *  in the phone's current time zone at the moment of each line. */
    private object fmt { fun format(d: Date): String = java.time.ZonedDateTime.ofInstant(d.toInstant(), java.time.ZoneId.systemDefault())
        .format(java.time.format.DateTimeFormatter.ofPattern("HH:mm:ss", Locale.US)) }

    fun listen(f: () -> Unit) { listeners.add(f) }
    fun unlisten(f: () -> Unit) { listeners.remove(f) }
    /** Tell the screens. Many calls close together (a burst of log lines) become one: the
     *  main thread used to get a message per line, which made the log and the list stutter. */
    fun changed() {
        if (!changePosted.compareAndSet(false, true)) return
        main.post { changePosted.set(false); listeners.toList().forEach { it() } }
    }
    private val changePosted = java.util.concurrent.atomic.AtomicBoolean(false)
    /** Goes up with every change of the log, so a screen can tell cheaply that nothing is new. */
    @Volatile var logVersion = 0L
        private set
    /** The VPN is moving to another config: the old one is closing, the new one starts right after. */
    @Volatile var switching = false

    /** Hide each word of [mask] in a log line. Long ones anywhere; short ones (2 to 5 letters)
     *  only as a whole word, so a short username never cuts other words apart. Pure, tested. */
    internal fun maskText(s0: String, mask: List<String>): String {
        var s = s0
        for (m in mask) {
            if (m.length >= 6) s = s.replace(m, "•••", true)
            else if (m.length >= 2) s = wordRx.getOrPut(m) {
                Regex("(?<![A-Za-z0-9])" + Regex.escape(m) + "(?![A-Za-z0-9])", RegexOption.IGNORE_CASE) }.replace(s, "•••")
        }
        return s
    }
    private val wordRx = java.util.concurrent.ConcurrentHashMap<String, Regex>()

    /** Never in the log, for any config: the login (username and password, or the key/UUID)
     *  and the TLS SNI name. The server address and everything else stay readable. Pure, tested. */
    internal fun logSecrets(n: Node): List<String> {
        val l = mutableListOf<String>()
        val id = n.id
        if (id.isNotEmpty()) {
            l.add(id)
            if (n.type != "ss" && id.contains(':')) { l.add(id.substringBefore(':')); l.add(id.substringAfter(':')) }
        }
        val tls = n.sec == "tls" || n.sec == "reality" || (n.type == "ssh" && n.sshMode in Node.SSH_TLS_MODES)
        val sni = n.sni.ifEmpty { if (tls) n.host else "" }
        if (sni.isNotEmpty() && !sni.equals(n.addr, true)) l.add(sni)
        return l.filter { it.length >= 2 }.distinct().sortedByDescending { it.length }
    }

    /** Locked config running: these words are hidden in the log; quiet = only short status lines. */
    @Volatile var mask: List<String> = listOf()
    @Volatile var quiet = false
    private val QUIET_OK = listOf("Connected", "Connecting", "Disconnected", "Reconnect", "Connection lost", "Ping", "Locked", "Note", "VPN permission", "No config", "Starting", "[ping]", "Proxy tethering")

    private val ANSI = Regex("\u001B?\\[[0-9;]{1,8}m")
    /** Terminal colour codes ("[33m") that engine programs print: only rubbish in our log. Pure, tested. */
    internal fun plain(s: String): String = if (s.indexOf('\u001B') < 0) s else ANSI.replace(s, "")

    /** The config the VPN runs (or is starting) right now, as saved; "" = none. The chosen one can differ. */
    @Volatile var runningId = ""
    @Volatile var runningLink = ""
    /** A tap on config [id]: is it the one already running (or starting)? Then nothing may restart.
     *  An edited config (other [link]) is not "already running". Pure, unit-tested. */
    internal fun alreadyRunning(state: Int, runId: String, runLink: String, selId: String?, id: String, link: String): Boolean = when {
        state == OFF -> false
        runId.isEmpty() -> selId == id          // a switch is under way: it starts the chosen config
        else -> runId == id && runLink == link
    }

    fun log(s0: String) {
        if (quiet && QUIET_OK.none { s0.startsWith(it) }) return
        var s = plain(s0)
        s = maskText(s, mask)
        synchronized(logs) {
            logs.add("[" + fmt.format(Date()) + "] " + s)
            while (logs.size > 400) logs.removeAt(0)
            logVersion++
        }
        changed()
    }

    /** The last ping measured through the running tunnel: (config id, ms). The config card shows
     *  the same number as the log line "Ping … ms". */
    @Volatile var tunnelPingNews: Pair<String, Int>? = null

    /** Goes up whenever a subscription download saved new configs (screens reload on a change). */
    @Volatile var subsVersion = 0

    /** A connection setting changed while connected: the "Reconnect to apply changes" bar shows until Apply (or disconnect). */
    @Volatile var pendingApply = false
    fun go(s: Int) { state = s; if (s == ON) since = System.currentTimeMillis(); if (s == OFF) pendingApply = false; changed() }

    /** Logs belong to the session: clearing the app from recents while disconnected wipes them,
     *  but a live VPN keeps its log (the service keeps running after the task is swiped away). */
    fun shouldClearLogsOnTaskRemoved(state: Int): Boolean = state == OFF
    fun clearLogs() { synchronized(logs) { logs.clear(); logVersion++ }; changed() }

    /** Session separator appended once when a session ends, so the next connect's
     *  logs start visibly below a line ("ye alag, wo alag"). Stored as a normal log
     *  line, so copy-log keeps it as plain text and the recents-clear rule above
     *  applies to it exactly like every other line. */
    const val DISCONNECT_SEPARATOR = "──────── Disconnected ────────"

    /** Pure append decision (unit-tested): no separator on an empty log, and never
     *  two in a row when disconnect fires repeatedly. Returns true if appended. */
    internal fun addSeparatorTo(list: MutableList<String>, stamp: String): Boolean {
        if (list.isEmpty()) return false
        if (list.last().endsWith(DISCONNECT_SEPARATOR)) return false
        list.add(stamp + DISCONNECT_SEPARATOR)
        while (list.size > 400) list.removeAt(0)
        return true
    }

    /** Append the disconnect separator once. Bypasses quiet/mask on purpose: it is a
     *  short status line, like "Disconnected" itself, and carries no config data. */
    fun logDisconnectSeparator() {
        val added = synchronized(logs) { addSeparatorTo(logs, "[" + fmt.format(Date()) + "] ").also { if (it) logVersion++ } }
        if (added) changed()
    }

    // ---- settings ----
    fun mtu(c: Context) = (Store.str(c, "mtu", "1500").toIntOrNull() ?: 1500).coerceIn(1280, 1500)   // as labelled in Settings
        .let { if (game(c)) minOf(it, 1400) else it }   // game mode: smaller packets

    /** Game mode: low ping first. Mux, Fragment and the QUIC block are skipped, smaller packets (MTU 1400). */
    fun game(c: Context) = Store.flag(c, "game", false)
    private fun mux(c: Context) = Store.flag(c, "mux", false) && !game(c)
    /** Auto-reconnect (default on): retry every 3 s after a failure, restart when the server stops answering. */
    fun auto(c: Context) = Store.flag(c, "autore", true)

    /** Kill switch (Settings, default off): if the VPN drops, traffic stays blocked inside the
     *  TUN instead of leaking direct, until it reconnects or the user disconnects manually.
     *  App-level only — Android Always-on VPN (Settings shortcut) is the system-level version. */
    /** The kill switch was removed (owner's choice): always off. */
    fun killSwitch(@Suppress("UNUSED_PARAMETER") c: Context) = false

    /** Pure kill-switch decision (unit-tested): block only on an unplanned drop with the
     *  toggle on; a manual disconnect always restores the internet at once. */
    internal fun shouldBlock(killOn: Boolean, manualStop: Boolean, revoked: Boolean): Boolean =
        killOn && !manualStop && !revoked

    // Authenticated loopback SOCKS inbound (Xray) used ONLY by this app's leak test,
    // because the app process itself is excluded from its own TUN. Random per-session
    // credentials on 127.0.0.1; cleared when the session ends.
    @Volatile var testProxyPort = 0
    @Volatile var testProxyUser = ""
    @Volatile var testProxyPass = ""
    fun testUrl(c: Context): String {
        val u = Store.str(c, "testurl", "https://www.gstatic.com/generate_204").trim()
        return if (u.startsWith("https://") || u.startsWith("http://")) u else "https://www.gstatic.com/generate_204"
    }

    /** A settings port, or the default when it is not a usable one (0 / 99999 would stop Xray starting at all). */
    internal fun portOr(v: String, d: Int): Int = v.trim().toIntOrNull()?.takeIf { it in 1..65535 } ?: d

    // live traffic of this connection (set by the VPN service every second)
    @Volatile var rxSpeed = 0L
    @Volatile var txSpeed = 0L
    @Volatile var sessRx = 0L
    @Volatile var sessTx = 0L
    /** Session bytes already written to the daily usage history, so the
     *  Usage card can add the not-yet-saved remainder live. */
    @Volatile var histSavedRx = 0L
    @Volatile var histSavedTx = 0L
    @Volatile var livePing = -1
    @Volatile var live = false

    /** This phone's addresses on Wi-Fi / hotspot (what other devices type as the proxy). */
    fun hotspotIps(): List<String> = try {
        java.net.NetworkInterface.getNetworkInterfaces().toList().filter { it.isUp && !it.isLoopback && !it.name.startsWith("tun") && !it.name.startsWith("rmnet") && !it.name.startsWith("ccmni") && !it.name.startsWith("dummy") }
            .flatMap { i -> i.inetAddresses.toList().filterIsInstance<java.net.Inet4Address>().map { it.hostAddress ?: "" } }.filter { it.isNotEmpty() }.distinct()
    } catch (e: Exception) { listOf() }

    const val DNS1 = "8.8.8.8"
    const val DNS2 = "8.8.4.4"

    /** Only IP literals are usable DNS servers here; a typo must not leave the TUN with no DNS (a leak) or break Xray. */
    internal fun cleanDns(list: List<String>): List<String> {
        val ok = list.map { it.trim() }.filter { isIp(it) }.distinct()
        return ok.ifEmpty { listOf(DNS1, DNS2) }
    }

    internal fun isIp(v: String): Boolean {
        if (v.contains(':')) return isIp6(v)
        val parts = v.split('.')
        return parts.size == 4 && parts.all { it.isNotEmpty() && it.length <= 3 && it.all(Char::isDigit) && (it.toIntOrNull() ?: 256) in 0..255 }
    }

    internal fun isIp6(v: String): Boolean {
        if (v.count { it == ':' } < 2 || v.contains(":::")) return false
        val halves = v.split("::")
        if (halves.size > 2) return false
        fun groups(t: String): List<String>? {
            if (t.isEmpty()) return listOf()
            val g = t.split(':')
            // a trailing dotted quad ( ::ffff:1.2.3.4 ) counts as two groups
            if (g.last().contains('.')) {
                if (!isIp(g.last())) return null
                val head = g.dropLast(1)
                return if (head.all { it.length in 1..4 && it.all { ch -> ch.isDigit() || ch.lowercaseChar() in 'a'..'f' } }) head + listOf("0", "0") else null
            }
            return if (g.all { it.length in 1..4 && it.all { ch -> ch.isDigit() || ch.lowercaseChar() in 'a'..'f' } }) g else null
        }
        val a = groups(halves[0]) ?: return false
        if (halves.size == 1) return a.size == 8
        val b = groups(halves[1]) ?: return false
        return a.size + b.size < 8
    }

    /** badvpn-udpgw port on the server for SSH/SOCKS UDP (Settings, default 7300). */
    fun udpgwPort(c: Context): Int = UdpGw.portOr(Store.str(c, "udpgw", "7300"))

    fun dns(c: Context) = cleanDns(listOf(Store.str(c, "dns1", DNS1), Store.str(c, "dns2", DNS2)))

    // Proxy tethering ports really used this connection (a busy port moves to a free one).
    @Volatile var tetherSocks = 0
    @Volatile var tetherHttp = 0
    /** true = this connection runs without the tethering inbounds (their ports could not be opened). */
    @Volatile var tetherSkip = false

    /** Is [p] free on this phone for TCP and UDP? Another VPN or proxy app often keeps 10808 / 10809 open. */
    internal fun portFree(p: Int): Boolean {
        if (p !in 1..65535) return false
        return try {
            java.net.ServerSocket().use { s -> s.reuseAddress = true; s.bind(java.net.InetSocketAddress(p)) }
            java.net.DatagramSocket(null).use { u -> u.reuseAddress = true; u.bind(java.net.InetSocketAddress(p)) }
            true
        } catch (e: Exception) { false }
    }

    /** [want] if it is free, else the next free port after it (never one in [avoid]). */
    internal fun freePort(want: Int, avoid: Set<Int>): Int {
        if (want !in avoid && portFree(want)) return want
        for (p in (want + 1)..minOf(want + 400, 65535)) if (p !in avoid && portFree(p)) return p
        return try { java.net.ServerSocket(0).use { it.localPort } } catch (e: Exception) { want }
    }

    /** Pick the tethering ports for this connection and remember them for the log and Settings. */
    fun tetherPorts(c: Context): Pair<Int, Int> {
        val ws = portOr(Store.str(c, "socks", "10808"), 10808)
        var wh = portOr(Store.str(c, "http", "10809"), 10809)
        if (wh == ws) wh = if (ws < 65535) ws + 1 else ws - 1
        val s = freePort(ws, setOf())
        val h = freePort(wh, setOf(s))
        if (s != ws) log("Note: port $ws is used by another app (another VPN or proxy?) — tethering SOCKS uses $s")
        if (h != wh) log("Note: port $wh is used by another app (another VPN or proxy?) — tethering HTTP uses $h")
        tetherSocks = s; tetherHttp = h
        return Pair(s, h)
    }

    /** Proxy-tethering SOCKS5 settings (pure, unit-tested): no password (Ali: proxy password removed). */
    internal fun tetherSocksSettings(): JSONObject = JSONObject().put("auth", "noauth").put("udp", true).put("userLevel", 8)

    /** Proxy-tethering HTTP settings (pure, unit-tested): no login. */
    internal fun tetherHttpSettings(): JSONObject = JSONObject().put("userLevel", 8)

    /**
     * Inbound sniffing (pure, unit-tested). routeOnly=false on purpose: the
     * sniffed domain replaces the destination, so the server resolves the
     * name itself (like NekoBox/v2rayNG). With routeOnly=true the phone's
     * resolved IP is sent instead — for CDN sites that IP can be an IPv6
     * address the server cannot egress, or an anycast address that does not
     * serve the SNI, and the site closes the connection
     * (ERR_CONNECTION_CLOSED) while the same config works in other apps.
     * Routing still sees the domain, and IPIfNonMatch keeps IP/LAN rules
     * working by resolving the sniffed name when no domain rule matched.
     */
    internal fun sniffing(enabled: Boolean): JSONObject =
        JSONObject().put("enabled", enabled)
            .put("destOverride", JSONArray(listOf("http", "tls", "quic")))
            .put("routeOnly", false)

    /** Fast local refusal for IPv6 destinations while IPv6 is off (pure, unit-tested). */
    internal fun ipv6BlockRule(): JSONObject =
        JSONObject().put("type", "field").put("ip", JSONArray(listOf("::/0"))).put("outboundTag", "block")

    /** This config can carry TCP only, so DNS must go over TCP (pure, unit-tested). */
    internal fun tcpOnly(type: String, localPort: Int): Boolean =
        type == "http" || (localPort > 0 && type in setOf("dnstt", "vay", "slip", "ssh", "socks"))

    /** Full Xray config. tun = with the TUN inbound (VPN), else outbounds only (ping test). */
    fun config(c: Context, n: Node, tun: Boolean, localPort: Int = 0, more: List<Int> = listOf()): String {
        val frag = Store.flag(c, "frag", false) && !game(c)
        val o = JSONObject()
        o.put("log", JSONObject().put("loglevel", Store.str(c, "loglevel", "warning")))
        o.put("stats", JSONObject())
        o.put("policy", JSONObject()
            .put("levels", JSONObject().put("8", JSONObject().put("handshake", 4).put("connIdle", 300).put("uplinkOnly", 1).put("downlinkOnly", 1)))
            .put("system", JSONObject().put("statsOutboundUplink", true).put("statsOutboundDownlink", true)))
        val sniff = sniffing(Store.flag(c, "sniff", true))
        val ins = JSONArray()
        if (tun) {
            ins.put(JSONObject().put("tag", "tun").put("protocol", "tun")
                .put("settings", JSONObject().put("name", "xray0").put("MTU", mtu(c)).put("userLevel", 8)).put("sniffing", sniff))
            val share = Store.flag(c, "share", false) && !tetherSkip
            // The local SOCKS / HTTP ports are opened only for proxy tethering. Otherwise any app on the phone could
            // find them (VPN detection) or use them to get around the per-app choice.
            // No tethering login (removed at the owner's request): devices on the hotspot just use the proxy.
            val tp = if (share) tetherPorts(c) else Pair(0, 0)   // busy port (another VPN app) = next free one
            val socksPort = tp.first
            val httpPort = tp.second
            if (share) ins.put(JSONObject().put("tag", "socks").put("listen", "0.0.0.0")
                .put("port", socksPort).put("protocol", "socks")
                .put("settings", tetherSocksSettings()).put("sniffing", sniff))
            // HTTP proxy too (phones and TVs on the hotspot often only have an HTTP proxy setting)
            if (share) ins.put(JSONObject().put("tag", "http").put("listen", "0.0.0.0")
                .put("port", httpPort).put("protocol", "http")
                .put("settings", tetherHttpSettings()).put("sniffing", sniff))
            // Leak test from this app (excluded from its own TUN) go through this
            // authenticated loopback SOCKS inbound, forced via the proxy outbound below.
            if (testProxyPort > 0) ins.put(JSONObject().put("tag", "rex-test").put("listen", "127.0.0.1")
                .put("port", testProxyPort).put("protocol", "socks")
                .put("settings", JSONObject().put("auth", "password")
                    .put("accounts", JSONArray().put(JSONObject().put("user", testProxyUser).put("pass", testProxyPass)))
                    .put("udp", true).put("userLevel", 8)).put("sniffing", sniff))
        }
        o.put("inbounds", ins)
        val outs = JSONArray()
        // DNS over TCP; other UDP via udpgw relay. An HTTP proxy carries TCP only too: a UDP lookup
        // sent into it is refused, so no website name ever opened ("connected, no internet").
        val tcpOnly = tcpOnly(n.type, localPort)
        val rules = JSONArray()
        val plain = n.plain && localPort == 0
        // VLESS / Trojan without TLS (your own server, e.g. port 80 / CDN): Xray 26 only allows them to a local address.
        // So the config points at 127.0.0.1, and its connection is dialed through "fwd-out", which redirects it to the
        // real server. No extra port, and it works for the ping test too.
        val pob = (if (plain) n.viaLocal(80) else n).outbound(mux(c), frag && !plain && localPort == 0 && n.type !in setOf("hy2", "wg"), localPort)
        if (plain) {
            val st = pob.optJSONObject("streamSettings") ?: JSONObject().also { pob.put("streamSettings", it) }
            st.put("sockopt", (st.optJSONObject("sockopt") ?: JSONObject()).put("dialerProxy", "fwd-out"))
        }
        if (localPort == 0 && n.type !in setOf("hy2", "wg")) {
            val st = pob.optJSONObject("streamSettings") ?: JSONObject().also { pob.put("streamSettings", it) }
            // battery: a keep-alive probe wakes the radio; 60 s / 30 s still keeps mobile NAT open
            st.put("sockopt", (st.optJSONObject("sockopt") ?: JSONObject()).put("tcpKeepAliveIdle", 60).put("tcpKeepAliveInterval", 30))
        }
        outs.put(pob)
        // parallel DNS tunnels: one outbound per local port, Xray spreads the connections over them
        more.forEachIndexed { i, mp -> outs.put(n.outbound(mux(c), false, mp).put("tag", "proxy-" + (i + 2))) }
        if (plain) outs.put(JSONObject().put("tag", "fwd-out").put("protocol", "freedom")
            .put("settings", JSONObject().put("redirect", (if (n.addr.contains(':')) "[" + n.addr + "]" else n.addr) + ":" + n.port).put("domainStrategy", "UseIP")))
        if (tcpOnly || tun) outs.put(JSONObject().put("tag", "dns-out").put("protocol", "dns")
            .put("settings", JSONObject().put("nonIPQuery", if (tcpOnly) "reject" else "skip"))
            .also { d -> if (!tcpOnly) d.put("streamSettings", JSONObject().put("sockopt", JSONObject().put("dialerProxy", "proxy"))) })   // other lookups also go through the tunnel
        outs.put(JSONObject().put("tag", "direct").put("protocol", "freedom").put("settings", JSONObject().put("domainStrategy", "UseIP")))
        outs.put(JSONObject().put("tag", "block").put("protocol", "blackhole"))
        if (frag) outs.put(JSONObject().put("tag", "fragment").put("protocol", "freedom")
            .put("settings", JSONObject().put("fragment", JSONObject().put("packets", fragPackets(Store.str(c, "frag_p", "tlshello")))
                .put("length", fragRange(Store.str(c, "frag_l", "50-100"), "50-100")).put("interval", fragRange(Store.str(c, "frag_i", "10-20"), "10-20")))))
        o.put("outbounds", outs)
        val ds = if (tcpOnly) dns(c).map { "tcp://$it" } else dns(c)   // SSH carries TCP only: DNS over TCP
        o.put("dns", JSONObject().put("servers", JSONArray(ds)).put("queryStrategy", if (Store.flag(c, "ipv6", false)) "UseIP" else "UseIPv4"))
        if (tun && testProxyPort > 0) rules.put(JSONObject().put("type", "field")
            .put("inboundTag", JSONArray().put("rex-test")).put("outboundTag", "proxy"))
        if (tcpOnly || tun) rules.put(JSONObject().put("type", "field").put("network", "udp").put("port", "53").put("outboundTag", "dns-out"))
        userRules(c, rules)
        if (Store.flag(c, "quic", false) && !game(c)) rules.put(JSONObject().put("type", "field").put("network", "udp").put("port", "443").put("outboundTag", "block"))
        if (Store.flag(c, "lan", true)) rules.put(JSONObject().put("type", "field").put("outboundTag", "direct")
            .put("ip", JSONArray(listOf("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "fc00::/7", "fe80::/10"))))
        // IPv6 off: refuse IPv6 destinations fast instead of handing them to a
        // server that may have no IPv6 egress. Browsers can learn AAAA records
        // over their own DoH even though our DNS answers IPv4-only; the TUN
        // captures ::/0 (no leak), and without this rule such a connection is
        // accepted locally, sent to the server, then closed mid-TLS-handshake
        // (ERR_CONNECTION_CLOSED, e.g. liteapks.com) with no IPv4 fallback.
        // A fast local refusal lets Happy Eyeballs fall back to IPv4 at once.
        if (!Store.flag(c, "ipv6", false)) rules.put(ipv6BlockRule())
        val rt = JSONObject().put("domainStrategy", Store.str(c, "dstrat", "IPIfNonMatch"))
        if (more.isNotEmpty()) {
            rules.put(JSONObject().put("type", "field").put("network", "tcp,udp").put("balancerTag", "tunnels"))
            rt.put("balancers", JSONArray().put(JSONObject().put("tag", "tunnels").put("selector", JSONArray().put("proxy")).put("strategy", JSONObject().put("type", "roundRobin"))))
        }
        o.put("routing", rt.put("rules", rules))
        return o.toString()
    }

    /** Fragment settings are free text in Settings; a typo must not make the whole Xray config invalid. */
    internal fun fragPackets(v: String): String {
        val t = v.trim().lowercase()
        return if (t in setOf("tlshello", "1-1", "1-2", "1-3") || Regex("""^\d+-\d+$""").matches(t)) t else "tlshello"
    }

    internal fun fragRange(v: String, d: String): String {
        val t = v.trim()
        val m = Regex("""^(\d+)(?:-(\d+))?$""").matchEntire(t) ?: return d
        val a = m.groupValues[1].toIntOrNull() ?: return d
        val b = m.groupValues[2].toIntOrNull() ?: a
        return if (a in 1..10000 && b in a..10000) t else d
    }

    @Volatile private var envReady = false
    @Synchronized fun env(c: Context) {
        if (envReady) return
        try { libv2ray.Libv2ray.initCoreEnv(c.filesDir.absolutePath, ""); envReady = true; log("Xray core " + libv2ray.Libv2ray.checkVersionX()) } catch (e: Throwable) { log("Xray core: " + (e.message ?: "error")) }
    }

    /**
     * Self-signed TLS (allowInsecure in the link): Xray now wants the certificate pin instead,
     * so read it from the server and keep it. allowInsecure means the user already accepted
     * any certificate (other apps just skip the check), so a stale pin is refreshed instead
     * of failing forever after a certificate renewal.
     * SSH is excluded: its TLS runs in Ssh.kt (Skip ON = no check at all), and fetching the
     * pin directly would bypass the proxy and pin the wrong certificate. Hysteria2 is QUIC:
     * a TCP fetch can pin a different service on the same port, so it is excluded too.
     */
    fun pinned(c: Context, p: Profile): Node? {
        val n = p.node ?: return null
        env(c)
        if (n.type == "ssh" || n.type == "hy2") return n
        if (n.sec != "tls" || !n.insecure) return n
        val r = try {
            JSONObject(libv2ray.Libv2ray.fetchTlsCertSha256(JSONObject().put("address", n.addr).put("port", n.port)
                .put("serverName", n.sni.ifEmpty { n.host.ifEmpty { n.addr } }).put("timeoutMs", 8000).toString()))
        } catch (e: Throwable) { JSONObject().put("error", e.message ?: "error") }
        val sha = Node.pinNormalize(r.optString("sha256"))
        if (sha.isEmpty()) { log("Could not read the server certificate: " + r.optString("error")); return n }
        if (sha == Node.pinNormalize(n.pcs)) return n
        val refreshed = n.pcs.isNotEmpty()
        n.pcs = sha
        val pinnedLink = n.toLink()
        Store.editProfiles(c) { all -> all.firstOrNull { it.id == p.id }?.link = pinnedLink }
        log((if (refreshed) "Server certificate changed; pin refreshed (" else "Pinned the server certificate (") + sha.take(12) + "…)")
        return n
    }

    /** Real delay through the config (ms), -1 when it does not connect. */
    fun ping(c: Context, n: Node): Int = pingWhy(c, n).first

    /** Delay (ms) and a short reason when it fails, for the small label in the list. */
    fun pingWhy(c: Context, n: Node): Pair<Int, String> {
        if (Helper.needs(n)) return helperPing(c, n)
        if (n.type == "ovpn") return tcpPing(n)
        return try {
            env(c)
            val ms = libv2ray.Libv2ray.measureOutboundDelay(config(c, n, false), testUrl(c)).toInt()
            ms to (if (ms > 0) "" else "timeout")
        } catch (e: Throwable) {
            val m = e.message ?: e.javaClass.simpleName
            log("Ping " + n.name + ": " + m.take(160))
            -1 to when {
                m.contains("without TLS", true) -> "no TLS: blocked by Xray"
                m.contains("timeout", true) || m.contains("deadline", true) -> "timeout"
                m.contains("refused", true) -> "refused"
                m.contains("no such host", true) || m.contains("lookup", true) -> "DNS error"
                m.contains("certificate", true) || m.contains("x509", true) -> "certificate error"
                m.contains("config", true) -> "config error"
                else -> "error"
            }
        }
    }

    /** OpenVPN: time to open a TCP connection to the server (or its HTTP proxy). */
    fun tcpPing(n: Node): Pair<Int, String> {
        if (n.net != "tcp") return icmpPing(n.addr).let { it to (if (it > 0) "" else "UDP: no ping reply") }
        return try {
            val a = java.net.InetSocketAddress(java.net.InetAddress.getByName(n.addr), n.port)
            var best = -1
            repeat(2) {
                val t0 = System.nanoTime()
                java.net.Socket().use { it.connect(a, 5000) }
                val ms = ((System.nanoTime() - t0) / 1_000_000).toInt().coerceAtLeast(1)
                if (best < 0 || ms < best) best = ms
            }
            best to ""
        } catch (e: java.net.UnknownHostException) { -1 to "DNS error" } catch (e: java.net.ConnectException) { -1 to "refused" } catch (e: Exception) { -1 to "timeout" }
    }

    /** A normal network ping (for OpenVPN over UDP, where no TCP connection can be timed). */
    private fun icmpPing(host: String): Int = try {
        val a = java.net.InetAddress.getByName(host)
        var best = -1
        repeat(2) {
            val t0 = System.nanoTime()
            if (a.isReachable(2500)) { val ms = ((System.nanoTime() - t0) / 1_000_000).toInt().coerceAtLeast(1); if (best < 0 || ms < best) best = ms }
        }
        best
    } catch (e: Exception) { -1 }

    private val helperSlots = java.util.concurrent.Semaphore(2)

    /** DNS tunnels and UDP Custom: start the engine for a moment (quietly), measure through it, stop it. */
    private fun helperPing(c: Context, n: Node): Pair<Int, String> {
        helperSlots.acquire()
        val h = Helper.of(c, n, true) ?: run { helperSlots.release(); return -1 to "unknown type" }
        return try {
            env(c)
            h.start()
            val ms = libv2ray.Libv2ray.measureOutboundDelay(config(c, n, false, h.port), testUrl(c)).toInt()
            ms to (if (ms > 0) "" else "timeout")
        } catch (e: Throwable) {
            val m = e.message ?: ""
            -1 to when {
                m.contains("login", true) || m.contains("Auth", true) -> "login failed"
                m.contains("did not start") || m.contains("stopped") -> "tunnel failed"
                m.contains("public key", true) -> "no public key"
                m.contains("timeout", true) || m.contains("deadline", true) -> "timeout"
                else -> "failed"
            }
        } finally { try { h.stop() } catch (e: Throwable) { }; helperSlots.release() }
    }

    /** Delay of a real request through the running VPN (local socks inbound), ms. */
    /** The running Xray (set by the VPN service): pings go through it directly, no local port needed. */
    @Volatile var running: libv2ray.CoreController? = null

    private val pingPool = java.util.concurrent.Executors.newCachedThreadPool { r -> Thread(r).apply { isDaemon = true } }

    /** Health check with a hard time limit: a stuck measure can never hold the check up for long. */
    fun tunnelPingBounded(c: Context, maxMs: Long = 8000): Int = try {
        pingPool.submit<Int> { tunnelPing(c, 1) }.get(maxMs, java.util.concurrent.TimeUnit.MILLISECONDS)
    } catch (e: Throwable) { -1 }

    fun tunnelPing(c: Context, tries: Int = 1): Int {
        val k = running ?: return -1
        var best = -1
        repeat(tries) {
            try { val ms = k.measureDelay(testUrl(c)).toInt(); if (ms > 0 && (best < 0 || ms < best)) best = ms } catch (e: Throwable) { }
        }
        // measureDelay can fail while the tunnel itself works: try once through our own SOCKS inbound
        if (best < 0 && testProxyPort > 0) best = ToolsNet.socksPing(testProxyPort, testProxyUser, testProxyPass, testUrl(c), 5000)
        return best
    }

    // ---------------------------------------------------------------- rules (sidebar → Rules)

    val geoFile get() = "geosite.dat"
    fun hasGeo(c: Context) = java.io.File(c.filesDir, geoFile).length() > 100_000

    /** Download the domain lists for Block Ads (v2fly domain-list-community, ~2 MB). Returns an error or null. */
    fun downloadGeo(c: Context): String? = try {
        val tmp = java.io.File(c.filesDir, "$geoFile.part")
        val h = URL("https://github.com/v2fly/domain-list-community/releases/latest/download/dlc.dat").openConnection() as HttpURLConnection
        h.connectTimeout = 15000; h.readTimeout = 30000; h.instanceFollowRedirects = true
        h.setRequestProperty("User-Agent", "ReXVPN")
        if (h.responseCode != 200) throw Exception("HTTP " + h.responseCode)
        h.inputStream.use { i ->
            tmp.outputStream().use { o ->
                val buf = ByteArray(65536); var total = 0L
                while (true) {
                    val k = i.read(buf); if (k < 0) break
                    total += k
                    if (total > 32_000_000) throw Exception("download too large")   // ~2 MB expected; never fill the phone
                    o.write(buf, 0, k)
                }
            }
        }
        if (tmp.length() < 100_000) throw Exception("download incomplete")
        val dst = java.io.File(c.filesDir, geoFile)
        if (!tmp.renameTo(dst)) { tmp.copyTo(dst, overwrite = true); tmp.delete() }
        if (!hasGeo(c)) throw Exception("could not save the ad list")
        null
    } catch (e: Exception) {
        try { java.io.File(c.filesDir, "$geoFile.part").delete() } catch (x: Exception) { }
        e.message ?: "download failed"
    }

    /**
     * "a.com, b.com 1.2.3.0/24 geosite:x" → domains and IPs for an Xray rule.
     * Entries Xray would reject (999.1.1.1, a pasted https://… URL, example.com:443) are
     * cleaned or dropped: one bad entry must not make the whole config fail to start.
     */
    internal fun ruleList(t: String, geo: Boolean = geoReady): Pair<List<String>, List<String>> {
        val doms = mutableListOf<String>(); val ips = mutableListOf<String>()
        for (w0 in t.split(Regex("[\\s,;]+")).map { it.trim() }.filter { it.isNotEmpty() }) {
            var w = w0
            val low = w.lowercase()
            when {
                low.startsWith("geosite:") -> { if (geo && w.length > 8) doms.add("geosite:" + w.substring(8)) }
                low.startsWith("domain:") || low.startsWith("full:") || low.startsWith("keyword:") || low.startsWith("regexp:") -> doms.add(w)
                // geoip: (and any other unknown prefix:) is dropped on purpose: only geosite.dat is
                // downloaded, geoip.dat is not on the phone, and Xray would reject the whole config
                Regex("""^[A-Za-z][A-Za-z0-9_-]*:(?!//)(?!:)[^0-9].*""").matches(w) -> { }
                else -> {
                    // a pasted URL or host:port / host/path keeps only the host (a CIDR keeps its /prefix)
                    val scheme = w.contains("://")
                    w = w.substringAfter("://").substringBefore('?').substringBefore('#')
                    if (scheme || !isIp(w.substringBefore('/')) || !Regex("""/\d{1,3}$""").containsMatchIn(w)) w = w.substringBefore('/')
                    if (w.startsWith("[")) w = w.substringAfter('[').substringBefore(']')
                    else w = w.substringBefore(':').let { h -> if (w.count { it == ':' } > 1) w else h }   // keep bare IPv6 whole
                    w = w.trim('.').removePrefix("*.")
                    val addr = w.substringBefore('/')
                    val prefix = w.substringAfter('/', "")
                    val maxPrefix = if (addr.contains(':')) 128 else 32
                    when {
                        w.isEmpty() -> { }
                        isIp(addr) && (prefix.isEmpty() || (prefix.toIntOrNull() ?: -1) in 0..maxPrefix) -> ips.add(w)
                        Regex("""^[0-9.]+(/\d+)?$""").matches(w) -> { }   // looked like an IP but is not one: drop it
                        w.contains(':') || w.contains('/') -> { }          // not a domain either
                        Regex("""^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)+$""").matches(w) -> doms.add("domain:" + w.lowercase())
                        Regex("""^[A-Za-z0-9_-]+$""").matches(w) -> doms.add("keyword:" + w.lowercase())
                    }
                }
            }
        }
        return doms.distinct() to ips.distinct()
    }
    @Volatile private var geoReady = false

    private fun userRules(c: Context, rules: JSONArray) {
        geoReady = hasGeo(c)
        fun add(t: String, out: String) {
            val (d, i) = ruleList(t)
            if (d.isNotEmpty()) rules.put(JSONObject().put("type", "field").put("domain", JSONArray(d)).put("outboundTag", out))
            if (i.isNotEmpty()) rules.put(JSONObject().put("type", "field").put("ip", JSONArray(i)).put("outboundTag", out))
        }
        add(Store.str(c, "r_proxy", ""), "proxy")    // always through the VPN (wins over the rest)
        add(Store.str(c, "r_block", ""), "block")
        if (Store.flag(c, "r_ads", true) && geoReady) rules.put(JSONObject().put("type", "field").put("domain", JSONArray().put("geosite:category-ads-all")).put("outboundTag", "block"))
        // torrent: TCP only. On UDP the sniffer can take game traffic for torrent (PUBG etc. would break)
        if (Store.flag(c, "r_bt", true)) rules.put(JSONObject().put("type", "field").put("network", "tcp").put("protocol", JSONArray().put("bittorrent")).put("outboundTag", "block"))
        add(Store.str(c, "r_direct", ""), "direct")
        val local = mutableListOf<String>()
        if (Store.flag(c, "r_sa", false)) local.add("regexp:\\.sa$")
        if (Store.flag(c, "r_pk", false)) local.add("regexp:\\.pk$")
        if (local.isNotEmpty()) rules.put(JSONObject().put("type", "field").put("domain", JSONArray(local)).put("outboundTag", "direct"))
    }

    /** upload, download, total, expire from the last subscription fetch (null if the server did not send them). */
    @Volatile var subInfo: LongArray? = null

    /** The panel certificate is self-signed / unknown: the user must confirm this fingerprint before anything is trusted. */
    class CertConfirm(val pin: String) : Exception("certificate confirmation needed")

    /**
     * Download a subscription and read its links.
     * A panel with a normal certificate just works. A self-signed one is NOT silently trusted:
     * [CertConfirm] is thrown with the fingerprint, the user confirms it in the UI, and only then
     * is it pinned and the subscription fetched again (pin must match exactly from then on).
     */
    /** Subscription-Userinfo header → upload, download, total, expire (seconds). Junk values become 0, never negative. */
    internal fun parseSubInfo(h: String?): LongArray? {
        if (h.isNullOrBlank()) return null
        val m = h.split(";").mapNotNull { kv ->
            kv.split("=", limit = 2).takeIf { it.size == 2 }?.let {
                it[0].trim().lowercase() to (it[1].trim().toDoubleOrNull()?.takeIf { v -> v.isFinite() && v > 0 }?.toLong() ?: 0L)
            }
        }.toMap()
        if (m.isEmpty()) return null
        return longArrayOf(m["upload"] ?: 0, m["download"] ?: 0, m["total"] ?: 0, m["expire"] ?: 0)
    }

    fun fetchSub(url: String, pin: String): Pair<List<Node>, String> {
        if (!url.startsWith("https://", true)) throw Exception("The subscription link must start with https://")
        subInfo = null
        fun get(tm: javax.net.ssl.X509TrustManager?): String {
            val c = URL(url).openConnection() as HttpURLConnection
            if (tm != null && c is javax.net.ssl.HttpsURLConnection) {
                val ctx = javax.net.ssl.SSLContext.getInstance("TLS")
                ctx.init(null, arrayOf(tm), null)
                c.sslSocketFactory = ctx.socketFactory
                // The exact pinned certificate is checked in the trust manager; hostname adds nothing then.
                c.hostnameVerifier = javax.net.ssl.HostnameVerifier { _, _ -> true }
            }
            c.connectTimeout = 15000
            c.readTimeout = 20000
            c.setRequestProperty("User-Agent", "ReXVPN")
            try {
                if (c.responseCode != 200) throw Exception("HTTP " + c.responseCode)
                subInfo = parseSubInfo(c.getHeaderField("Subscription-Userinfo"))
                return c.inputStream.use { inp ->
                    val out = java.io.ByteArrayOutputStream(); val buf = ByteArray(65536)
                    while (true) {
                        val k = inp.read(buf); if (k < 0) break
                        // Never silently truncate: a cut list would replace the user's configs with a partial one.
                        if (out.size() + k > 8_000_000) throw Exception("subscription is too large")
                        out.write(buf, 0, k)
                    }
                    String(out.toByteArray(), Charsets.UTF_8)
                }
            } finally { c.disconnect() }
        }
        fun pinningTm(onSeen: (String) -> Unit) = object : javax.net.ssl.X509TrustManager {
            override fun checkClientTrusted(chain: Array<out java.security.cert.X509Certificate>?, authType: String?) {}
            override fun checkServerTrusted(chain: Array<out java.security.cert.X509Certificate>?, authType: String?) {
                val cert = chain?.firstOrNull() ?: throw java.security.cert.CertificateException("no certificate")
                val d = java.security.MessageDigest.getInstance("SHA-256").digest(cert.encoded).joinToString("") { "%02x".format(it) }
                onSeen(d)
                if (pin.isNotEmpty() && d != pin) throw java.security.cert.CertificateException("The panel certificate changed")
            }
            override fun getAcceptedIssuers(): Array<java.security.cert.X509Certificate> = arrayOf()
        }
        if (pin.isEmpty()) {
            try { return Node.parseMany(get(null)) to "" }
            catch (e: javax.net.ssl.SSLException) {
                // Read the fingerprint with a bare TLS handshake only, then ask the user. Nothing is
                // trusted yet, and the subscription URL (it carries the token) is never sent to the
                // unconfirmed server — an HTTP GET here would hand the token to a man in the middle.
                var seen = ""
                try {
                    val u = URL(url)
                    val ctx = javax.net.ssl.SSLContext.getInstance("TLS")
                    ctx.init(null, arrayOf(pinningTm { seen = it }), null)
                    (ctx.socketFactory.createSocket() as javax.net.ssl.SSLSocket).use { sock ->
                        sock.soTimeout = 15000
                        sock.connect(java.net.InetSocketAddress(u.host, if (u.port > 0) u.port else 443), 15000)
                        sock.startHandshake()
                    }
                } catch (x: Exception) { if (seen.isEmpty()) throw e }
                if (seen.isEmpty()) throw e
                throw CertConfirm(seen)
            }
        }
        var seen = ""
        return Node.parseMany(get(pinningTm { seen = it })) to seen
    }
}

/**
 * Wrong username/password detection, shared by every protocol that can tell.
 * The clear line never carries the password itself, and callers treat it as
 * fatal: retrying with the same wrong login only buries the reason in logs.
 */
object AuthFail {
    private val PATTERNS = listOf(
        "auth fail", "authentication failed", "authentication failure",
        "permission denied", "login failed", "invalid username", "invalid password",
        "invalid user", "wrong username", "wrong password", "wrong user",
        "userauth", "auth_failed", "verification failed", "proxy authentication",
        "unauthorized", "bad credentials", "credentials rejected"
    )
    fun isAuth(msg: String?): Boolean {
        val m = msg?.lowercase() ?: return false
        if (m.contains("authentication failed")) return true
        if (Regex("http/1\\.[01] 407\\b").containsMatchIn(m)) return true   // proxy auth status, not any "407" substring
        return PATTERNS.any { m.contains(it) }
    }
    /** The one clear log line for a wrong login. No secret values, ever. */
    fun message(protocol: String): String =
        "\u274C Authentication failed \u2014 wrong username or password ($protocol). " +
        "Check the user:pass in this config, then connect again."
    /** Clear line if [msg] is an auth failure, else null. */
    fun clearOrNull(protocol: String, msg: String?): String? =
        if (isAuth(msg)) message(protocol) else null
}

/**
 * Which log lines are "zaroori" (important) and how strongly they stand out.
 * Pure classification of a stored "[HH:mm:ss] …" line; the log UI maps each kind
 * to a theme colour + bold. Classification keys off the start of the message, not
 * substrings anywhere, so a payload/banner line that merely mentions "error" or
 * "Connected" is not painted as one. Copy-log stays plain text regardless.
 */
object LogStyle {
    enum class Kind { NORMAL, KEY, INFO, SUCCESS, WARN, ERROR, DISCONNECTED, SEPARATOR }

    private val STAMP = Regex("""^\[\d\d:\d\d:\d\d\] """)

    /** Message without its "[HH:mm:ss] " stamp. */
    fun body(line: String): String = line.replaceFirst(STAMP, "")

    fun kind(line: String): Kind {
        val b = body(line)
        return when {
            b == Core.DISCONNECT_SEPARATOR -> Kind.SEPARATOR
            // Banner text is panel-controlled: its own colours speak, even if it
            // happens to contain the word "failed".
            b.startsWith("Server message:") -> Kind.KEY
            // Before SUCCESS: "Disconnected" contains "Connected".
            b.startsWith("Disconnected") || b.endsWith(": disconnected") -> Kind.DISCONNECTED
            b.contains("Authentication failed") || b.startsWith("\u274C") ||
                b.startsWith("Error") || b.startsWith("Failed") || b.startsWith("Locked:") ||
                b.startsWith("No config") || b.startsWith("No internet") ||
                b.startsWith("Could not") || b.startsWith("Connection lost") ||
                b.startsWith("VPN permission was taken") ||
                b.contains(" failed", true) || b.contains("mismatched", true) ||
                b.contains("BLOCKED") -> Kind.ERROR
            b == "Connected" || b.startsWith("Connected ") || b.startsWith("Connected ·") ||
                b == "Reconnected" || b.startsWith("SSH login OK") -> Kind.SUCCESS
            b.startsWith("Reconnect") || b.startsWith("Kill switch") ||
                b.contains("certificate verification OFF") ||
                b.contains("timed out", true) || b.startsWith("Network changed") -> Kind.WARN
            b.startsWith("INFO:") || b.startsWith("INFO ") -> Kind.INFO
            b.startsWith("Starting") || b.startsWith("Using config") ||
                b.startsWith("Connecting to") || b.startsWith("SSL handshake") ||
                b.startsWith("SSL version") || b.startsWith("Fingerprint:") ||
                b.startsWith("Server version:") || b.startsWith("Server message:") ||
                b.startsWith("Checking UDP") || b.startsWith("VPN service started") -> Kind.KEY
            else -> Kind.NORMAL
        }
    }

    /** Every important kind renders bold; ordinary lines stay regular. */
    fun bold(line: String): Boolean = kind(line) != Kind.NORMAL

    /** A highlighted range inside a log line (offsets into the full line). */
    data class Hl(val start: Int, val end: Int)

    private val HOST_PORT = Regex("""\b(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}:\d{1,5}\b|\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b|\[::[0-9A-Fa-f:]*\](?::\d{1,5})?""")
    private val NUMBERS = Regex("""\b\d+(?:\.\d+)?\s?(?:ms|KB/s|MB/s|GB/s|B/s|KB|MB|GB|%)\b|\bport\s+\d{1,5}\b|\bMTU\s+\d+\b""", RegexOption.IGNORE_CASE)
    private val KEYWORDS = Regex("""\b(?:Connected|Reconnected|Disconnected|login OK|Authentication failed|wrong username or password|SSL|TLS 1\.[23]|SNI|DNS|Proxy|SOCKS|UDP|UDPGW|Fingerprint|INFO|Error|Failed|BLOCKED)\b""")
    private val AFTER = listOf(
        Regex("""Using config (.+?), address"""),
        Regex("""Starting · (.+?) ·"""),
        Regex("""SNI[: ]+([A-Za-z0-9.-]+)"""),
        Regex("""custom DNS \[([^\]]+)\]"""),
        Regex("""DNS resolution of outbound connection via \(([^)]+)\)"""),
        Regex("""Proxy tethering · Type: \w+, Address: (\S+)"""),
        Regex("""listening on (\S+)"""),
        Regex("""Ping (\d+ ms)""")
    )

    /**
     * Zaroori cheezein inside a line: server:port, config name, Connected,
     * DNS, proxy address, SNI and important numbers. Pure ranges; the log UI
     * paints them bold + accent. Server-message banner lines are skipped —
     * the banner's own colours speak there.
     */
    fun highlights(line: String): List<Hl> {
        if (body(line).startsWith("Server message:")) return emptyList()
        val out = mutableListOf<Hl>()
        fun add(a: Int, b: Int) {
            if (a < 0 || b <= a || b > line.length) return
            if (out.any { a < it.end && b > it.start }) return   // no overlaps
            out.add(Hl(a, b))
        }
        for (r in AFTER) r.find(line)?.groups?.get(1)?.let { add(it.range.first, it.range.last + 1) }
        for (m in HOST_PORT.findAll(line)) add(m.range.first, m.range.last + 1)
        for (m in KEYWORDS.findAll(line)) add(m.range.first, m.range.last + 1)
        for (m in NUMBERS.findAll(line)) add(m.range.first, m.range.last + 1)
        return out.sortedBy { it.start }
    }
}

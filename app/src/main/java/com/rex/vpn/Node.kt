package com.rex.vpn

import org.json.JSONArray
import org.json.JSONObject
import java.net.URLDecoder
import java.net.URLEncoder
import java.util.Base64

/** One server config: VLESS, VMess, Trojan, Shadowsocks, Hysteria2 or WireGuard (all run by the Xray core). */
class Node {
    var type = "vless"          // vless | vmess | trojan | ss | hy2 | wg | udp (UDP Custom) | dnstt | vay | slip (SSH over a DNS tunnel)
    var name = ""
    var lockBlob = ""           // rexv:// locked config: the sealed link (what is saved and shared)
    var lockWhy = ""            // why a sealed config may not run here (legacy file / not original signature)
    var lock: org.json.JSONObject? = null
    val locked get() = lockBlob.isNotEmpty()
    var addr = ""
    var port = 443
    var id = ""                 // UUID, or password for trojan / ss
    var method = ""             // ss cipher, or vmess security
    var flow = ""
    var net = "tcp"             // tcp | ws | grpc | xhttp | httpupgrade
    var path = ""
    var host = ""
    var mode = ""               // xhttp mode / grpc multi
    var sec = "none"            // none | tls | reality
    var sni = ""
    var fp = ""
    var alpn = ""
    var pbk = ""
    var sid = ""
    var spx = ""
    var pcs = ""                // pinned certificate sha256
    var insecure = false
    var obfs = ""               // hy2: salamander password
    var hop = ""                // hy2: port hopping range, e.g. 20000-30000
    var wgIp = ""               // wg: this phone's tunnel address, e.g. 10.66.0.2/32
    var psk = ""                // wg: preshared key
    var mtu = 1420              // wg
    var ns = ""                 // dns tunnels: the tunnel domain (NS)
    var res = "1.1.1.1:53"      // dns tunnels: the DNS resolver
    var dnsMode = "udp"         // dns tunnels: udp | dot | doh (how the queries reach the resolver)
    var rtype = "txt"           // VayDNS: record type (must match the server)
    var qlen = 0                // VayDNS: max query name length, 0 = default (253, see DEFAULT_QLEN)
    var rps = 0                 // VayDNS: queries per second, 0 = unlimited
    var keep = 400              // Slipstream: QUIC keep-alive (ms)
    var cc = "bbr"              // Slipstream: congestion control (bbr | dcubic); BBR is much faster over DNS
    var authMode = false        // Slipstream: --authoritative
    var gso = false             // Slipstream: --gso
    var fast = false            // SlowDNS / V2Ray+DNS: run the VayDNS engine in dnstt-compatible mode (tunable, often faster)
    var venc = "none"           // VLESS Encryption (panel "VLESS Encryption"): "none" or the client key string
    var headerType = ""         // tcp/kcp header camouflage (http, wechat-video, ...), from headerType / vmess "type"
    var seed = ""               // kcp seed
    var plugin = ""             // ss SIP003 plugin (kept for sharing; Xray cannot run it)
    var reserved = ""           // wg reserved bytes, e.g. "1,2,3" (WARP)
    var wgKeep = 0              // wg PersistentKeepalive seconds, 0 = off
    /** wg: the server's IP, looked up before the tunnel starts (never saved or shared). Xray would
     *  look the name up THROUGH the tunnel that is not up yet, and wait for itself forever. */
    var dialIp = ""
    var extra = ""              // XHTTP extra (JSON, from the link)
    var par = 1                 // DNS tunnels: parallel tunnels (more resolvers / sessions, Xray spreads connections)
    var sshMode = "ws"          // ssh: ssh (plain) | ws | wstls | tls | proxy | proxytls | wsproxy | wsproxytls
    var proxyHost = ""          // ssh proxy modes: HTTP proxy host
    var proxyPort = 8080        // ssh proxy modes: HTTP proxy port
    var payload = ""            // ssh: optional custom HTTP payload template ([crlf], [host_port], ...)
    var wsRaw = false           // ssh ws modes: raw SSH after the upgrade headers (no WebSocket framing)
    var hostKey = ""            // ssh: pinned host-key fingerprint (SHA256:...), empty = pin on first use
    var respStatus = ""         // ssh payload: expected response status, e.g. "200 Connection established"; empty = any 101/200
    var respPos = "post_request" // ssh payload: post_request = read response after payload; pre_request = read it between [split] parts
    /** All resolvers (the resolver box can hold several, comma separated). */
    val resList: List<String> get() = res.split(',', ' ', '\n').map { it.trim() }.filter { it.isNotEmpty() }.ifEmpty { listOf("1.1.1.1:53") }

    /** Name for logs/UI when remarks are empty: protocol label only — never the
     *  username (half the credential must not reach logs/notification/screenshots).
     *  Locked configs reveal nothing beyond a generic label. */
    val displayName: String get() {
        val n = name.trim()
        if (n.isNotEmpty()) return n
        if (locked) return "Locked config"
        return label.trim('(', ')').ifEmpty { "Config" }
    }

    val label: String get() {
        if (type == "hy2") return "(Hysteria2" + (if (hop.isNotEmpty()) " + hop" else "") + ")"
        if (type == "wg") return "(WireGuard)"
        if (type == "ovpn") return "(OpenVPN " + net.uppercase() + ")"
        if (type == "udp") return "(UDP Custom)"
        if (type in DNS) return "(SSH · " + DNS[type] + ")"
        if (type == "v2dns") return "(V2Ray + DNS)"
        if (type == "locked") return "(Locked)"
        if (type == "ssh") return "(" + (SSH_MODES[sshMode] ?: "SSH") + ")"
        if (type == "socks") return "(SOCKS5" + (if (sec == "tls") " + TLS" else "") + ")"
        if (type == "http") return "(HTTP proxy" + (if (sec == "tls") " + TLS" else "") + ")"
        val t = mapOf("vless" to "VLESS", "vmess" to "VMess", "trojan" to "Trojan", "ss" to "Shadowsocks")[type] ?: type
        val n = if (net == "tcp" || net == "raw") "" else " " + net.uppercase()
        val s = when (sec) { "tls" -> " + TLS"; "reality" -> " + Reality"; else -> if (type == "vless" && venc != "none" && venc.isNotEmpty()) " + Encryption" else if (type == "vless" || type == "trojan") " · no TLS" else "" }
        return "($t$n$s)"
    }

    /** Back to a share link (vless://, vmess://, trojan://, ss://). */
    fun toLink(): String {
        if (locked) return lockBlob
        val nm = enc(name)
        if (type == "ovpn") return "ovpn://" + Base64.getUrlEncoder().withoutPadding().encodeToString(extra.toByteArray()) + "#$nm"
        if (type == "ssh") {
            val q = LinkedHashMap<String, String>()
            if (proxyHost.isNotEmpty()) q["proxy"] = (if (proxyHost.contains(':') && !proxyHost.startsWith("[")) "[$proxyHost]" else proxyHost) + ":" + proxyPort
            if (path.isNotEmpty() && path != "/") q["path"] = path
            if (host.isNotEmpty()) q["host"] = host
            if (sni.isNotEmpty()) q["sni"] = sni
            if (pcs.isNotEmpty()) q["pcs"] = pcs
            if (payload.isNotEmpty()) q["payload"] = payload
            if (respStatus.isNotEmpty()) q["resp"] = respStatus
            if (respPos == "pre_request") q["rpos"] = respPos
            if (wsRaw) q["raw"] = "1"
            // SSH TLS cert is not checked by default (insecure=1, NetMod style, free SNI);
            // written explicitly so an old link's insecure=0 also survives a round-trip.
            q["insecure"] = if (insecure) "1" else "0"
            if (hostKey.isNotEmpty()) q["hk"] = hostKey
            val ui = id.split(':', limit = 2).joinToString(":") { enc(it) }
            // proxy stays readable as host:port (documented format); the parser URL-decodes either form.
            return "rexssh://$sshMode/$ui@${hostPart()}:$port" + (if (q.isEmpty()) "" else "?" + q.entries.joinToString("&") { it.key + "=" + if (it.key == "proxy") it.value else enc(it.value) }) + "#$nm"
        }
        if (type == "vmess") {
            val o = JSONObject().put("v", "2").put("ps", name).put("add", addr).put("port", port.toString()).put("id", id).put("aid", "0")
                .put("scy", method.ifEmpty { "auto" }).put("net", net).put("type", headerType.ifEmpty { "none" }).put("host", host).put("path", path)
                .put("tls", if (sec == "tls" || sec == "reality") sec else "").put("sni", sni).put("alpn", alpn).put("fp", fp)
            if (mode.isNotEmpty()) o.put("mode", mode)
            if (seed.isNotEmpty()) o.put("seed", seed)
            if (pcs.isNotEmpty()) o.put("pcs", pcs)
            if (pbk.isNotEmpty()) o.put("pbk", pbk)
            if (sid.isNotEmpty()) o.put("sid", sid)
            if (spx.isNotEmpty()) o.put("spx", spx)
            if (insecure) o.put("allowInsecure", "1")
            return "vmess://" + Base64.getEncoder().encodeToString(o.toString().toByteArray())
        }
        if (type == "hy2") {
            val q = LinkedHashMap<String, String>()
            if (sni.isNotEmpty()) q["sni"] = sni
            q["insecure"] = if (insecure) "1" else "0"
            if (pcs.isNotEmpty()) q["pinSHA256"] = pcs
            if (obfs.isNotEmpty()) { q["obfs"] = "salamander"; q["obfs-password"] = obfs }
            if (fp.isNotEmpty()) q["fp"] = fp
            if (alpn.isNotEmpty()) q["alpn"] = alpn
            val ui = id.split(':').joinToString(":") { enc(it) }
            return "hysteria2://$ui@${hostPart()}:$port" + (if (hop.isNotEmpty()) ",$hop" else "") + "/?" + q.entries.joinToString("&") { it.key + "=" + enc(it.value) } + "#$nm"
        }
        if (type in TUNNELS) {
            val ui = id.split(':').joinToString(":") { enc(it) }
            val q = LinkedHashMap<String, String>()
            q["ns"] = ns; q["res"] = res
            if (pbk.isNotEmpty()) q["pubkey"] = pbk
            if (dnsMode != "udp") q["mode"] = dnsMode
            if (rtype != "txt") q["rt"] = rtype
            if (qlen > 0) q["ql"] = qlen.toString()
            if (rps > 0) q["rps"] = rps.toString()
            if (keep != 400) q["ka"] = keep.toString()
            if (cc != "bbr") q["cc"] = cc
            if (authMode) q["auth"] = "1"
            if (gso) q["gso"] = "1"
            if (fast) q["fe"] = "1"
            if (par > 1) q["par"] = par.toString()
            if (port != 443) q["port"] = port.toString()
            val a = if (addr.isEmpty()) ns else addr
            return "rexdns://$type/$ui@" + (if (a.contains(':') && !a.startsWith("[")) "[$a]" else a) + "?" + q.entries.joinToString("&") { it.key + "=" + enc(it.value) } + "#$nm"
        }
        if (type == "udp") {
            val ui = id.split(':').joinToString(":") { enc(it) }
            return "udpcustom://${hostPart()}:$port@$ui#$nm"   // same order as the panel line: host:port@user:pass
        }
        if (type == "wg") {
            val q = LinkedHashMap<String, String>()
            q["publickey"] = pbk
            q["address"] = wgIp
            if (psk.isNotEmpty()) q["presharedkey"] = psk
            q["mtu"] = mtu.toString()
            if (reserved.isNotEmpty()) q["reserved"] = reserved
            if (wgKeep > 0) q["keepalive"] = wgKeep.toString()
            return "wireguard://${enc(id)}@${hostPart()}:$port?" + q.entries.joinToString("&") { it.key + "=" + enc(it.value) } + "#$nm"
        }
        if (type == "socks" || type == "http") {
            val qm = LinkedHashMap<String, String>()
            if (sec == "tls") { qm["security"] = "tls"; if (sni.isNotEmpty()) qm["sni"] = sni; if (insecure) qm["allowInsecure"] = "1"; if (pcs.isNotEmpty()) qm["pcs"] = pcs }
            val q = if (qm.isEmpty()) "" else "?" + qm.entries.joinToString("&") { it.key + "=" + enc(it.value) }
            // v2rayNG form is base64(user:pass); a username alone stays plain so it round-trips as itself.
            val ui = if (id.isEmpty()) "" else if (type == "socks" && id.contains(':')) Base64.getUrlEncoder().withoutPadding().encodeToString(id.toByteArray()) + "@" else id.split(':').joinToString(":") { enc(it) } + "@"
            return "$type://$ui${hostPart()}:$port$q#$nm"
        }
        if (type == "ss") {
            val ui = Base64.getUrlEncoder().withoutPadding().encodeToString("$method:$id".toByteArray())
            val q = LinkedHashMap<String, String>()
            if (plugin.isNotEmpty()) q["plugin"] = plugin
            if (net != "tcp") q["type"] = net
            if (sec != "none") q["security"] = sec
            if (sni.isNotEmpty()) q["sni"] = sni
            if (fp.isNotEmpty()) q["fp"] = fp
            if (alpn.isNotEmpty()) q["alpn"] = alpn
            if (pcs.isNotEmpty()) q["pcs"] = pcs
            if (insecure) q["allowInsecure"] = "1"
            if (host.isNotEmpty()) q["host"] = host
            if (net == "grpc") { if (path.isNotEmpty()) q["serviceName"] = path } else if (path.isNotEmpty()) q["path"] = path
            if (mode.isNotEmpty()) q["mode"] = mode
            if (headerType.isNotEmpty()) q["headerType"] = headerType
            if (seed.isNotEmpty()) q["seed"] = seed
            val qs = if (q.isEmpty()) "" else "/?" + q.entries.joinToString("&") { it.key + "=" + enc(it.value) }
            return "ss://$ui@${hostPart()}:$port$qs#$nm"
        }
        val q = LinkedHashMap<String, String>()
        if (type == "vless") q["encryption"] = venc.ifEmpty { "none" }
        if (flow.isNotEmpty()) q["flow"] = flow
        q["security"] = sec
        if (sni.isNotEmpty()) q["sni"] = sni
        if (fp.isNotEmpty()) q["fp"] = fp
        if (alpn.isNotEmpty()) q["alpn"] = alpn
        if (pbk.isNotEmpty()) q["pbk"] = pbk
        if (sid.isNotEmpty()) q["sid"] = sid
        if (spx.isNotEmpty()) q["spx"] = spx
        if (pcs.isNotEmpty()) q["pcs"] = pcs
        if (insecure) q["allowInsecure"] = "1"
        q["type"] = net
        if (host.isNotEmpty()) q["host"] = host
        if (net == "grpc") { if (path.isNotEmpty()) q["serviceName"] = path } else if (path.isNotEmpty()) q["path"] = path
        if (mode.isNotEmpty()) q["mode"] = mode
        if (headerType.isNotEmpty()) q["headerType"] = headerType
        if (seed.isNotEmpty()) q["seed"] = seed
        if (extra.isNotEmpty()) q["extra"] = extra
        val qs = q.entries.joinToString("&") { it.key + "=" + enc(it.value) }
        return "$type://${enc(id)}@${hostPart()}:$port?$qs#$nm"
    }

    private fun hostPart() = if (addr.contains(':') && !addr.startsWith("[")) "[$addr]" else addr

    /** Xray outbound (tag "proxy"). localPort > 0: a local helper (SSH over a DNS tunnel, UDP Custom) gives SOCKS there. */
    fun outbound(mux: Boolean, fragment: Boolean, localPort: Int = 0): JSONObject {
        if (localPort > 0 && type == "v2dns") {
            // V2Ray + DNS: VLESS (no TLS, the DNS tunnel is encrypted) to the local dnstt port; Mux keeps it to one stream
            val s = JSONObject().put("address", "127.0.0.1").put("port", localPort).put("id", id).put("encryption", "none")
            return JSONObject().put("tag", "proxy").put("protocol", "vless").put("settings", s)
                .put("streamSettings", JSONObject().put("network", "raw"))
                .put("mux", JSONObject().put("enabled", true).put("concurrency", 16).put("xudpConcurrency", 16).put("xudpProxyUDP443", "reject"))
        }
        if (localPort > 0) return JSONObject().put("tag", "proxy").put("protocol", "socks")
            .put("settings", JSONObject().put("address", "127.0.0.1").put("port", localPort))
        if (type == "hy2") {
            val t = JSONObject().put("serverName", sni.ifEmpty { addr })
                .put("alpn", JSONArray(if (alpn.isNotEmpty()) alpn.split(',').map { it.trim() }.filter { it.isNotEmpty() } else listOf("h3")))
            if (fp.isNotEmpty()) t.put("fingerprint", fp)
            pinNormalize(pcs).takeIf { it.isNotEmpty() }?.let { t.put("pinnedPeerCertSha256", it) }
            val st = JSONObject().put("network", "hysteria").put("security", "tls").put("tlsSettings", t)
                .put("hysteriaSettings", JSONObject().put("version", 2).put("auth", id))
            val masks = JSONArray()
            if (obfs.isNotEmpty()) masks.put(JSONObject().put("type", "salamander").put("settings", JSONObject().put("password", obfs)))
            if (hop.isNotEmpty()) masks.put(JSONObject().put("type", "udphop").put("settings", JSONObject().put("mode", "intervallocal,intervalremote").put("interval", "30").put("remotePorts", hop)))
            if (masks.length() > 0) st.put("finalmask", JSONObject().put("udp", masks))
            return JSONObject().put("tag", "proxy").put("protocol", "hysteria")
                .put("settings", JSONObject().put("version", 2).put("address", addr).put("port", port)).put("streamSettings", st)
        }
        if (type == "wg") {
            val at = dialIp.ifEmpty { addr }.trim('[', ']')
            val peer = JSONObject().put("publicKey", pbk).put("endpoint", (if (at.contains(':')) "[$at]" else at) + ":" + port).put("allowedIPs", JSONArray(listOf("0.0.0.0/0", "::/0")))
            if (psk.isNotEmpty()) peer.put("preSharedKey", psk)
            if (wgKeep > 0) peer.put("keepAlive", wgKeep)
            val addrs = wgIp.split(',').map { it.trim() }.filter { it.isNotEmpty() }
                .map { if (it.contains('/')) it else it + if (it.contains(':')) "/128" else "/32" }
            val st = JSONObject().put("secretKey", id)
                .put("address", JSONArray(addrs.ifEmpty { listOf("10.0.0.2/32") }))
                .put("peers", JSONArray().put(peer)).put("mtu", if (mtu in 576..9000) mtu else 1420).put("noKernelTun", true)
            val res = reserved.split(',').mapNotNull { it.trim().toIntOrNull() }
            if (res.isNotEmpty()) st.put("reserved", JSONArray(res))
            return JSONObject().put("tag", "proxy").put("protocol", "wireguard").put("settings", st)
        }
        val s = JSONObject().put("address", addr).put("port", port)
        when (type) {
            "vless" -> { s.put("id", id).put("encryption", venc.ifEmpty { "none" }); if (flow.isNotEmpty()) s.put("flow", flow) }
            "socks", "http" -> if (id.isNotEmpty()) s.put("user", id.substringBefore(':')).put("pass", id.substringAfter(':', ""))
            "vmess" -> s.put("id", id).put("security", method.ifEmpty { "auto" })
            "trojan" -> s.put("password", id)
            "ss" -> s.put("method", method).put("password", id)
        }
        // Xray 26 removed the http/h2 transport (migrated to XHTTP stream-one) and renamed splithttp to xhttp:
        // normalize here too, so a config typed by hand behaves like an imported link.
        val netN = when (net.lowercase()) { "tcp", "raw" -> "raw"; "splithttp", "h2", "http" -> "xhttp"; else -> net.lowercase() }
        val st = JSONObject().put("network", netN)
        when (netN) {
            "ws" -> st.put("wsSettings", JSONObject().put("path", path.ifEmpty { "/" }).put("host", host))
            "httpupgrade" -> st.put("httpupgradeSettings", JSONObject().put("path", path.ifEmpty { "/" }).put("host", host))
            "grpc" -> st.put("grpcSettings", JSONObject().put("serviceName", path).put("multiMode", mode == "multi")
                .also { g -> val a = host.ifEmpty { sni }; if (a.isNotEmpty()) g.put("authority", a) })
            "xhttp" -> st.put("xhttpSettings", JSONObject().put("path", path.ifEmpty { "/" }).put("host", host)
                .put("mode", mode.ifEmpty { if (net.lowercase() == "h2" || net.lowercase() == "http") "stream-one" else "auto" })
                .also { x -> if (extra.isNotEmpty()) try { x.put("extra", JSONObject(extra)) } catch (e: Exception) { } })
            "raw", "kcp" -> if (headerType.isNotEmpty() && headerType != "none" || netN == "kcp" && seed.isNotEmpty()) {
                val h = JSONObject().put("type", headerType.ifEmpty { "none" })
                if (headerType == "http") h.put("request", JSONObject().put("version", "1.1").put("method", "GET")
                    .put("path", JSONArray(listOf(path.ifEmpty { "/" })))
                    .put("headers", JSONObject().also { hd -> if (host.isNotEmpty()) hd.put("Host", JSONArray(listOf(host))) }))
                val ts = JSONObject().put("header", h)
                if (netN == "kcp" && seed.isNotEmpty()) ts.put("seed", seed)
                st.put(if (netN == "kcp") "kcpSettings" else "rawSettings", ts)
            }
        }
        val name = sni.ifEmpty { host.ifEmpty { addr } }
        if (sec == "tls") {
            val t = JSONObject().put("serverName", name)
            if (fp.isNotEmpty()) t.put("fingerprint", fp)
            if (alpn.isNotEmpty()) t.put("alpn", JSONArray(alpn.split(',').map { it.trim() }.filter { it.isNotEmpty() }))
            pinNormalize(pcs).takeIf { it.isNotEmpty() }?.let { t.put("pinnedPeerCertSha256", it) }   // Xray 26.11+: no allowInsecure, a pin instead
            st.put("security", "tls").put("tlsSettings", t)
        } else if (sec == "reality") {
            st.put("security", "reality").put("realitySettings", JSONObject().put("serverName", name).put("fingerprint", fp.ifEmpty { "chrome" })
                .put("publicKey", pbk).put("shortId", sid).put("spiderX", spx))
        }
        if (fragment) st.put("sockopt", JSONObject().put("dialerProxy", "fragment"))
        val o = JSONObject().put("tag", "proxy").put("protocol", if (type == "ss") "shadowsocks" else type).put("settings", s).put("streamSettings", st)
        if (mux && flow.isEmpty() && netN != "xhttp" && type in setOf("vless", "vmess", "trojan")) o.put("mux", JSONObject().put("enabled", true).put("concurrency", 8).put("xudpConcurrency", 16).put("xudpProxyUDP443", "reject"))
        return o
    }

    /** VLESS / Trojan without TLS or Reality: Xray 26 refuses these to a public address, so they go through a local forwarder. */
    val plain: Boolean get() = ((type == "vless" && venc.ifEmpty { "none" } == "none") || type == "trojan" || type == "socks" || type == "http") && sec == "none"

    /** The same config, aimed at a local forwarder (127.0.0.1:p) that passes the bytes to the real server. */
    fun viaLocal(p: Int): Node {
        val n = parse(toLink()) ?: return this
        if (n.host.isEmpty() && (n.net != "tcp" || n.headerType == "http")) n.host = addr   // ws/grpc/xhttp Host+authority and http-header camouflage keep the real name
        n.addr = "127.0.0.1"; n.port = p
        return n
    }

    fun toJson(): JSONObject = JSONObject().put("link", toLink())

    companion object {
        fun enc(s: String): String = URLEncoder.encode(s, "UTF-8").replace("+", "%20")
        /** Percent-decode only: a literal '+' in a link is a plus (passwords, base64 keys), not a space. */
        fun dec(s: String?): String = try { URLDecoder.decode((s ?: "").replace("+", "%2B"), "UTF-8") } catch (e: Exception) { s ?: "" }

        private fun b64(s: String): String? = try {
            val t = s.trim().replace(Regex("\\s"), "").replace('-', '+').replace('_', '/').trimEnd('=')
            if (t.length % 4 == 1) null
            else String(Base64.getDecoder().decode(t + "=".repeat((4 - t.length % 4) % 4)), Charsets.UTF_8)
        } catch (e: Exception) { null }

        /** Query string -> decoded params (first value wins). Hand-parsed: no android.net.Uri, so this runs in JVM tests. */
        private fun query(qs: String): Map<String, String> {
            val m = LinkedHashMap<String, String>()
            for (pair in qs.split('&')) {
                if (pair.isEmpty()) continue
                val k = dec(pair.substringBefore('='))
                if (k !in m) m[k] = dec(pair.substringAfter('=', ""))
            }
            return m
        }

        private class Auth(val user: String, val host: String, val port: Int?, val path: String, val query: String, val fragment: String)

        /**
         * [user@]host[:port][/path][?query][#fragment] after "scheme://".
         * Null on a bad port (non-numeric or outside 1..65535) or a missing host.
         * The userinfo may contain '/' (an unencoded base64 WireGuard key): it ends at the last '@'.
         */
        private fun authority(b0: String): Auth? {
            var b = b0
            val frag = b.substringAfter('#', "")
            b = b.substringBefore('#')
            val qs = b.substringAfter('?', "")
            b = b.substringBefore('?')
            val at = b.lastIndexOf('@')
            val user = if (at >= 0) b.substring(0, at) else ""
            val hp = if (at >= 0) b.substring(at + 1) else b
            val slash = hp.indexOf('/')
            val hostPort = if (slash >= 0) hp.substring(0, slash) else hp
            val path = if (slash >= 0) hp.substring(slash) else ""
            val host: String; var port: Int? = null
            if (hostPort.startsWith("[")) {
                val end = hostPort.indexOf(']')
                if (end < 0) return null
                host = hostPort.substring(1, end)
                val p = hostPort.substring(end + 1)
                if (p.isNotEmpty()) {
                    if (!p.startsWith(":")) return null
                    port = p.substring(1).toIntOrNull() ?: return null
                }
            } else {
                val c = hostPort.lastIndexOf(':')
                if (c >= 0) {
                    // one colon = host:port; several = a bare IPv6 address (no port)
                    if (hostPort.count { it == ':' } == 1) {
                        host = hostPort.substring(0, c)
                        port = hostPort.substring(c + 1).toIntOrNull() ?: return null
                    } else host = hostPort
                } else host = hostPort
            }
            if (host.isEmpty() || host.contains(' ') || (port != null && port !in 1..65535)) return null
            return Auth(user, dec(host), port, path, qs, frag)
        }

        private fun truthy(v: String?) = v == "1" || v.equals("true", true)

        /**
         * Certificate pin in any common form -> 64-char lowercase hex, or "" when it is not a
         * usable SHA-256 pin (a garbage pin must never be enforced: it can only mismatch).
         * Accepts colon-hex, "SHA256:" prefix, spaces, comma lists (first pin) and base64.
         */
        fun pinNormalize(v: String): String {
            var s = v.trim().substringBefore(',').trim()
            if (s.startsWith("sha256:", true)) s = s.substring(7).trim()
            val hex = s.replace(":", "").replace(" ", "").lowercase()
            if (hex.length == 64 && hex.all { it in '0'..'9' || it in 'a'..'f' }) return hex
            return try {
                val b = java.util.Base64.getDecoder().decode(s.replace('-', '+').replace('_', '/'))
                if (b.size == 32) b.joinToString("") { "%02x".format(it) } else ""
            } catch (e: Exception) { "" }
        }
        private fun pin(v: String) = pinNormalize(v)

        /** Transport name as Xray 26 wants it; h2/http and splithttp became xhttp. */
        private fun normNet(n: Node, raw: String) {
            when (raw.lowercase()) {
                "", "tcp", "raw" -> n.net = "tcp"
                "splithttp" -> n.net = "xhttp"
                "h2", "http" -> { n.net = "xhttp"; if (n.mode.isEmpty()) n.mode = "stream-one" }
                else -> n.net = raw.lowercase()
            }
        }

        /** Read a share link. Null if it is not one we know. */
        fun parse(link0: String): Node? {
            val link = link0.trim().trimStart('\uFEFF')
            val low = link.lowercase()
            return try {
                when {
                    low.startsWith("vmess://") -> vmess(link)
                    low.startsWith("vless://") || low.startsWith("trojan://") -> std(link)
                    low.startsWith("ss://") -> ss(link)
                    low.startsWith("hysteria2://") || low.startsWith("hy2://") -> hy2(link)
                    low.startsWith("wireguard://") || low.startsWith("wg://") -> wg(link)
                    low.startsWith("slipnet://") -> slipnet(link)
                    low.startsWith("rexdns://") -> rexdns(link)
                    low.startsWith("rexssh://") -> rexssh(link)
                    low.startsWith("ovpn://") -> ovpnConf(b64(link.substringAfter("://").substringBefore('#')) ?: return null, dec(link.substringAfter('#', "")))
                    Lock.isLockedLink(link) -> if (Lock.isLegacyLink(link) || Lock.verified != true) {
                        // Legacy old-version file, or not the original-signature APK:
                        // never decrypt. Keep only the sealed blob + display name; connecting is refused.
                        Node().also { it.type = "locked"; it.lockBlob = link.substringBefore('#'); it.name = dec(link.substringAfter('#', ""))
                            it.lockWhy = if (Lock.isLegacyLink(link)) Lock.LEGACY_WHY else Lock.ORIGINAL_WHY }
                    } else Lock.open(link)?.let { o -> parse(o.optString("l"))?.also { n -> if (n.locked) return null; n.lockBlob = link.substringBefore('#'); n.lock = o } }
                        ?: Node().also { it.type = "locked"; it.lockBlob = link.substringBefore('#'); it.name = dec(link.substringAfter('#', "")); it.lockWhy = Lock.LEGACY_WHY }
                    low.startsWith("socks://") || low.startsWith("socks5://") || low.startsWith("socks5h://") ||
                        low.startsWith("http://") || low.startsWith("https://") -> proxy(link)
                    low.startsWith("udpcustom://") -> udpLine(link.substringAfter("://").substringBefore('#'), dec(link.substringAfter('#', "")))
                    !link.contains("://") && link.contains('@') -> udpLine(link, "")
                    else -> null
                }
            } catch (e: Exception) { null }
        }

        private fun vmess(link: String): Node? {
            val body = link.substringAfter("://")
            val j = JSONObject(b64(body.substringBefore('#').substringBefore('?')) ?: return null)
            val n = Node()
            n.type = "vmess"
            n.name = j.optString("ps").ifEmpty { dec(body.substringAfter('#', "")) }
            n.addr = j.optString("add")
            n.port = j.optString("port").toIntOrNull() ?: 443
            n.id = j.optString("id")
            n.method = j.optString("scy", "auto").ifEmpty { "auto" }
            n.mode = j.optString("mode")
            normNet(n, j.optString("net", "tcp"))
            n.headerType = j.optString("type").let { if (it == "none") "" else it }
            n.host = j.optString("host")
            n.path = j.optString("path")
            n.sec = when (j.optString("tls").lowercase()) { "tls" -> "tls"; "reality" -> "reality"; else -> "none" }
            n.sni = j.optString("sni")
            n.alpn = j.optString("alpn")
            n.fp = j.optString("fp")
            n.pcs = pin(j.optString("pcs"))
            n.insecure = truthy(j.optString("allowInsecure")) || truthy(j.optString("insecure"))
            n.seed = j.optString("seed")
            n.pbk = j.optString("pbk"); n.sid = j.optString("sid"); n.spx = j.optString("spx")
            if (n.addr.isEmpty() || n.id.isEmpty() || n.port !in 1..65535) return null
            return n
        }

        private fun std(link: String): Node? {
            val scheme = link.substringBefore("://").lowercase()
            val a = authority(link.substringAfter("://")) ?: return null
            val n = Node()
            n.type = scheme
            n.id = dec(a.user)
            n.addr = a.host
            n.port = a.port ?: 443
            n.name = dec(a.fragment)
            val q = query(a.query)
            fun g(k: String) = q[k] ?: ""
            n.flow = g("flow")
            n.sec = g("security").lowercase().let { if (it in setOf("tls", "reality", "none")) it else if (n.type == "trojan") "tls" else "none" }
            n.sni = g("sni").ifEmpty { g("peer") }
            n.fp = g("fp")
            n.alpn = g("alpn")
            n.pbk = g("pbk").ifEmpty { g("publicKey") }
            n.sid = g("sid").ifEmpty { g("shortId") }
            n.spx = g("spx").ifEmpty { g("spiderX") }
            n.pcs = pin(g("pcs").ifEmpty { g("pinSHA256") })
            n.insecure = truthy(q["allowInsecure"]) || truthy(q["insecure"])
            n.mode = g("mode")
            normNet(n, g("type").ifEmpty { g("network") })
            n.host = g("host").ifEmpty { if (n.net == "grpc") g("authority") else "" }
            n.path = if (n.net == "grpc") g("serviceName").ifEmpty { g("path") } else g("path")
            n.headerType = g("headerType").let { if (it == "none") "" else it }
            n.seed = g("seed")
            n.extra = g("extra")
            if (n.type == "vless") n.venc = g("encryption").ifEmpty { "none" }
            if (n.id.isEmpty()) return null
            return n
        }

        /** socks://base64(user:pass)@host:port#name (v2rayNG), socks5://user:pass@…, http(s)://user:pass@host:port#name */
        private fun proxy(link: String): Node? {
            val scheme = link.substringBefore("://").lowercase()
            val a = authority(link.substringAfter("://")) ?: return null
            val n = Node()
            n.type = if (scheme == "http" || scheme == "https") "http" else "socks"
            n.addr = a.host
            n.port = a.port ?: return null
            if (a.path.trim('/').isNotEmpty()) return null   // a web / subscription link, not a proxy
            val ui = a.user
            n.id = if (ui.isEmpty()) "" else if (ui.contains(':')) ui.split(':').joinToString(":") { dec(it) }
                   else (b64(dec(ui))?.takeIf { it.contains(':') } ?: dec(ui))
            val q = query(a.query)
            n.sec = if (scheme == "https" || q["security"]?.lowercase() == "tls") "tls" else "none"
            n.sni = q["sni"] ?: ""
            n.insecure = truthy(q["allowInsecure"]) || truthy(q["insecure"])
            n.pcs = pin(q["pcs"] ?: q["pinSHA256"] ?: "")
            n.name = dec(a.fragment)
            return n
        }

        /** hysteria2://user:pass@host:443[,20000-30000]/?sni=&insecure=&pinSHA256=&obfs=salamander&obfs-password=#name */
        private fun hy2(link: String): Node? {
            val n = Node()
            n.type = "hy2"
            n.sec = "tls"   // always TLS: lets the self-signed pin fetch (Core.pinned) run for insecure=1 links
            var b = link.substringAfter("://")
            if (b.contains('#')) { n.name = dec(b.substringAfter('#')); b = b.substringBefore('#') }
            val qs = if (b.contains('?')) b.substringAfter('?') else ""
            b = b.substringBefore('?').trimEnd('/')
            val q = query(qs)
            val at = b.lastIndexOf('@')
            val hp: String
            if (at >= 0) {
                n.id = b.substring(0, at).split(':').joinToString(":") { dec(it) }
                hp = b.substring(at + 1)
            } else {
                n.id = q["auth"] ?: return null   // auth in the query instead of the userinfo
                hp = b
            }
            val ports: String
            if (hp.startsWith("[")) {
                val end = hp.indexOf(']')
                if (end < 0) return null
                n.addr = hp.substring(1, end); ports = hp.substring(end + 1).removePrefix(":").ifEmpty { "443" }
            } else { n.addr = dec(hp.substringBefore(':')); ports = hp.substringAfter(':', "443") }
            val clean = ports.replace(" ", "")
            val first = clean.split(',').first()
            n.port = first.substringBefore('-').toIntOrNull() ?: return null
            if (n.port !in 1..65535) return null
            n.hop = clean.split(',').drop(1).joinToString(",").ifEmpty { if (first.contains('-')) first else "" }
                .ifEmpty { (q["mport"] ?: "").replace(" ", "") }   // v2rayNG writes port hopping as ?mport=
            if (n.hop.isNotEmpty() && !Regex("^[0-9,-]+$").matches(n.hop)) return null
            n.sni = q["sni"] ?: q["peer"] ?: ""
            n.insecure = truthy(q["insecure"]) || truthy(q["allowInsecure"])
            n.pcs = pin(q["pinSHA256"] ?: q["pcs"] ?: "")
            if ((q["obfs"] ?: "") == "salamander" || q["obfs-password"] != null) n.obfs = q["obfs-password"] ?: ""
            n.fp = q["fp"] ?: ""
            n.alpn = q["alpn"] ?: ""
            if (n.addr.isEmpty() || n.id.isEmpty()) return null
            return n
        }

        /** wireguard://privatekey@host:port?publickey=&address=&presharedkey=&mtu=#name */
        private fun wg(link: String): Node? {
            val a = authority(link.substringAfter("://")) ?: return null
            val n = Node()
            n.type = "wg"
            n.id = dec(a.user)
            n.addr = a.host
            n.port = a.port ?: 51820
            n.name = dec(a.fragment)
            val q = query(a.query)
            fun g(vararg ks: String) = ks.firstNotNullOfOrNull { q[it] } ?: ""
            n.pbk = g("publickey", "publicKey")
            n.wgIp = g("address", "ip")
            n.psk = g("presharedkey", "presharedKey")
            n.mtu = g("mtu").toIntOrNull()?.takeIf { it in 576..9000 } ?: 1420
            n.reserved = g("reserved")
            n.wgKeep = g("keepalive", "keepAlive", "persistentKeepalive").toIntOrNull()?.coerceIn(0, 3600) ?: 0
            if (n.id.isEmpty() || n.pbk.isEmpty()) return null
            return n
        }

        /** SSH over SlowDNS (DNSTT), VayDNS or Slipstream. */
        val DNS = linkedMapOf("dnstt" to "SlowDNS", "vay" to "VayDNS", "slip" to "Slipstream")
        /** Every DNS tunnel type: the SSH ones and V2Ray + DNS (VLESS inside dnstt). */
        val TUNNELS = LinkedHashMap(DNS).also { it["v2dns"] = "V2Ray + DNS" }
        /** VayDNS query length when the config does not set one: the longest a DNS name may be (fastest). */
        const val DEFAULT_QLEN = 253
        /** SlipNet writes its own app default (5000 ms) in every link; the engine's default is 400 ms. */
        private const val SLIPNET_KEEP = 5000
        val RTYPES = listOf("txt", "cname", "a", "aaaa", "mx", "ns", "srv", "caa", "null")

        /** SSH combinations from the WS / TLS / Proxy dropdowns (plain SSH = all "none"). */
        val SSH_MODES = linkedMapOf("ssh" to "SSH", "ws" to "SSH WS", "wstls" to "SSH WS TLS", "tls" to "SSH TLS",
            "proxy" to "SSH Proxy", "proxytls" to "SSH Proxy TLS", "wsproxy" to "SSH WS Proxy", "wsproxytls" to "SSH WS Proxy TLS")
        val SSH_WS_MODES = setOf("ws", "wstls", "wsproxy", "wsproxytls")
        val SSH_TLS_MODES = setOf("wstls", "tls", "proxytls", "wsproxytls")
        val SSH_PROXY_MODES = setOf("proxy", "proxytls", "wsproxy", "wsproxytls")
        fun sshDefaultPort(mode: String) = when (mode) { "ws", "wsproxy" -> 80; "ssh", "proxy" -> 22; else -> 443 }
        /** Dropdown choices (WS, TLS, Proxy) -> mode key. */
        fun sshModeFor(ws: Boolean, tls: Boolean, proxy: Boolean): String = when {
            ws && tls && proxy -> "wsproxytls"; ws && proxy -> "wsproxy"; tls && proxy -> "proxytls"
            ws && tls -> "wstls"; ws -> "ws"; tls -> "tls"; proxy -> "proxy"; else -> "ssh"
        }
        /** Mode key -> dropdown choices (WS, TLS, Proxy). */
        fun sshParts(mode: String): Triple<Boolean, Boolean, Boolean> =
            Triple(mode in SSH_WS_MODES, mode in SSH_TLS_MODES, mode in SSH_PROXY_MODES)

        /**
         * Payload decides WebSocket (injector style, no WS button): a written payload
         * means WS is on by itself; an empty payload means no WebSocket.
         */
        fun sshWsAuto(payload: String): Boolean = payload.isNotBlank()

        /** Mode key after applying the payload-decides-WS rule to [mode] (TLS/Proxy kept). */
        fun sshModeWithPayload(mode: String, payload: String): String {
            val (_, tls, proxy) = sshParts(mode)
            return sshModeFor(sshWsAuto(payload), tls, proxy)
        }

        /**
         * Default WS payload shown in the editor for an old WS config that had no payload
         * (it used the built-in upgrade request with its saved path/Host). Folding path/Host
         * into a visible payload keeps its WS behavior under the payload-decides-WS rule —
         * deleting the payload is how the user turns WS off.
         */
        fun sshDefaultPayload(path: String, host: String): String =
            "GET " + path.ifEmpty { "/" } + " [protocol][crlf]Host: " + host.ifEmpty { "[host]" } +
                "[crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf][crlf]"

        /**
         * rexssh://<mode>/<user>:<pass>@<host>:<port>?proxy=<phost>:<pport>&path=/&host=&sni=&payload=&raw=1&insecure=1&hk=#name
         * Parsed by hand (no android.net.Uri) so it is unit-testable on the JVM.
         */
        private fun rexssh(link: String): Node? {
            var b = link.substringAfter("://")
            val n = Node()
            n.type = "ssh"
            if (b.contains('#')) { n.name = dec(b.substringAfter('#')); b = b.substringBefore('#') }
            val qs = if (b.contains('?')) b.substringAfter('?') else ""
            b = b.substringBefore('?')
            val slash = b.indexOf('/')
            if (slash < 0) return null
            n.sshMode = b.substring(0, slash).lowercase()
            if (n.sshMode !in SSH_MODES) return null
            val rest = b.substring(slash + 1)
            val at = rest.lastIndexOf('@')
            if (at < 0) return null
            val ui = rest.substring(0, at)
            val colon = ui.indexOf(':')
            if (colon <= 0 || colon == ui.length - 1) return null
            n.id = dec(ui.substring(0, colon)) + ":" + dec(ui.substring(colon + 1))
            val hp = rest.substring(at + 1)
            if (hp.startsWith("[")) {
                val end = hp.indexOf(']')
                if (end < 0) return null
                n.addr = hp.substring(1, end)
                n.port = hp.substring(end + 1).removePrefix(":").toIntOrNull() ?: sshDefaultPort(n.sshMode)
            } else {
                n.addr = dec(hp.substringBeforeLast(':').ifEmpty { hp })
                n.port = hp.substringAfterLast(':', "").toIntOrNull() ?: sshDefaultPort(n.sshMode)
            }
            if (n.addr.isEmpty() || n.port !in 1..65535) return null
            val q = qs.split('&').filter { it.contains('=') }.associate { it.substringBefore('=') to dec(it.substringAfter('=')) }
            q["proxy"]?.let { px ->
                if (px.startsWith("[")) { n.proxyHost = px.substring(1, px.indexOf(']').coerceAtLeast(1)); n.proxyPort = px.substringAfter("]:", "8080").toIntOrNull() ?: 8080 }
                else { n.proxyHost = px.substringBeforeLast(':'); n.proxyPort = px.substringAfterLast(':', "8080").toIntOrNull() ?: 8080 }
            }
            n.path = q["path"]?.ifEmpty { "/" } ?: "/"
            n.host = q["host"] ?: ""
            n.sni = q["sni"] ?: ""
            n.payload = q["payload"] ?: ""
            n.respStatus = q["resp"] ?: ""
            n.respPos = if (q["rpos"] == "pre_request") "pre_request" else "post_request"
            n.wsRaw = q["raw"] == "1"
            // No insecure param = cert not checked (default); only an explicit
            // insecure=0 in an old link asks for verification, and is preserved.
            n.insecure = q["insecure"] != "0"
            n.hostKey = q["hk"] ?: ""
            n.pcs = pin(q["pcs"] ?: q["pinSHA256"] ?: "")
            n.sec = if (n.sshMode in SSH_TLS_MODES) "tls" else "none"
            return n
        }

        /** slipnet:// link from panels / SlipGate (base64 of fields joined by |): the SSH-over-DNS kinds. */
        private fun slipnet(link: String): Node? {
            val f = (b64(link.substringAfter("://").substringBefore('#')) ?: return null).split('|')
            if (f.size < 20) return null
            val n = Node()
            n.type = when (f[2]) { "slipstream" -> "slip"; "vaydns" -> "vay"; "dnstt" -> "dnstt"; else -> return null }
            if (!f[1].endsWith("_ssh")) return null
            n.ns = f[3]
            n.res = (if (f[4].startsWith("https://")) f[4] else f[4].split(':').take(2).joinToString(":")).ifEmpty { "1.1.1.1:53" }
            if (n.res.startsWith("https://")) n.dnsMode = "doh"
            n.pbk = f[11]
            n.id = f[12] + ":" + f[13]
            n.addr = f[19].ifEmpty { f[3] }
            n.port = f[17].toIntOrNull() ?: 22
            if (n.type == "slip") { n.keep = f[6].toIntOrNull()?.takeIf { it != SLIPNET_KEEP }?.coerceIn(100, 65000) ?: 400; if (f[7] == "bbr" || f[7] == "dcubic") n.cc = f[7] }
            if (n.type == "vay") {
                // SlipNet's own field order: 42 = record type, 43 = query length (37 = short older links)
                (f.getOrNull(42)?.lowercase()?.takeIf { it in RTYPES } ?: f.getOrNull(37)?.lowercase()?.takeIf { it in RTYPES })?.let { n.rtype = it }
                f.getOrNull(43)?.toIntOrNull()?.takeIf { it in 30..253 }?.let { n.qlen = it }
            }
            n.name = dec(link.substringAfter('#', "")).ifEmpty { f[12] + " · " + DNS[n.type] }
            if (n.ns.isEmpty() || f[12].isEmpty()) return null
            return n
        }

        /** Our own link: rexdns://dnstt/user:pass@server?ns=&res=&pubkey=#name */
        private fun rexdns(link: String): Node? {
            var b = link.substringAfter("://")
            val n = Node()
            n.name = dec(b.substringAfter('#', ""))
            b = b.substringBefore('#')
            val qs = b.substringAfter('?', "")
            b = b.substringBefore('?')
            val slash = b.indexOf('/')
            if (slash < 0) return null
            n.type = b.substring(0, slash).lowercase()
            if (n.type !in TUNNELS) return null
            val rest = b.substring(slash + 1)
            val at = rest.lastIndexOf('@')
            if (at < 0) return null
            n.id = rest.substring(0, at).split(':').joinToString(":") { dec(it) }
            n.addr = dec(rest.substring(at + 1)).trim('[', ']')
            val q = query(qs)
            fun g(k: String) = q[k] ?: ""
            n.ns = g("ns"); n.res = g("res").ifEmpty { "1.1.1.1:53" }; n.pbk = g("pubkey")
            n.dnsMode = g("mode").lowercase().let { if (it in setOf("udp", "dot", "doh")) it else "udp" }
            n.rtype = g("rt").lowercase().let { if (it in RTYPES) it else "txt" }
            n.qlen = (g("ql").toIntOrNull() ?: 0).coerceAtLeast(0); n.rps = (g("rps").toIntOrNull() ?: 0).coerceAtLeast(0)
            n.keep = g("ka").toIntOrNull()?.takeIf { it > 0 } ?: 400
            n.cc = g("cc").lowercase().let { if (it == "dcubic") it else "bbr" }
            n.authMode = truthy(q["auth"]); n.gso = truthy(q["gso"])
            n.fast = truthy(q["fe"]); n.par = (g("par").toIntOrNull() ?: 1).coerceIn(1, 4)
            n.port = g("port").toIntOrNull()?.takeIf { it in 1..65535 } ?: 443
            return if (n.ns.isEmpty() || n.id.isEmpty()) null else n
        }

        /** UDP Custom (HTTP Custom format): host:1-65535@user:pass, or host:36712@user:pass. */
        fun udpLine(line: String, name: String): Node? {
            val t = line.trim()
            val at = t.indexOf('@')
            if (at < 0) return null
            var hp = t.substring(0, at); var auth = t.substring(at + 1)
            // Older links were written the other way round (user:pass@host:port). The host side is the one
            // whose port part is a number or a range; a dotted username (user.name:pass@host:36712) is not a host.
            fun hostPort(x: String): Boolean {
                if (x.startsWith("[")) {
                    val e = x.indexOf(']')
                    if (e < 0) return false
                    val p = x.substring(e + 1).removePrefix(":")
                    return p.isEmpty() || p.toIntOrNull() != null || Regex("^\\d+-\\d+$").matches(p)
                }
                val h = x.substringBefore(':'); val p = x.substringAfter(':', "")
                return h.isNotEmpty() && !h.contains(' ') && (p.toIntOrNull() != null || Regex("^\\d+-\\d+$").matches(p))
            }
            if (!hostPort(hp) && hostPort(auth)) { val k = hp; hp = auth; auth = k }
            if (!auth.contains(':')) return null
            val n = Node()
            n.type = "udp"
            n.id = auth.split(':').joinToString(":") { dec(it) }
            if (n.id.substringBefore(':').isEmpty() || n.id.substringAfter(':', "").isEmpty()) return null
            val ps: String
            if (hp.startsWith("[")) {
                val e = hp.indexOf(']')
                if (e < 0) return null
                n.addr = hp.substring(1, e); ps = hp.substring(e + 1).removePrefix(":")
            } else { n.addr = dec(hp.substringBefore(':')); ps = hp.substringAfter(':', "") }
            n.port = if (ps.isEmpty() || ps.contains('-')) 36712 else ps.toIntOrNull()?.takeIf { it in 1..65535 } ?: return null   // a range = any port; panels listen on 36712
            if (n.addr.isEmpty() || n.addr.contains(' ')) return null
            n.name = name.ifEmpty { n.id.substringBefore(':') + " · UDP Custom" }
            return n
        }

        /** A WireGuard .conf ([Interface] + [Peer]). Only the first peer is used (one tunnel, full route). */
        fun wgConf(t0: String, name: String = "WireGuard"): Node? {
            val t = t0.trimStart('\uFEFF')
            if (!t.contains("[Interface]", true) || !t.contains("[Peer]", true)) return null
            val n = Node()
            n.type = "wg"
            n.name = name
            var sec = ""
            var peers = 0
            for (l0 in t.lines()) {
                val l = l0.trim()
                if (l.startsWith("[")) { sec = l.lowercase(); if (sec == "[peer]") peers++; continue }
                if (l.isEmpty() || l.startsWith("#") || l.startsWith(";") || !l.contains('=')) continue
                val k = l.substringBefore('=').trim().lowercase()
                val v = l.substringAfter('=').substringBefore(" #").substringBefore(" ;").trim()
                if (sec == "[interface]") when (k) {
                    "privatekey" -> n.id = v
                    "address" -> n.wgIp = listOf(n.wgIp, v).filter { it.isNotEmpty() }.joinToString(",")
                    "mtu" -> n.mtu = v.toIntOrNull()?.takeIf { it in 576..9000 } ?: 1420
                    "reserved" -> n.reserved = v.replace(" ", "")
                }
                if (sec == "[peer]" && peers == 1) when (k) {
                    "publickey" -> n.pbk = v; "presharedkey" -> n.psk = v
                    "persistentkeepalive" -> n.wgKeep = v.toIntOrNull()?.coerceIn(0, 3600) ?: 0
                    "endpoint" -> {
                        if (v.startsWith("[")) {
                            val e = v.indexOf(']')
                            if (e >= 0) { n.addr = v.substring(1, e); n.port = v.substring(e + 1).removePrefix(":").toIntOrNull() ?: 51820 }
                        } else if (v.count { it == ':' } == 1) {
                            n.addr = v.substringBeforeLast(':'); n.port = v.substringAfterLast(':').toIntOrNull() ?: 51820
                        } else n.addr = v
                    }
                }
            }
            if (n.id.isEmpty() || n.pbk.isEmpty() || n.addr.isEmpty() || n.port !in 1..65535) return null
            return n
        }

        private fun ss(link: String): Node? {
            val n = Node()
            n.type = "ss"
            var body = link.substringAfter("://")
            val hash = body.indexOf('#')
            if (hash >= 0) { n.name = dec(body.substring(hash + 1)); body = body.substring(0, hash) }
            val q = query(body.substringAfter('?', ""))
            body = body.substringBefore('?')
            val at = body.lastIndexOf('@')
            val (ui, hp) = if (at >= 0) {
                val user = dec(body.substring(0, at))
                (if (user.contains(':')) user else b64(user) ?: return null) to body.substring(at + 1).substringBefore('/')
            } else {
                // legacy form: the whole method:password@host:port is base64 (which may itself contain '/')
                val all = b64(body) ?: return null
                val a = all.lastIndexOf('@')
                if (a < 0) return null
                all.substring(0, a) to all.substring(a + 1)
            }
            n.method = ui.substringBefore(':')
            n.id = ui.substringAfter(':', "")
            if (hp.startsWith("[")) {
                val e = hp.indexOf(']')
                if (e < 0) return null
                n.addr = hp.substring(1, e)
                n.port = hp.substring(e + 1).removePrefix(":").toIntOrNull() ?: return null
            } else {
                n.addr = dec(hp.substringBeforeLast(':'))
                n.port = hp.substringAfterLast(':', "").toIntOrNull() ?: return null
            }
            // SIP003 plugin and Xray-style transport params: kept, so sharing the config loses nothing.
            n.plugin = q["plugin"] ?: ""
            n.mode = q["mode"] ?: ""
            normNet(n, q["type"] ?: q["network"] ?: "")
            n.sec = (q["security"] ?: "").lowercase().let { if (it in setOf("tls", "reality")) it else "none" }
            n.sni = q["sni"] ?: q["peer"] ?: ""
            n.fp = q["fp"] ?: ""; n.alpn = q["alpn"] ?: ""
            n.pcs = pin(q["pcs"] ?: q["pinSHA256"] ?: "")
            n.insecure = truthy(q["allowInsecure"]) || truthy(q["insecure"])
            n.host = q["host"] ?: ""
            n.path = if (n.net == "grpc") q["serviceName"] ?: q["path"] ?: "" else q["path"] ?: ""
            n.headerType = (q["headerType"] ?: "").let { if (it == "none") "" else it }
            n.seed = q["seed"] ?: ""
            if (n.method.isEmpty() || n.id.isEmpty() || n.addr.isEmpty() || n.port !in 1..65535) return null
            return n
        }

        /** An OpenVPN .ovpn file (as the panel gives it): kept whole, run as it is. Name from its first comment line. */
        fun ovpnConf(text: String, name: String): Node? {
            val t = text.trimStart('\uFEFF').replace("\r", "")
            val ls = t.lines().map { it.trim() }
            fun dir(l: String) = l.trimStart('-').substringBefore(' ').substringBefore('\t').lowercase()
            val rem = ls.firstOrNull { dir(it) == "remote" }?.split(Regex("\\s+")) ?: return null
            if (!(t.contains("<ca>", true) || ls.any { dir(it) == "ca" }) ||
                ls.none { dir(it) in setOf("client", "tls-client", "pull") && it.trimStart('-').split(Regex("\\s+")).size == 1 }) return null
            val n = Node()
            n.type = "ovpn"
            n.extra = t.trim() + "\n"
            val px = ls.firstOrNull { dir(it) == "http-proxy" }?.split(Regex("\\s+"))
            n.addr = (px?.getOrNull(1) ?: rem.getOrNull(1) ?: "").trim('[', ']')
            n.port = (px?.getOrNull(2) ?: rem.getOrNull(2))?.toIntOrNull()?.takeIf { it in 1..65535 } ?: 1194
            val proto = (rem.getOrNull(3) ?: ls.firstOrNull { dir(it) == "proto" }?.substringAfter("proto ")?.trim() ?: "udp").lowercase()
            n.net = if (proto.startsWith("tcp") || px != null) "tcp" else "udp"
            n.name = name.ifEmpty { ls.firstOrNull { it.startsWith("#") && it.length > 2 }?.trimStart('#', ' ')?.take(60) ?: ("OpenVPN " + n.addr) }
            return if (n.addr.isEmpty()) null else n
        }

        private fun ovDir(l: String) = l.trim().trimStart('-').substringBefore(' ').substringBefore('\t').lowercase()

        /** The .ovpn asks for a login (a bare "auth-user-pass" line, or an inline block). Pure, unit-tested. */
        fun ovpnNeedsAuth(text: String): Boolean = text.contains("<auth-user-pass>", true) ||
            text.lines().any { ovDir(it) == "auth-user-pass" }

        /** Username / password saved inside the file (inline <auth-user-pass> block), or null. */
        fun ovpnCreds(text: String): Pair<String, String>? {
            val m = Regex("(?is)<auth-user-pass>\\s*\\n(.*?)</auth-user-pass>").find(text.replace("\r", "")) ?: return null
            val ls = m.groupValues[1].lines().map { it.trimEnd() }.filter { it.isNotEmpty() }
            val u = ls.getOrNull(0) ?: return null
            return u to (ls.getOrNull(1) ?: "")
        }

        /** The file without any saved login (no inline block); a bare auth-user-pass line stays. */
        fun ovpnStripCreds(text: String): String =
            text.replace("\r", "").replace(Regex("(?is)\\n?<auth-user-pass>.*?</auth-user-pass>\\n?"), "\n").trimEnd() + "\n"

        /** The file with this login saved inside it (empty user = no saved login). */
        fun ovpnWithCreds(text: String, user: String, pass: String): String {
            var t = ovpnStripCreds(text)
            if (user.isEmpty()) return t
            if (t.lines().none { ovDir(it) == "auth-user-pass" }) t = t.trimEnd() + "\nauth-user-pass\n"
            return t.trimEnd() + "\n<auth-user-pass>\n" + user + "\n" + pass + "\n</auth-user-pass>\n"
        }

        /** What the engine gets: no saved login, and one bare auth-user-pass when a login is needed. */
        fun ovpnForEngine(text: String): String {
            val needs = ovpnNeedsAuth(text)
            val body = ovpnStripCreds(text).lines().filterNot { ovDir(it) == "auth-user-pass" }.joinToString("\n").trimEnd()
            return body + "\n" + (if (needs) "auth-user-pass\n" else "")
        }

        /** All links in a text (one per line), or in its base64 form (subscriptions). */
        fun parseMany(text: String): List<Node> {
            try { ovpnConf(text, "")?.let { return listOf(it) } } catch (e: Exception) { }
            try { wgConf(text)?.let { return listOf(it) } } catch (e: Exception) { }
            var t = text.trim()
            if (!t.contains("://")) {
                val direct = t.lines().mapNotNull { try { udpLine(it, "") } catch (e: Exception) { null } }
                if (direct.isNotEmpty()) return direct
                t = b64(t) ?: return listOf()
            }
            val out = mutableListOf<Node>()
            for (line in t.split('\n', '\r')) {
                val l = line.trim()
                if (l.isEmpty()) continue
                // Several links on one line are space separated; one link keeps its spaces (a literal name).
                val parts = if (l.split("://").size > 2) l.split(' ', '\t') else listOf(l)
                for (part in parts) {
                    if (part.contains("://") || (part.contains('@') && part.contains(':')))
                        try { parse(part)?.let { out.add(it) } } catch (e: Exception) { }
                }
            }
            return out
        }
    }
}

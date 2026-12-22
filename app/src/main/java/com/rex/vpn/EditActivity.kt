package com.rex.vpn

import android.os.Bundle
import android.text.Editable
import android.text.InputType
import android.text.TextWatcher
import android.view.Gravity
import android.widget.EditText
import android.widget.HorizontalScrollView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import java.util.UUID

/** Edit a config (or write a new one by hand). Host / SNI are free-form, NetMod / HTTP Custom style: any hostname may be entered. */
class EditActivity : Base() {
    private lateinit var n: Node
    private var pid: String? = null
    private var group = "default"
    private lateinit var pane: LinearLayout
    private val f = HashMap<String, EditText>()
    private lateinit var msg: TextView
    private var sshTouched = false   // SSH was already the protocol (keep its mode when re-picked)
    private var portBad = false      // port box present but empty/invalid at last read()
    private var udpBad = false       // UDP Custom line present but unparsable at last read()
    /** Number boxes holding something that is not a number at last read() (never silently ignored). */
    private val badNums = LinkedHashSet<String>()
    /** The "Link" line at the bottom: follows what is typed (it showed the old password before). */
    private var linkView: TextView? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        pid = intent.getStringExtra("id")
        val p = pid?.let { id -> Store.profiles(this).firstOrNull { it.id == id } }
        n = p?.node ?: Node().also {
            val t = intent.getStringExtra("type") ?: "vless"
            if (t == "ssh" || t.startsWith("ssh:")) { it.type = "ssh"; it.sshMode = t.substringAfter(':', "ssh").ifEmpty { "ssh" }; it.port = Node.sshDefaultPort(it.sshMode); it.path = "/"; it.insecure = true }   // new SSH: all dropdowns none, empty payload, skip TLS verification ON by default
            else it.type = t
            if (it.type == "trojan") it.sec = "tls"; if (it.type == "udp") it.port = 36712; if (it.type == "ss") it.method = "2022-blake3-aes-128-gcm"; if (it.type == "wg") it.port = 51820
        }
        sshTouched = n.type == "ssh"
        // A locked profile whose blob does not open here parses to a sealed placeholder:
        // refuse by the saved link itself, never fall through to a fresh editable config.
        if (n.locked || (p != null && Lock.isLockedLink(p.link))) { toast("Locked config: it can't be edited"); finish(); return }
        group = p?.group ?: (intent.getStringExtra("group") ?: "default")

        val root = LinearLayout(this)
        root.orientation = LinearLayout.VERTICAL
        root.background = pageBg()
        val bar = LinearLayout(this)
        bar.gravity = Gravity.CENTER_VERTICAL
        bar.setPadding(dp(8), dp(12), dp(8), dp(8))
        bar.addView(top("✕") { finish() })
        bar.addView(label(if (p == null) "New config" else "Edit config", 18f, C.text, true).also { it.setPadding(dp(8), 0, 0, 0) }, lp(0, WRAP, 1f))
        val pi = Ico(this, "paste"); pi.background = press(0, dp(22).toFloat()); pi.setOnClickListener { pasteIn() }
        bar.addView(pi, lp(dp(44), dp(44)))
        bar.addView(top("✓") { save() })
        root.addView(bar)
        pane = LinearLayout(this)
        pane.orientation = LinearLayout.VERTICAL
        pane.setPadding(dp(16), 0, dp(16), dp(40))
        val sv = ScrollView(this)
        sv.addView(pane)
        root.addView(sv, lp(MATCH, 0, 1f))
        root.safeArea()
        setContentView(root)
        draw()
    }

    private fun top(t: String, go: () -> Unit): TextView {
        val v = label(t, 22f, C.accent, true)
        v.gravity = Gravity.CENTER
        v.background = press(0, dp(22).toFloat())
        v.setOnClickListener { go() }
        v.contentDescription = when (t) { "✕" -> "Close"; "✓" -> "Save"; else -> t }
        v.layoutParams = lp(dp(44), dp(44))
        return v
    }

    private fun read() {
        badNums.clear()
        fun g(k: String) = f[k]?.text?.toString()?.trim()
        fun num(k: String, title: String): Int? {
            val t = g(k) ?: return null
            if (t.isEmpty()) return null
            return t.toIntOrNull() ?: run { badNums.add(title); null }
        }
        fun raw(k: String) = f[k]?.text?.toString()   // passwords/payload are exact: never trimmed
        val oldAddr = n.addr; val oldPort = n.port; val oldSni = n.sni; val oldPcs = Node.pinNormalize(n.pcs)
        g("name")?.let { n.name = it }
        g("addr")?.let { n.addr = it }
        if (f.containsKey("port")) { val v = g("port")?.toIntOrNull(); portBad = v == null; v?.let { n.port = it } }
        // id is a password (trojan/ss/hy2) or user:password (socks/http/DNS-SSH) for these: keep it exact.
        // UUIDs and keys (vless/vmess/v2dns/wg) are trimmed, pasted spaces and all.
        // SSH uses the same single user:password field; split on the FIRST colon only,
        // so a password may itself contain colons. Username is trimmed, password exact.
        if (n.type == "ssh") raw("id")?.let { v ->
            n.id = if (v.contains(':')) v.substringBefore(':').trim() + ":" + v.substringAfter(':') else v.trim()
        }
        else if (n.type in setOf("trojan", "ss", "hy2", "socks", "http", "dnstt", "vay", "slip")) raw("id")?.let { n.id = it } else g("id")?.let { n.id = it }
        g("method")?.let { n.method = it }
        g("flow")?.let { n.flow = it }
        g("venc")?.let { n.venc = it.ifEmpty { "none" } }
        g("path")?.let { n.path = it }
        g("host")?.let { n.host = it }
        g("sni")?.let { n.sni = it }
        g("fp")?.let { n.fp = it }
        g("alpn")?.let { n.alpn = it }
        g("pbk")?.let { n.pbk = it }
        g("sid")?.let { n.sid = it }
        g("obfs")?.let { n.obfs = it }
        g("hop")?.let { n.hop = it.replace(" ", "") }
        g("pcs")?.let { n.pcs = Node.pinNormalize(it) }
        // Address/port/SNI changed but pin untouched: the old pin belongs to the old server.
        if ((n.addr != oldAddr || n.port != oldPort || n.sni != oldSni) && Node.pinNormalize(n.pcs) == oldPcs) n.pcs = ""
        g("wgip")?.let { n.wgIp = it }
        g("psk")?.let { n.psk = it }
        num("mtu", "MTU")?.let { n.mtu = it }
        g("ns")?.let { n.ns = it }
        g("res")?.let { n.res = it.ifEmpty { "1.1.1.1:53" } }
        num("ql", "Query length")?.let { n.qlen = it }
        num("rps", "Query rate limit")?.let { n.rps = it }
        num("keep", "Keep-alive interval")?.let { n.keep = it }
        g("proxyhost")?.let { n.proxyHost = it }
        num("proxyport", "Proxy port")?.let { if (it in 1..65535) n.proxyPort = it else badNums.add("Proxy port") }
        raw("payload")?.let { n.payload = it }
        g("mode")?.let { n.mode = it }
        g("spx")?.let { n.spx = it }
        g("extra")?.let { n.extra = it }
        // SSH raw / host-key fingerprint / insecure have no editor fields any more:
        // values from an old link stay on the node untouched and are saved back as-is.
        g("plugin")?.let { n.plugin = it }
        g("reserved")?.let { n.reserved = it.replace(" ", "") }
        num("wgkeep", "Persistent keepalive")?.let { if (it in 0..3600) n.wgKeep = it else badNums.add("Persistent keepalive (0–3600)") }
        g("headertype")?.let { n.headerType = if (it == "none") "" else it }
        g("seed")?.let { n.seed = it }
        if (f.containsKey("udpline")) {
            val m = g("udpline")?.takeIf { it.isNotEmpty() }?.let { Node.parseMany(it).firstOrNull { x -> x.type == "udp" } }
            udpBad = m == null   // a cleared/broken line must not silently keep the old server at save
            m?.let { n.addr = it.addr; n.port = it.port; n.id = it.id }
        }
    }

    private fun title(t: String, compact: Boolean = false, highlight: Boolean = false) =
        pane.addView(label(t, 13f, if (highlight) C.accent else C.text, true)
            .also { it.setPadding(dp(4), dp(if (compact) 9 else 14), 0, dp(if (compact) 4 else 5)) })
    private fun note(t: String) = pane.addView(label(t, 12f, C.muted).also { it.setPadding(dp(4), dp(4), 0, 0) })

    /** [compact]/[highlight] are the NetMod spacing/highlight (SSH editor, Address+Port pair); defaults keep other fields as before. */
    private fun field(k: String, title: String, v: String, num: Boolean = false, hint: String = "",
                      compact: Boolean = false, highlight: Boolean = false, lines: Int = 1) {
        title(title, compact, highlight)
        val e = input(hint, v, if (num) InputType.TYPE_CLASS_NUMBER else InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS)
        if (compact) e.setPadding(dp(12), dp(9), dp(12), dp(9))
        if (highlight) e.background = glass(C.sel, dp(12).toFloat(), C.accent, 2)
        if (lines > 1) e.minLines = lines
        f[k] = e
        pane.addView(e)
    }

    /** One box with the current choice; tap it to pick another (like a dropdown). */
    private fun choice(title: String, opts: List<Pair<String, String>>, cur: String, compact: Boolean = false, set: (String) -> Unit) {
        title(title, compact)
        val r = LinearLayout(this)
        r.gravity = Gravity.CENTER_VERTICAL
        r.background = press(C.card, dp(12).toFloat(), C.line, 1)
        r.setPadding(dp(14), dp(if (compact) 10 else 13), dp(14), dp(if (compact) 10 else 13))
        r.addView(label(opts.firstOrNull { it.first == cur }?.second ?: cur, 15f, C.text), lp(0, WRAP, 1f))
        val chev = label("⌄", 26f, C.accent, true)
        chev.gravity = Gravity.CENTER
        r.addView(chev, lp(dp(30), dp(30)))
        r.setOnClickListener {
            read()
            val names = opts.map { it.second }.toTypedArray()
            AlertDialog.Builder(this).setTitle(title)
                .setSingleChoiceItems(names, opts.indexOfFirst { it.first == cur }) { d, w -> d.dismiss(); set(opts[w].first); draw() }
                .show()
        }
        pane.addView(r, lp(MATCH, WRAP))
    }

    /** A yes / no row with a switch. */
    private fun toggle(title: String, sub: String, on: Boolean, set: (Boolean) -> Unit) {
        val r = LinearLayout(this)
        r.gravity = Gravity.CENTER_VERTICAL
        r.setPadding(dp(4), dp(14), dp(4), dp(4))
        val c = LinearLayout(this)
        c.orientation = LinearLayout.VERTICAL
        c.addView(label(title, 14f, C.text, true))
        c.addView(label(sub, 12f, C.muted))
        r.addView(c, lp(0, WRAP, 1f))
        val sw = LinearLayout(this)
        sw.gravity = if (on) Gravity.END else Gravity.START
        sw.background = box(if (on) C.accent else C.line, dp(12).toFloat())
        sw.setPadding(dp(3), dp(3), dp(3), dp(3))
        sw.addView(android.view.View(this).also { it.background = box(-0x1, dp(9).toFloat()) }, lp(dp(18), dp(18)))
        r.addView(sw, lp(dp(44), dp(24)))
        r.setOnClickListener { read(); set(!on); draw() }
        pane.addView(r, lp(MATCH, WRAP))
    }

    /** Quick picks under a field. */
    private fun picks(k: String, vals: List<String>, multi: Boolean = false) {
        val hs = HorizontalScrollView(this)
        hs.isHorizontalScrollBarEnabled = false
        val r = LinearLayout(this)
        r.setPadding(0, dp(6), 0, 0)
        for (v in vals) {
            val cur = f[k]?.text?.toString()?.split(',')?.map { it.trim() }?.filter { it.isNotEmpty() } ?: listOf()
            val c = chip(v, if (multi) v in cur else f[k]?.text?.toString() == v)
            c.setOnClickListener {
                if (!multi) { f[k]?.setText(v); return@setOnClickListener }
                val now = f[k]?.text?.toString()?.split(',')?.map { it.trim() }?.filter { it.isNotEmpty() }?.toMutableList() ?: mutableListOf()
                if (v in now) { if (now.size > 1) now.remove(v) } else now.add(v)
                f[k]?.setText(now.joinToString(", "))
                read(); draw()
            }
            r.addView(c, lp(WRAP, WRAP).also { it.marginEnd = dp(6) })
        }
        hs.addView(r)
        pane.addView(hs)
    }

    private fun draw() {
        pane.removeAllViews()
        f.clear()
        linkView = null
        if (n.type == "ovpn") { drawOvpn(); return }
        choice("Protocol", listOf("vless" to "VLESS", "vmess" to "VMess", "trojan" to "Trojan", "ss" to "Shadowsocks", "socks" to "SOCKS5", "http" to "HTTP proxy", "hy2" to "Hysteria2", "wg" to "WireGuard", "udp" to "UDP Custom",
            "ssh" to "SSH (WS/TLS/PROXY)",
            "dnstt" to "SSH · SlowDNS (DNSTT)", "vay" to "SSH · VayDNS", "slip" to "SSH · Slipstream", "v2dns" to "V2Ray + DNS"),
            if (n.type == "ssh") "ssh" else n.type, compact = n.type == "ssh") {
            val def = mapOf("wg" to 51820, "udp" to 36712, "socks" to 1080, "http" to 8080)
            if (it == "ssh") {
                if (!sshTouched) { n.sshMode = "ssh"; n.port = Node.sshDefaultPort("ssh"); n.insecure = true; sshTouched = true }   // new SSH config: payload empty = no WS, TLS/proxy none, skip TLS verification ON
                n.type = "ssh"
                n.sec = if (n.sshMode in Node.SSH_TLS_MODES) "tls" else "none"
                if (n.path.isEmpty()) n.path = "/"
            } else {
                val prev = n.type
                if (n.port == (def[prev] ?: 443) || (prev == "ssh" && n.port == Node.sshDefaultPort(n.sshMode))) n.port = def[it] ?: 443
                n.type = it
                if (it == "ss" && n.method in setOf("", "auto", "none")) n.method = "2022-blake3-aes-128-gcm"
                if (it == "vmess" && n.method !in setOf("auto", "aes-128-gcm", "chacha20-poly1305", "none")) n.method = "auto"
                if (it == "trojan" && prev != "trojan" && n.sec == "none") n.sec = "tls"
            }
        }
        field("name", "Remarks", n.name, hint = "My server", compact = n.type == "ssh")
        // Ali: manual config banate waqt user:pass Remarks ke bilkul neeche.
        if (EditorStyle.credUnderRemarks(n.type)) credField()
        if (n.type in Node.TUNNELS) { drawUdp(); return }   // DNS tunnels: no address / port, the domain is enough
        if (n.type == "udp") { drawUdp(); return }   // UDP Custom: one paste line, no separate server/port
        if (n.type == "ssh") { addrPort(); drawSsh(); return }   // NetMod style: Address + Port side by side
        addrPort()   // same highlighted Address + Port pair for every protocol that has them
        if (n.type == "hy2" || n.type == "wg") { drawUdp(); return }
        when (n.type) {
            "vless" -> { field("id", "UUID", n.id); field("flow", "Flow (empty or xtls-rprx-vision)", n.flow); field("venc", "Encryption (none, or the VLESS Encryption key from your panel)", n.venc.ifEmpty { "none" }) }
            "socks", "http" -> { choice("Security", listOf("none" to "None", "tls" to "TLS"), n.sec) { n.sec = it }; if (n.sec == "tls") field("sni", "SNI (any host, empty = address)", n.sni) }
            "vmess" -> { field("id", "UUID", n.id); field("method", "Security (auto, aes-128-gcm, chacha20-poly1305, none)", n.method.ifEmpty { "auto" }) }
            "trojan" -> field("id", "Password", n.id)
            "ss" -> { field("method", "Method", n.method); field("id", "Password", n.id); field("plugin", "Plugin (SIP003, empty = none; kept for sharing)", n.plugin) }
        }
        if (n.type !in setOf("ss", "socks", "http")) {
            choice("Transport", listOf("tcp" to "TCP", "ws" to "WebSocket", "grpc" to "gRPC", "xhttp" to "XHTTP", "httpupgrade" to "HTTPUpgrade"), n.net) { n.net = it }
            if (n.net != "tcp") {
                field("path", if (n.net == "grpc") "Service name" else "Path", n.path, hint = if (n.net == "grpc") "grpc" else "/")
                if (n.net != "grpc") field("host", "Host (any host, empty = address)", n.host)
                if (n.net == "xhttp") { field("mode", "XHTTP mode (auto, packet-up, stream-up, stream-one)", n.mode); field("extra", "XHTTP extra (JSON, empty = none)", n.extra) }
                if (n.net == "grpc") field("mode", "gRPC mode (empty or multi)", n.mode)
            }
            if (n.net in setOf("tcp", "raw", "kcp") || n.headerType.isNotEmpty() || n.seed.isNotEmpty()) {
                field("headertype", "Header type (empty/none, http, wechat-video…)", n.headerType)
                if (n.net == "kcp" || n.seed.isNotEmpty()) field("seed", "KCP seed", n.seed)
            }
            // VMess links carry only tls on/off: offering Reality would silently drop it (and pbk/sid) at save.
            choice("Security", if (n.type == "vmess") listOf("none" to "None", "tls" to "TLS")
                else listOf("none" to "None", "tls" to "TLS", "reality" to "Reality"), n.sec) { n.sec = it }
            if (n.sec != "none") {
                field("sni", "SNI (any host, empty = address)", n.sni)
                field("fp", "Fingerprint (chrome, firefox, safari…)", n.fp.ifEmpty { "chrome" })
                if (n.sec == "tls") {
                    field("alpn", "ALPN (h2,http/1.1)", n.alpn)
                    if (n.type != "vmess") field("pcs", "Certificate pin SHA-256 (self-signed server)", n.pcs)
                }
                if (n.sec == "reality") { field("pbk", "Public key", n.pbk); field("sid", "Short ID", n.sid); field("spx", "SpiderX (empty = /)", n.spx) }
            }
            if (n.sec == "tls" && n.type in setOf("vless", "trojan"))
                toggle("Skip TLS verification", "For a self-signed server certificate: its fingerprint is fetched and pinned on first connect.", n.insecure) { n.insecure = it }
        }
        msg = label("", 13f, C.red)
        msg.setPadding(dp(4), dp(14), 0, 0)
        pane.addView(msg)
        val raw = label("", 11f, C.muted)
        raw.typeface = android.graphics.Typeface.MONOSPACE
        raw.setTextIsSelectable(true)
        raw.setPadding(dp(4), dp(14), 0, 0)
        raw.text = try { n.toLink() } catch (e: Exception) { "" }
        linkView = raw
        pane.addView(label("Link", 12f, C.muted).also { it.setPadding(dp(4), dp(16), 0, 0) })
        pane.addView(raw)
        watchFields()
        val b = button("✓  Save", true)
        b.setOnClickListener { save() }
        pane.addView(b, lp(MATCH, WRAP).also { it.topMargin = dp(18) })
    }

    /** user:pass directly under Remarks (Ali), same field/key as before for
     *  every protocol that has one; UDP Custom keeps its one paste line. */
    private fun credField() {
        when (n.type) {
            "ssh" -> field("id", "Username:password", n.id, hint = "user:password", compact = true, highlight = true)
            "socks", "http" -> field("id", "Username:password (empty = no login)", n.id, hint = "user:password", highlight = true)
            "hy2" -> field("id", "Password (user:password)", n.id, highlight = true)
            "udp" -> {
                val line = if (n.addr.isNotEmpty()) n.addr + ":" + n.port + "@" + n.id else ""
                field("udpline", "UDP Custom line", line, hint = "host:1-65535@user:pass", highlight = true)
            }
            else -> field("id", "SSH username:password", n.id, hint = "user:password", highlight = true)   // DNS tunnels
        }
    }

    /** Two compact fields side by side: wide host/address + numeric port (Address+Port, Proxy host+port). */
    private fun addrPortPair(k1: String, t1: String, v1: String, hint1: String,
                        k2: String, t2: String, v2: String, highlight: Boolean = false) {
        val row = LinearLayout(this)
        fun col(k: String, t: String, v: String, hint: String, num: Boolean, weight: Float): LinearLayout {
            val c = LinearLayout(this)
            c.orientation = LinearLayout.VERTICAL
            c.addView(label(t, 13f, if (highlight) C.accent else C.text, true)
                .also { it.setPadding(dp(4), dp(9), 0, dp(4)) })
            val e = input(hint, v, if (num) InputType.TYPE_CLASS_NUMBER
                else InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS)
            e.setPadding(dp(12), dp(9), dp(12), dp(9))
            if (highlight) e.background = glass(C.sel, dp(12).toFloat(), C.accent, 2)
            f[k] = e
            c.addView(e)
            row.addView(c, lp(0, WRAP, weight))
            return c
        }
        col(k1, t1, v1, hint1, false, 2.2f).also { it.setPadding(0, 0, dp(8), 0) }
        col(k2, t2, v2, "", true, 1f)
        pane.addView(row, lp(MATCH, WRAP))
    }

    /** Highlighted Address (wide) + Port pair, same design for SSH and every other protocol with addr/port. */
    private fun addrPort() =
        addrPortPair("addr", "Address", n.addr, "vpn.example.com", "port", "Port", n.port.toString(), highlight = true)

    /**
     * SSH (WS/TLS/PROXY), compact NetMod layout: Remarks / Address+Port are drawn above,
     * Username:password is drawn directly under Remarks above; then Payload, Response
     * status/position, Proxy type, TLS type, SNI. No helper text, and no Raw / host-key
     * fingerprint / Skip TLS verification fields: raw defaults off, the TLS certificate
     * is not checked (insecure=1 by default), and values already on an old config/link
     * are preserved untouched on save. There is NO WS button and no WS path / Host
     * header fields: the payload alone decides WebSocket — payload written = WS on by
     * itself, payload empty = no WS. An old WS config with no payload gets its saved
     * path/Host folded into a visible default payload, so it stays WS until the user
     * deletes the payload.
     */
    private fun drawSsh() {
        // Normalize to the payload-decides-WS rule before drawing.
        val (wasWs, tls0, proxy0) = Node.sshParts(n.sshMode)
        if (wasWs && n.payload.isBlank()) n.payload = Node.sshDefaultPayload(n.path, n.host)
        if (!wasWs && n.payload.isNotBlank()) {
            val m = Node.sshModeWithPayload(n.sshMode, n.payload)
            if (n.port == Node.sshDefaultPort(n.sshMode)) n.port = Node.sshDefaultPort(m)
            n.sshMode = m
        }
        field("payload", "Payload", n.payload, hint = "GET / [protocol][crlf]Host: [host][crlf]Upgrade: websocket[crlf][crlf]",
            compact = true, highlight = true, lines = 2)
        // A long payload wraps and the box grows downward (no sideways scrolling).
        f["payload"]?.let {
            it.inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            it.isSingleLine = false
            it.setHorizontallyScrolling(false)
            it.maxLines = 30
            it.gravity = Gravity.TOP or Gravity.START
        }
        // Typing/clearing the payload flips WS on/off by itself (mode + default port follow).
        f["payload"]?.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
            override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
            override fun afterTextChanged(s: Editable?) {
                val m = Node.sshModeWithPayload(n.sshMode, s?.toString() ?: "")
                if (m != n.sshMode) {
                    if (n.port == Node.sshDefaultPort(n.sshMode)) {
                        n.port = Node.sshDefaultPort(m)
                        f["port"]?.setText(n.port.toString())
                    }
                    n.sshMode = m
                }
            }
        })
        choice("Response status", listOf("" to "200 Connection established (default, 101 too)", "101 Switching Protocols" to "101 Switching Protocols",
            "200 Connection established" to "200 only", "200 OK" to "200 OK", "302 Found" to "302 Found"),
            n.respStatus, compact = true) { n.respStatus = it }
        choice("Response position", listOf("post_request" to "post_request", "pre_request" to "pre_request"),
            n.respPos, compact = true) { n.respPos = it }
        val (_, tls, proxy) = Node.sshParts(n.sshMode)
        fun setMode(t: Boolean, px: Boolean) {
            // WS part comes from the payload alone; TLS/Proxy dropdowns never change it.
            val m = Node.sshModeFor(Node.sshWsAuto(n.payload), t, px)
            if (n.port == Node.sshDefaultPort(n.sshMode)) n.port = Node.sshDefaultPort(m)
            n.sshMode = m
            n.sec = if (t) "tls" else "none"
        }
        choice("Proxy type", listOf("none" to "none", "http" to "http"), if (proxy) "http" else "none", compact = true) { setMode(tls, it == "http") }
        if (proxy) addrPortPair("proxyhost", "Proxy host", n.proxyHost, "proxy.example.com",
            "proxyport", "Proxy port", n.proxyPort.toString())
        choice("TLS type", listOf("none" to "none", "tls" to "tls"), if (tls) "tls" else "none", compact = true) { setMode(it == "tls", proxy) }
        if (tls) field("sni", "SNI", n.sni, hint = "any host, empty = address", compact = true)
        msg = label("", 13f, C.red)
        msg.setPadding(dp(4), dp(10), 0, 0)
        pane.addView(msg)
        val raw = label("", 11f, C.muted)
        raw.typeface = android.graphics.Typeface.MONOSPACE
        raw.setTextIsSelectable(true)
        raw.setPadding(dp(4), dp(6), 0, 0)
        raw.text = try { n.toLink() } catch (e: Exception) { "" }
        linkView = raw
        pane.addView(label("Link", 12f, C.muted).also { it.setPadding(dp(4), dp(12), 0, 0) })
        pane.addView(raw)
        watchFields()
        val b = button("✓  Save", true)
        b.setOnClickListener { save() }
        pane.addView(b, lp(MATCH, WRAP).also { it.topMargin = dp(14) })
    }

    /** Hysteria2 and WireGuard (UDP, run by Xray). */
    private fun drawUdp() {
        if (n.type == "hy2") {
            field("sni", "SNI (any host, empty = address)", n.sni)
            field("hop", "Port hopping (empty = off, e.g. 20000-30000)", n.hop)
            field("obfs", "Obfuscation password (salamander, empty = off)", n.obfs)
            field("pcs", "Certificate pin SHA-256 (self-signed server)", n.pcs)
            toggle("Skip TLS verification", "For a self-signed server certificate: its fingerprint is fetched and pinned on first connect.", n.insecure) { n.insecure = it }
        } else if (n.type == "udp") {
            note("Paste the whole UDP Custom line from your panel — server, ports and login all in one. Speed is in Settings → UDP Custom.")
        } else if (n.type in Node.TUNNELS) {
            field("ns", "Tunnel domain", n.ns, hint = "t.example.com")
            note(Node.TUNNELS[n.type] + " domain (the NS record of your server)")
            if (n.type != "slip") { field("pbk", "Public key", n.pbk, hint = "hex"); note("The server's public key (your panel: Settings → DNS)") }
            if (n.type != "slip") choice("DNS transport", listOf("udp" to "UDP", "dot" to "DoT (DNS over TLS)", "doh" to "DoH (DNS over HTTPS)"), n.dnsMode) { n.dnsMode = it }
            field("res", "DNS resolver(s)", n.res, hint = "1.1.1.1:53, 8.8.8.8:53")
            picks("res", if (n.dnsMode == "doh") listOf("https://cloudflare-dns.com/dns-query", "https://dns.google/dns-query") else listOf("1.1.1.1:53", "8.8.8.8:53", "9.9.9.9:53", "208.67.222.222:53", "1.0.0.1:53", "8.8.4.4:53"), true)
            note("IP or domain (host:port). Tap to add / remove: several resolvers, comma separated" + if (n.type == "slip") " — Slipstream uses them all at once (multipath)." else " — parallel tunnels use them in turn.")
            if (n.type != "slip") {
                choice("Parallel tunnels", listOf("1" to "1 (normal)", "2" to "2 · faster", "3" to "3 · faster", "4" to "4 · fastest"), n.par.toString()) { n.par = it.toInt() }
                note(if (n.type == "v2dns") "More tunnels at once = more speed for browsing and downloads (Xray spreads the connections)."
                    else "Each tunnel is one more SSH login: your user's connection limit must allow it.")
            }
            if (n.type == "dnstt" || n.type == "v2dns") {
                toggle("Fast engine", "VayDNS engine in dnstt mode: longer waits, more workers, query length below. Works with the same server.", n.fast) { n.fast = it; draw() }
                if (n.fast) choice("Query length", listOf("0" to "Default (101)", "60" to "60 · strict networks", "101" to "101 · balanced", "150" to "150", "200" to "200", "253" to "253 · maximum"), n.qlen.toString()) { n.qlen = it.toInt() }
            }
            when (n.type) {
                "vay" -> {
                    choice("Response record type", Node.RTYPES.map { it to it.uppercase() }, n.rtype) { n.rtype = it }
                    note("Must match the server. Try CNAME or A if TXT is blocked.")
                    choice("Query length", listOf("0" to "Default (253 · fastest)", "60" to "60 · strict networks", "101" to "101 · balanced", "150" to "150", "200" to "200", "253" to "253 · maximum"), n.qlen.toString()) { n.qlen = it.toInt() }
                    note("Longer queries carry more data each; lower it if the resolver drops them.")
                    field("rps", "Query rate limit (q/s, 0 = unlimited)", n.rps.toString(), true)
                }
                "dnstt", "v2dns" -> note("Record type: TXT (dnstt uses only TXT)")
                "slip" -> {
                    field("keep", "Keep-alive interval (ms)", n.keep.toString(), true)
                    choice("Congestion control", listOf("bbr" to "BBR (fast)", "dcubic" to "DCUBIC"), n.cc) { n.cc = it }
                    toggle("Authoritative mode", "The resolver above is your server itself (--authoritative)", n.authMode) { n.authMode = it }
                    toggle("GSO", "Generic Segmentation Offload, faster on some phones (--gso)", n.gso) { n.gso = it }
                }
            }
            if (n.type == "v2dns") { field("id", "UUID", n.id); note("The V2Ray UUID of your DNS user. Tip: copy its vless:// link and tap the paste icon at the top.") }
            // SSH username:password already drawn directly under Remarks.
        } else {
            field("id", "Private key", n.id)
            field("wgip", "Address (e.g. 10.66.0.2/32)", n.wgIp)
            field("pbk", "Peer public key", n.pbk)
            field("psk", "Preshared key (optional)", n.psk)
            field("mtu", "MTU", n.mtu.toString(), true)
            field("reserved", "Reserved bytes (WARP, e.g. 1,2,3; empty = none)", n.reserved)
            field("wgkeep", "Persistent keepalive (seconds, 0 = off)", n.wgKeep.toString(), true)
        }
        msg = label("", 13f, C.red)
        msg.setPadding(dp(4), dp(14), 0, 0)
        pane.addView(msg)
        val b = button("✓  Save", true)
        b.setOnClickListener { save() }
        pane.addView(b, lp(MATCH, WRAP).also { it.topMargin = dp(18) })
    }


    /** HTTP Custom-style paste: a V2Ray link fills the UUID of V2Ray + DNS; any other link loads the whole config. */
    private fun pasteIn() {
        read()
        val cm = getSystemService(CLIPBOARD_SERVICE) as android.content.ClipboardManager
        val t = cm.primaryClip?.getItemAt(0)?.coerceToText(this)?.toString()?.trim() ?: ""
        if (t.isEmpty()) { toast("The clipboard is empty"); return }
        val m = Node.parseMany(t).firstOrNull()
        when {
            m != null && m.locked -> toast("Locked configs can't be opened here")
            m != null && m.type == "ovpn" -> toast("OpenVPN configs are imported from the main screen, not edited here")
            m != null && n.type == "v2dns" && m.type in setOf("vless", "vmess") -> {
                n.id = m.id
                if (n.name.isEmpty()) n.name = m.name
                toast("UUID filled from the V2Ray link"); draw()
            }
            m != null -> {
                val keep = n.name
                n = m
                if (n.name.isEmpty()) n.name = keep
                        toast("Loaded " + n.label); draw()
            }
            Regex("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$").matches(t) && n.type in setOf("vless", "vmess", "v2dns") -> { n.id = t; toast("UUID pasted"); draw() }
            Regex("^[0-9a-fA-F]{64}$").matches(t) && n.type in Node.TUNNELS -> { n.pbk = t.lowercase(); toast("Public key pasted"); draw() }
            else -> toast("No config, UUID or key in the clipboard")
        }
    }

    private fun err(t: String) { msg.text = t; toast(t) }

    /** Bottom "Link" line: rebuilt from what is typed right now, on a copy (the config itself
     *  changes only on Save). */
    private fun refreshLink() {
        val v = linkView ?: return
        val keep = n
        try {
            n = Node.parse(keep.toLink()) ?: return
            read()
            v.text = try { n.toLink() } catch (e: Exception) { "" }
        } catch (e: Exception) { } finally { n = keep; badNums.clear() }
    }

    private fun watchFields() {
        for (e in f.values) e.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
            override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
            override fun afterTextChanged(s: Editable?) { refreshLink() }
        })
    }

    /** OpenVPN: name, login (for free .ovpn files from the internet) and the whole file, all editable. */
    private fun drawOvpn() {
        field("name", "Remarks", n.name, hint = "My OpenVPN")
        val cr = Node.ovpnCreds(n.extra)
        field("ovuser", "Username", cr?.first ?: "", hint = if (Node.ovpnNeedsAuth(n.extra)) "This file asks for a login" else "Only if the server asks for one")
        field("ovpass", "Password", cr?.second ?: "", hint = "Password")
        field("ovcfg", "OpenVPN config (.ovpn)", Node.ovpnStripCreds(n.extra).trimEnd(), hint = "client\ndev tun\nremote …", lines = 10)
        f["ovcfg"]?.let { it.typeface = android.graphics.Typeface.MONOSPACE; it.textSize = 12f; it.inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS; it.isSingleLine = false; it.gravity = Gravity.TOP or Gravity.START }
        pane.addView(label("The login is saved inside this config on the phone only. Lines that run programs or open files are left out when it connects.", 12.5f, C.muted).also { it.setPadding(dp(4), dp(10), dp(4), 0) })
        msg = label("", 13f, C.red)
        pane.addView(msg)
    }

    private fun saveOvpn() {
        val name = f["name"]?.text?.toString()?.trim() ?: ""
        val user = f["ovuser"]?.text?.toString()?.trim() ?: ""
        val pass = f["ovpass"]?.text?.toString() ?: ""
        val cfg = f["ovcfg"]?.text?.toString() ?: ""
        val m = Node.ovpnConf(cfg, name) ?: run { err("This is not a working .ovpn file (it needs client, remote and ca)"); return }
        if (Node.ovpnNeedsAuth(cfg) && user.isEmpty()) { err("This file asks for a login: write the username and password"); return }
        m.extra = Node.ovpnWithCreds(m.extra, user, pass)
        if (name.isNotEmpty()) m.name = name
        n = m
        val link = n.toLink()
        Store.editProfiles(this) { l ->
            val p = l.firstOrNull { it.id == pid }
            if (p != null) { p.link = link; p.ping = -1 } else { val id = UUID.randomUUID().toString(); l.add(Profile(id, group, link)); Store.select(this, id) }
        }
        // editing the config the VPN runs: offer "Reconnect to apply" on the main screen
        if (pid != null && Core.state != Core.OFF && Core.runningId == pid && Core.runningLink != link) Core.pendingApply = true
        toast("Saved")
        finish()
    }

    private fun save() {
        if (n.type == "ovpn") { saveOvpn(); return }
        read()
        if (badNums.isNotEmpty()) { err("Write a valid number: " + badNums.joinToString(", ")); return }
        if (n.type == "udp" && udpBad) { err("Write the UDP Custom line: host:port@username:password"); return }
        if (n.type in Node.TUNNELS && n.ns.isEmpty()) { err("Write the tunnel domain"); return }
        if (n.type in Node.TUNNELS) { n.addr = n.ns; if (n.port !in 1..65535) n.port = 22 }
        if (n.addr.isEmpty()) { err("Write the server address"); return }
        if (n.addr.any { it.isWhitespace() } || n.addr.contains("://") || n.addr.contains('/')) { err("Address is a hostname or IP only (no https://, no path)"); return }
        if (portBad || n.port !in 1..65535) { err("Port must be 1 to 65535"); return }
        if (n.type == "ss" && n.method.isEmpty()) { err("Write the Shadowsocks method"); return }
        if (n.type == "wg" && n.mtu !in 576..9000) { err("MTU must be 576 to 9000"); return }
        if (n.id.isEmpty() && n.type !in setOf("socks", "http")) { err(when (n.type) { "vless", "vmess", "v2dns" -> "Write the UUID"; "wg" -> "Write the private key"; else -> "Write the password" }); return }
        if (n.type == "wg" && (n.pbk.isEmpty() || n.wgIp.isEmpty())) { err("Write the address and the peer public key"); return }
        if ((n.type == "udp" || n.type == "ssh" || n.type in Node.DNS) && !n.id.contains(':')) { err("Write username:password"); return }
        if (n.type == "ssh" && (n.id.substringBefore(':').isEmpty() || n.id.substringAfter(':', "").isEmpty())) { err("Write the SSH username and password"); return }
        if (n.type == "ssh") {   // payload alone decides WS: written = WS on, empty = no WS
            n.sshMode = Node.sshModeWithPayload(n.sshMode, n.payload)
            n.sec = if (n.sshMode in Node.SSH_TLS_MODES) "tls" else "none"
        }
        if (n.type == "ssh" && n.sshMode in Node.SSH_PROXY_MODES && (n.proxyHost.isEmpty() || n.proxyPort !in 1..65535)) { err("Write the proxy host and port"); return }
        if (n.type == "ssh" && n.path.isEmpty()) n.path = "/"
        if (n.type in Node.TUNNELS && n.type != "slip" && n.pbk.isEmpty()) { err("Write the public key"); return }
        n.sni = n.sni.trim(); n.host = n.host.trim()
        if (!validHostName(n.sni) || !validHostName(n.host)) {
            err("Host and SNI must be a hostname without spaces (any domain is allowed)"); return
        }
        val link = n.toLink()
        Store.editProfiles(this) { l ->
            val p = l.firstOrNull { it.id == pid }
            if (p != null) { p.link = link; p.ping = -1 } else { val id = UUID.randomUUID().toString(); l.add(Profile(id, group, link)); Store.select(this, id) }
        }
        // editing the config the VPN runs: offer "Reconnect to apply" on the main screen
        if (pid != null && Core.state != Core.OFF && Core.runningId == pid && Core.runningLink != link) Core.pendingApply = true
        toast("Saved")
        finish()
    }
}

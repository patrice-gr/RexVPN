package com.rex.vpn

import android.content.Context
import com.jcraft.jsch.ChannelDirectTCPIP
import com.jcraft.jsch.HostKey
import com.jcraft.jsch.HostKeyRepository
import com.jcraft.jsch.JSch
import com.jcraft.jsch.Session
import com.jcraft.jsch.SocketFactory
import com.jcraft.jsch.UserInfo
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.X509Certificate
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

/**
 * SSH (WS/TLS/PROXY): plain SSH and every WS / TLS / HTTP-proxy combination.
 *
 * One layered socket feeds JSch: [HTTP proxy CONNECT] -> [TLS] -> [WebSocket upgrade + framing] -> SSH.
 * The SSH session then gives Xray a local SOCKS5 port, exactly like SSH over a DNS tunnel.
 * This app is excluded from its own VPN, so these sockets go out directly.
 */
object SshTransport {
    /** Payload template placeholders, HTTP Injector style. */
    fun expandPayload(template: String, host: String, port: Int, proxyHost: String, proxyPort: Int): String = template
        .replace("[proxy_host_port]", "$proxyHost:$proxyPort")
        .replace("[proxy_host]", proxyHost)
        .replace("[proxy_port]", proxyPort.toString())
        .replace("[host_port]", "$host:$port")
        .replace("[protocol]", "HTTP/1.1")
        .replace("[method]", "GET")
        .replace("[host]", host)
        .replace("[port]", port.toString())
        .replace("[crlf]", "\r\n").replace("[cr]", "\r").replace("[lf]", "\n")
        .replace("[split]", "")

    /** OpenSSH-style host-key fingerprint: SHA256:<base64 of the SHA-256 of the key blob, no padding>. */
    fun fingerprint(key: ByteArray): String =
        "SHA256:" + java.util.Base64.getEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256").digest(key))

    /** Does a response status line match the expected one (e.g. "200 Connection established")?
     *  Empty expectation = any of [defaults]. Only the numeric code is compared; the expected
     *  text may be a bare code, "200 Connection established" or a full "HTTP/1.1 200 ..." line. */
    fun statusMatches(statusLine: String, want: String, defaults: Set<Int> = setOf(101, 200)): Boolean {
        val code = Regex("\\b(\\d{3})\\b").find(statusLine)?.groupValues?.get(1)?.toIntOrNull() ?: return false
        val w = Regex("\\b(\\d{3})\\b").find(want)?.groupValues?.get(1)?.toIntOrNull()
        return if (w != null) code == w else code in defaults
    }

    /** Canonical host-key fingerprint: accept a missing "SHA256:" prefix and "=" padding. */
    fun normalizeFingerprint(fp: String): String {
        val t = fp.trim().trimEnd('=')
        return if (t.isEmpty() || t.startsWith("SHA256:")) t else "SHA256:$t"
    }

    /**
     * Read HTTP response headers byte by byte (nothing after them is consumed), accepting
     * CRLF, LF-only and mixed line endings (some proxies/injectors answer with "\n\n").
     * Returns the status line.
     */
    fun readHttpHeaders(inp: InputStream): String {
        val sb = StringBuilder()
        var lineEmpty = true   // at the start of a line, nothing but a possible CR seen yet
        while (sb.length < 65536) {
            val v = inp.read()
            if (v < 0) throw IOException("Connection closed during handshake")
            val ch = v.toChar()
            sb.append(ch)
            when (ch) {
                '\n' -> { if (lineEmpty) break; lineEmpty = true }
                '\r' -> {}
                else -> lineEmpty = false
            }
        }
        return sb.lineSequence().firstOrNull()?.trimEnd('\r') ?: ""
    }

    enum class Framing { RAW, WS, HTTP, UNKNOWN }

    /** First byte the server sends after the upgrade answer (pure, unit-tested). */
    fun framingOf(b: Int): Framing = when {
        b == 'S'.code -> Framing.RAW                                   // "SSH-2.0-…"
        b == 'H'.code -> Framing.HTTP                                  // another "HTTP/1.1 …" answer
        (b and 0x70) == 0 && (b and 0x0F) in setOf(1, 2, 8, 9, 10) -> Framing.WS   // [FIN] + text/binary/close/ping/pong
        else -> Framing.UNKNOWN
    }

    /** host:port with IPv6 literals bracketed, for CONNECT targets and Host headers. */
    fun hostPort(host: String, port: Int): String =
        (if (host.contains(':') && !host.startsWith("[")) "[$host]" else host) + ":" + port
}

/**
 * NetMod-style connection-log lines: pure formatting + masking (unit-tested in SshLogTest).
 * Every line still goes through Core.log, which adds the [HH:mm:ss] timestamp and, for a
 * locked config, replaces the locked server/host/SNI/payload/proxy words with •••.
 * Defence in depth: locked values are never even put into these strings, the payload is
 * logged only for non-locked configs, and passwords are masked wherever they could appear.
 */
object SshLog {
    /** Replace every secret (passwords, credentials) with •••. Short secrets (<2) are skipped:
     *  replacing a 1-char "password" would blank half the log; payloads never carry it anyway. */
    fun maskSecrets(text: String, secrets: List<String>): String {
        var t = text
        for (sec in secrets.filter { it.length >= 2 }.distinct().sortedByDescending { it.length })
            t = t.replace(sec, "•••")
        return t
    }

    /** Server-controlled text (banner / auth message): printable only, capped, secrets masked. */
    fun sanitize(text: String, secrets: List<String> = listOf(), max: Int = 300): String {
        val clean = text.map { ch -> if (ch == '\t') ' ' else if (ch.code in 32..126 || ch.code > 160) ch else '·' }
            .joinToString("").trim()
        val capped = if (clean.length > max) clean.take(max) + "…" else clean
        return maskSecrets(capped, secrets)
    }

    /** "Using config <name>, address <host:port>, protocol ssh" (address hidden when locked). */
    fun usingConfig(name: String, addr: String, port: Int, protocol: String, locked: Boolean): String =
        "Using config " + name.ifEmpty { "config" } + ", address " +
            (if (locked) "•••" else SshTransport.hostPort(addr, port)) + ", protocol " + protocol

    fun dnsResolution(servers: List<String>): String =
        "DNS resolution of outbound connection via (" + servers.joinToString(", ") + ")"

    fun customDns(servers: List<String>): String = "Using custom DNS [" + servers.joinToString(", ") + "]"

    /** SSLSocket session protocol ("TLSv1.3") in NetMod spelling ("TLS 1.3"). */
    fun sslVersion(protocol: String?): String {
        val v = protocol?.trim().orEmpty()
        val pretty = when {
            v.startsWith("TLSv", true) -> "TLS " + v.substring(4)
            v.startsWith("SSLv", true) -> "SSL " + v.substring(4)
            v.isEmpty() -> "unknown"
            else -> v
        }
        return "SSL version: " + pretty
    }

    /**
     * The response line expected before the rest of the payload is sent (respPos=pre_request).
     * A full "HTTP/…" expectation is used as written, a bare status gets the HTTP/1.0 prefix,
     * and no expectation means the NetMod default.
     */
    fun responsePreRequest(respStatus: String): String {
        val want = respStatus.trim()
        val line = when {
            want.isEmpty() -> "HTTP/1.0 200 Connection established"
            want.startsWith("HTTP/", true) -> want
            else -> "HTTP/1.0 " + want
        }
        return "Sending response pre request: " + line
    }

    /**
     * "Sending payload:" + the actual payload sent (placeholders already expanded), one log
     * line per payload line. Locked configs: nothing at all. Password masked, size capped.
     */
    fun payloadLines(expanded: String, locked: Boolean, secrets: List<String> = listOf(), rest: Boolean = false): List<String> {
        if (locked || expanded.isEmpty()) return listOf()
        val capped = if (expanded.length > 2000) expanded.take(2000) + "\n… (payload truncated in log)" else expanded
        val body = capped.split("\n").map { sanitize(it.trimEnd('\r'), secrets, 500) }.dropLastWhile { it.isEmpty() }
        if (body.isEmpty()) return listOf()
        return listOf(if (rest) "Sending payload (rest):" else "Sending payload:") + body
    }

    /** "Server message: <line>" per non-empty banner/auth-message line, sanitized + masked.
     *  Banner HTML is kept in the stored line (the log UI renders it in colour via
     *  [BannerHtml]; copy-log strips it back to plain text), so the cap is generous —
     *  truncating mid-tag would leave raw markup showing. */
    fun serverMessageLines(message: String?, secrets: List<String> = listOf()): List<String> =
        message.orEmpty().split("\n").map { sanitize(it.trimEnd('\r'), secrets, 1200) }
            .filter { it.isNotEmpty() && BannerHtml.plain(it).isNotEmpty() }.take(8)
            .map { "Server message: " + it }

    /** Honest UDP verdict per config type (SSH/DNS tunnels carry TCP only; see Core.config tcpOnly). */
    fun udpInfo(type: String, net: String = ""): String = when (type) {
        "ssh", "dnstt", "vay", "slip", "v2dns" ->
            "INFO: UDP is not supported over this SSH tunnel (TCP only); DNS is forwarded over TCP, other UDP will not pass"
        "hy2" -> "INFO: server support UDP (Hysteria2 is UDP-based)"
        "wg" -> "INFO: server support UDP (WireGuard is UDP-based)"
        "udp" -> "INFO: server support UDP (UDP Custom relays UDP)"
        "ovpn" -> if (net == "tcp") "INFO: UDP inside the OpenVPN tunnel is carried over its TCP connection"
                  else "INFO: server support UDP (OpenVPN over UDP)"
        "http" -> "INFO: an HTTP proxy carries TCP only: websites and apps work, DNS goes over TCP, games and calls over UDP do not"
        else -> "INFO: UDP is forwarded through the Xray outbound; whether it passes depends on the server"
    }
}

/**
 * Safe mini-renderer for SSH server banners, which panels send as HTML:
 * `<br><font size="6"><big><b>🚀 <font color="#0ea5e9">R</font>… Panel 🚀</b></big></font><br>`.
 * NetMod renders that in colour; we parse a safe subset into plain text + style spans for
 * the log UI — no WebView, no JS, no external resources, ever. Supported: <br>, <b>/<strong>,
 * <i>/<em>, <u>, <big>, <small>, <font color/size>, <span style="color/font-weight/…">,
 * block tags as line breaks, HTML entities decoded. Every other tag
 * is stripped (script/style/comment content dropped entirely); malformed markup degrades to clean
 * plain text and never throws. Pure Kotlin, unit-tested in SshLogTest.
 */
object BannerHtml {
    data class Span(val start: Int, val end: Int, val color: Int? = null,
                    val bold: Boolean = false, val italic: Boolean = false,
                    val underline: Boolean = false, val scale: Float = 1f)
    data class Parsed(val text: String, val spans: List<Span>)

    private data class Style(val color: Int? = null, val bold: Boolean = false,
                             val italic: Boolean = false, val underline: Boolean = false,
                             val scale: Float = 1f)

    // Quoted attribute values may contain '>' without ending the tag early.
    private val TAG = Regex("""<\s*(/?)\s*([a-zA-Z][a-zA-Z0-9]*)\b((?:[^>"']|"[^"]*"|'[^']*')*)>""")
    private val BLOCK = setOf("p", "div", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6",
        "blockquote", "section", "article", "header", "footer", "table", "ul", "ol")
    private val ATTR = Regex("""([a-zA-Z-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""")
    private val NAMED = mapOf(
        "red" to 0xFFE53935.toInt(), "green" to 0xFF43A047.toInt(), "blue" to 0xFF1E88E5.toInt(),
        "yellow" to 0xFFFDD835.toInt(), "orange" to 0xFFFB8C00.toInt(), "purple" to 0xFF8E24AA.toInt(),
        "pink" to 0xFFEC407A.toInt(), "cyan" to 0xFF00ACC1.toInt(), "teal" to 0xFF00897B.toInt(),
        "lime" to 0xFF7CB342.toInt(), "white" to 0xFFFFFFFF.toInt(), "black" to 0xFF000000.toInt(),
        "gray" to 0xFF757575.toInt(), "grey" to 0xFF757575.toInt(), "gold" to 0xFFFFB300.toInt(),
        "magenta" to 0xFFD81B60.toInt(), "brown" to 0xFF6D4C41.toInt(),
        "aqua" to 0xFF00ACC1.toInt(), "fuchsia" to 0xFFD81B60.toInt(), "silver" to 0xFFBDBDBD.toInt(),
        "maroon" to 0xFF7F1D1D.toInt(), "olive" to 0xFF827717.toInt(), "navy" to 0xFF1A237E.toInt(),
        "violet" to 0xFF8B5CF6.toInt(), "indigo" to 0xFF3949AB.toInt(), "crimson" to 0xFFC62828.toInt(),
        "coral" to 0xFFFF7043.toInt(), "salmon" to 0xFFFF8A65.toInt(), "khaki" to 0xFFC0CA33.toInt(),
        "turquoise" to 0xFF26A69A.toInt(), "skyblue" to 0xFF29B6F6.toInt(),
        "lightgreen" to 0xFF66BB6A.toInt(), "darkred" to 0xFFB71C1C.toInt(),
        "lightblue" to 0xFF4FC3F7.toInt(), "hotpink" to 0xFFEC407A.toInt())

    /** "#rgb" / "#rrggbb" / "#aarrggbb" / rgb() / rgba() / a colour name -> ARGB int, else null.
     *  Entities in the attribute (color="&#35;0ea5e9") are decoded first. */
    fun parseColor(v: String): Int? {
        val t = decodeEntities(v).trim().lowercase().trim('"', '\'')
        NAMED[t]?.let { return it }
        Regex("""rgba?\(\s*(\d{1,3})\s*,\s*(\d{1,3})\s*,\s*(\d{1,3})(?:\s*,\s*([\d.]+))?\s*\)""")
            .matchEntire(t)?.let { m ->
                val (r, g, b) = m.groupValues.drop(1).take(3).map { it.toInt().coerceIn(0, 255) }
                val a = m.groupValues[4].toFloatOrNull()?.let { (it.coerceIn(0f, 1f) * 255).toInt() } ?: 255
                // A fully transparent banner colour would hide the text: treat as opaque.
                return ((if (a == 0) 255 else a) shl 24) or (r shl 16) or (g shl 8) or b
            }
        if (!t.startsWith("#")) return null
        val h = t.substring(1)
        if (h.isEmpty() || h.any { it !in '0'..'9' && it !in 'a'..'f' }) return null
        return try {
            when (h.length) {
                3 -> (0xFF000000.toInt() or
                    ((h[0].digitToInt(16) * 17) shl 16) or
                    ((h[1].digitToInt(16) * 17) shl 8) or (h[2].digitToInt(16) * 17))
                6 -> 0xFF000000.toInt() or h.toInt(16)
                8 -> h.toLong(16).toInt()
                else -> null
            }
        } catch (e: Exception) { null }
    }

    private val ENTITIES = mapOf(
        "amp" to "&", "lt" to "<", "gt" to ">", "quot" to "\"", "apos" to "'",
        "nbsp" to " ", "copy" to "©", "reg" to "®", "trade" to "™",
        "hellip" to "…", "mdash" to "—", "ndash" to "–", "bull" to "•",
        "middot" to "·", "laquo" to "«", "raquo" to "»", "deg" to "°",
        "plusmn" to "±", "times" to "×", "divide" to "÷", "euro" to "€",
        "pound" to "£", "yen" to "¥", "cent" to "¢", "sect" to "§",
        "check" to "✓", "cross" to "✗", "star" to "★", "heart" to "♥",
        "rarr" to "→", "larr" to "←", "uarr" to "↑", "darr" to "↓",
        "iexcl" to "¡", "iquest" to "¿", "szlig" to "ß", "micro" to "µ",
        "sup2" to "²", "sup3" to "³", "frac12" to "½", "ensp" to " ", "emsp" to " ")

    /**
     * Decode HTML entities so none show raw in the log: named (known ones; an
     * unknown &name; is dropped rather than shown broken), decimal/hex numeric
     * (emoji included), with or without the trailing ';' panels often omit.
     * A bare '&' that is not entity-shaped ("R&D fast") is kept as-is, and
     * decoding is single-pass: &amp;lt; becomes the literal text &lt;.
     */
    private fun decodeEntities(s: String): String {
        if (!s.contains('&')) return s
        return Regex("""&(#x[0-9a-fA-F]+|#[0-9]+|[a-zA-Z][a-zA-Z0-9]{1,31});?""").replace(s) { m ->
            val e = m.groupValues[1]
            val closed = m.value.endsWith(";")
            when {
                e.startsWith("#x", true) -> codePoint(e.substring(2).toIntOrNull(16))
                e.startsWith("#") -> codePoint(e.substring(1).toIntOrNull())
                else -> ENTITIES[e.lowercase()] ?: if (closed) "" else m.value
            }
        }
    }

    private fun codePoint(cp: Int?): String =
        cp?.takeIf { it in 32..0x10FFFF && it !in 0xD800..0xDFFF }
            ?.let { String(Character.toChars(it)) } ?: ""

    /**
     * A banner colour that would be invisible on this theme (near-white text on
     * the light theme, near-black on dark) falls back to the normal log text
     * colour; every other panel colour is kept exactly as sent.
     */
    fun readableColor(color: Int, lightTheme: Boolean, fallback: Int): Int {
        val r = (color shr 16) and 0xFF; val g = (color shr 8) and 0xFF; val b = color and 0xFF
        val lum = (0.299 * r + 0.587 * g + 0.114 * b) / 255.0
        return if ((lightTheme && lum > 0.92) || (!lightTheme && lum < 0.08)) fallback else color
    }

    /** <font size="1..7">, also relative size="+2" / "-1" around the base 3. */
    private fun fontScale(size: String?): Float {
        val t = size?.trim().orEmpty()
        val n = when {
            t.startsWith("+") -> 3 + (t.drop(1).toIntOrNull() ?: 0)
            t.startsWith("-") -> 3 - (t.drop(1).toIntOrNull() ?: 0)
            else -> t.toIntOrNull() ?: 3
        }.coerceIn(1, 7)
        return when (n) { 1 -> 0.75f; 2 -> 0.85f; 3 -> 1f; 4 -> 1.15f; 5 -> 1.35f; 6 -> 1.6f; else -> 1.9f }
    }

    /** <span style="color:…;font-weight:bold;font-style:italic;…"> safe subset. */
    private fun spanStyle(style: String?): Style {
        val st = style.orEmpty()
        fun prop(name: String): String? =
            Regex(name + """\s*:\s*([^;]+)""", RegexOption.IGNORE_CASE)
                .find(st)?.groupValues?.get(1)?.trim()?.lowercase()
        val size = prop("font-size")
        val scale = when {
            size == null -> 1f
            size.endsWith("px") -> ((size.dropLast(2).toFloatOrNull() ?: 14f) / 14f).coerceIn(0.6f, 2.2f)
            size.endsWith("em") || size.endsWith("%") ->
                (size.dropLast(if (size.endsWith("em")) 2 else 1).toFloatOrNull()
                    ?.let { if (size.endsWith("%")) it / 100f else it } ?: 1f).coerceIn(0.6f, 2.2f)
            size == "large" || size == "x-large" || size == "xx-large" -> 1.3f
            size == "small" || size == "x-small" -> 0.85f
            else -> 1f
        }
        val weight = prop("font-weight")
        return Style(
            color = prop("color")?.let { parseColor(it) },
            bold = weight == "bold" || weight == "bolder" || (weight?.toIntOrNull() ?: 0) >= 600,
            italic = prop("font-style") == "italic" || prop("font-style") == "oblique",
            underline = prop("text-decoration")?.contains("underline") == true,
            scale = scale)
    }

    fun parse(html0: String): Parsed {
        // A length cap can cut the banner mid-tag or mid-entity: drop that broken
        // tail instead of showing raw markup. A lone '<' in text is untouched.
        var html = html0.replace(Regex("""<\s*/?\s*[a-zA-Z][^>]*$"""), "")
        Regex("""&([a-zA-Z]{2,})$""").find(html)?.let { m ->
            if (ENTITIES.keys.any { it.startsWith(m.groupValues[1].lowercase()) && it != m.groupValues[1].lowercase() })
                html = html.substring(0, m.range.first)
        }
        val out = StringBuilder()
        val spans = ArrayList<Span>()
        val stack = ArrayList<Pair<String, Style>>()   // open supported tags, innermost last
        fun current(): Style {
            var st = Style()
            for ((_, d) in stack) st = Style(
                color = d.color ?: st.color, bold = st.bold || d.bold,
                italic = st.italic || d.italic, underline = st.underline || d.underline,
                scale = (st.scale * d.scale).coerceIn(0.6f, 2.2f))
            return st
        }
        fun text(raw: String) {
            val t = decodeEntities(raw)
            if (t.isEmpty()) return
            val start = out.length
            out.append(t)
            val st = current()
            if (st != Style()) spans.add(Span(start, out.length, st.color, st.bold, st.italic, st.underline, st.scale))
        }
        fun newline() { if (!out.endsWith("\n\n")) text("\n") }
        // Block boundary: one line break, never a blank line from open+close pairs.
        fun blockNewline() { if (out.isNotEmpty() && !out.endsWith("\n")) text("\n") }
        var i = 0
        var skipUntil: String? = null   // inside <script>/<style>: drop everything
        while (i < html.length) {
            val lt = html.indexOf('<', i)
            if (lt < 0) { if (skipUntil == null) text(html.substring(i)); break }
            if (lt > i && skipUntil == null) text(html.substring(i, lt))
            if (skipUntil == null && (html.startsWith("<!--", lt) || html.startsWith("<!", lt) ||
                    html.startsWith("<?", lt))) {
                val end = if (html.startsWith("<!--", lt)) html.indexOf("-->", lt + 4)
                          else html.indexOf('>', lt + 2)
                i = if (end < 0) html.length else end + if (html.startsWith("<!--", lt)) 3 else 1
                continue
            }
            val m = TAG.find(html, lt)
            if (m == null || m.range.first != lt) {   // a lone '<' is just text
                if (skipUntil == null) text("<")
                i = lt + 1
                continue
            }
            i = m.range.last + 1
            val closing = m.groupValues[1] == "/"
            val tag = m.groupValues[2].lowercase()
            val attrs = ATTR.findAll(m.groupValues[3]).associate {
                it.groupValues[1].lowercase() to
                    it.groupValues[2].ifEmpty { it.groupValues[3].ifEmpty { it.groupValues[4] } }
            }
            if (skipUntil != null) {
                if (closing && tag == skipUntil) skipUntil = null
                continue
            }
            when {
                !closing && (tag == "script" || tag == "style") -> skipUntil = tag
                tag == "br" || tag == "hr" -> if (!closing) newline()
                tag in BLOCK -> blockNewline()
                closing -> {   // pop to the matching open tag; stray closers are ignored
                    val idx = stack.indexOfLast { it.first == tag }
                    if (idx >= 0) while (stack.size > idx) stack.removeAt(stack.size - 1)
                }
                else -> {
                    val delta = when (tag) {
                        "b", "strong" -> Style(bold = true)
                        "i", "em" -> Style(italic = true)
                        "u" -> Style(underline = true)
                        "big" -> Style(scale = 1.3f)
                        "small" -> Style(scale = 0.85f)
                        "font" -> Style(
                            color = attrs["color"]?.let { parseColor(it) },
                            scale = fontScale(attrs["size"]))
                        "span" -> spanStyle(attrs["style"])
                        else -> null   // unknown tag: strip it, keep its text
                    }
                    if (delta != null && !m.groupValues[3].trimEnd().endsWith("/"))
                        stack.add(tag to delta)
                }
            }
        }
        // Trim blank edges (banners love leading/trailing <br>) and shift spans to match.
        var s = out.toString()
        val lead = s.length - s.trimStart('\n', ' ', '\t').length
        s = s.trim('\n', ' ', '\t')
        if (s.isEmpty()) return Parsed("", listOf())
        val kept = spans.mapNotNull { sp ->
            val a = (sp.start - lead).coerceIn(0, s.length)
            val b = (sp.end - lead).coerceIn(0, s.length)
            if (b > a) sp.copy(start = a, end = b) else null
        }
        return Parsed(s, kept)
    }

    /** Clean plain text of a banner (tags stripped, <br> -> newline). */
    fun plain(html: String): String = parse(html).text

    /** A stored log line as it should be copied: server-message HTML becomes plain text. */
    fun plainLogLine(line: String): String {
        val marker = "Server message: "
        val at = line.indexOf(marker)
        if (at < 0) return line
        return line.substring(0, at + marker.length) + plain(line.substring(at + marker.length))
    }
}

/**
 * Reads the SSH identification string off the transport as JSch consumes it (bytes pass
 * through untouched): pre-banner lines are the server message, the "SSH-…" line is the
 * real server version. Stops sniffing after that line (or 8 KB), so it costs nothing later.
 */
/**
 * Used only when the WebSocket framing was a guess: the server's "SSH-" line must arrive
 * within [limitMs] of the first read, or the read times out. A wrong guess then fails in
 * a few seconds (and the login retries the other way) instead of waiting out the whole
 * 45 s login timeout. Once "SSH-" has been seen, this is a plain pass-through.
 */
class BannerDeadline(
    private val inp: InputStream,
    private val timeoutSock: Socket,
    private val limitMs: Long = 12000,
) : InputStream() {
    @Volatile var done = false
        private set
    private var start = 0L
    private var last4 = 0   // the last four bytes read, oldest in the high byte

    private fun feed(b: Byte) {
        if (done) return
        last4 = (last4 shl 8) or (b.toInt() and 0xFF)
        if (last4 == 0x5353482D) done = true   // "SSH-"
    }

    private inline fun <T> guarded(block: () -> T): T {
        if (done) return block()
        if (start == 0L) start = System.currentTimeMillis()
        val left = limitMs - (System.currentTimeMillis() - start)
        if (left <= 0) throw java.net.SocketTimeoutException("No SSH answer from the server")
        val old = try { timeoutSock.soTimeout } catch (e: Exception) { 0 }
        val cap = left.toInt().coerceAtLeast(1)
        try { timeoutSock.soTimeout = if (old in 1 until cap) old else cap } catch (e: Exception) { }
        try { return block() }
        catch (e: java.net.SocketTimeoutException) { throw java.net.SocketTimeoutException("No SSH answer from the server") }
        finally { try { timeoutSock.soTimeout = old } catch (e: Exception) { } }
    }

    override fun read(): Int = guarded { val v = inp.read(); if (v >= 0) feed(v.toByte()); v }

    override fun read(b: ByteArray, off: Int, len: Int): Int = guarded {
        val r = inp.read(b, off, len)
        for (i in 0 until r) feed(b[off + i])
        r
    }

    override fun available(): Int = inp.available()
    override fun close() = inp.close()
}

class SshBannerSniffer(
    private val inp: InputStream,
    private val onLine: (String) -> Unit,
) : InputStream() {
    @Volatile var done = false
        private set
    private var line = java.io.ByteArrayOutputStream()
    private var seen = 0

    private fun feed(b: Byte) {
        if (done) return
        if (++seen > 8192) { done = true; return }
        if (b == '\n'.code.toByte()) {
            // Decode as UTF-8 so banner emoji / non-ASCII panel text survives.
            val l = String(line.toByteArray(), Charsets.UTF_8).trimEnd('\r')
            line = java.io.ByteArrayOutputStream()
            if (l.startsWith("SSH-")) done = true
            if (l.isNotEmpty()) try { onLine(l) } catch (e: Exception) {}
        } else if (line.size() < 2048) line.write(b.toInt())
    }

    override fun read(): Int {
        val v = inp.read()
        if (v >= 0) feed(v.toByte())
        return v
    }

    override fun read(b: ByteArray, off: Int, len: Int): Int {
        val n = inp.read(b, off, len)
        if (n > 0 && !done) for (i in off until off + n) { feed(b[i]); if (done) break }
        return n
    }

    override fun available(): Int = inp.available()
    override fun close() = inp.close()
}

/**
 * Host-key pinning: the first key seen for a server is pinned (and its fingerprint logged);
 * a different key later refuses the connection. A fingerprint in the config (hk=) wins over the stored pin.
 */
class PinningHostKeyRepository(
    private val c: Context,
    private val id: String,
    private val expected: String,
    private val quiet: Boolean = false,
) : HostKeyRepository {
    override fun check(host: String?, key: ByteArray?): Int {
        if (key == null) return HostKeyRepository.CHANGED
        val fp = SshTransport.fingerprint(key)
        if (!quiet) Core.log("Fingerprint: $fp")
        val want = SshTransport.normalizeFingerprint(expected.ifEmpty { Store.str(c, "ssh_hk_$id", "") })
        if (want.isEmpty()) {
            Store.setStr(c, "ssh_hk_$id", fp)
            if (!quiet) Core.log("SSH host key pinned on first use: $fp (check it against your server)")
            return HostKeyRepository.OK
        }
        if (want == fp) return HostKeyRepository.OK
        if (!quiet) Core.log("SSH host key CHANGED for this server: pinned $want, server sent $fp — refusing")
        return HostKeyRepository.CHANGED
    }

    override fun add(hostkey: HostKey?, ui: UserInfo?) {}
    override fun remove(host: String?, type: String?) {}
    override fun remove(host: String?, type: String?, key: ByteArray?) {}
    override fun getHostKey(): Array<HostKey> = arrayOf()
    override fun getHostKey(host: String?, type: String?): Array<HostKey> = arrayOf()
    override fun getKnownHostsRepositoryID(): String = "rexvpn-pin-$id"
}

/**
 * A socket whose streams are the layered (proxy/TLS/WS) streams, not the raw TCP streams.
 * [timeoutSock] is the socket that owns the read timeout: the TLS socket when there is one
 * (its timeout is separate from the raw socket's, so delegating only to [under] would leave
 * the 30 s handshake timeout armed on the TLS layer for the whole SSH session).
 */
private class LayeredSocket(
    private val under: Socket,
    private val inp: InputStream,
    private val out: OutputStream,
    private val timeoutSock: Socket = under,
) : Socket() {
    override fun getInputStream(): InputStream = inp
    override fun getOutputStream(): OutputStream = out
    override fun close() { try { out.close() } catch (e: Exception) {}; under.close() }
    override fun shutdownInput() = under.shutdownInput()
    override fun shutdownOutput() = under.shutdownOutput()
    override fun setSoTimeout(timeout: Int) { timeoutSock.soTimeout = timeout; if (timeoutSock !== under) under.soTimeout = timeout }
    override fun getSoTimeout(): Int = timeoutSock.soTimeout
    override fun setTcpNoDelay(on: Boolean) { under.tcpNoDelay = on }
    override fun getTcpNoDelay(): Boolean = under.tcpNoDelay
    override fun setKeepAlive(on: Boolean) { under.keepAlive = on }
    override fun getKeepAlive(): Boolean = under.keepAlive
    override fun setSoLinger(on: Boolean, linger: Int) = under.setSoLinger(on, linger)
    override fun getSoLinger(): Int = under.soLinger
    override fun setSendBufferSize(size: Int) { under.sendBufferSize = size }
    override fun getSendBufferSize(): Int = under.sendBufferSize
    override fun setReceiveBufferSize(size: Int) { under.receiveBufferSize = size }
    override fun getReceiveBufferSize(): Int = under.receiveBufferSize
    override fun isConnected(): Boolean = under.isConnected
    override fun isClosed(): Boolean = under.isClosed
    override fun getInetAddress(): InetAddress? = under.inetAddress
    override fun getPort(): Int = under.port
    override fun getLocalAddress(): InetAddress? = under.localAddress
    override fun getLocalPort(): Int = under.localPort
}

/** WebSocket binary framing (client frames masked, as RFC 6455 requires). */
private class WsOutputStream(private val out: OutputStream) : OutputStream() {
    private val rnd = SecureRandom()
    @Synchronized override fun write(b: Int) = write(byteArrayOf(b.toByte()), 0, 1)
    @Synchronized override fun write(buf: ByteArray, off: Int, len: Int) {
        var o = off; var left = len
        while (left > 0) {
            val n = minOf(left, 65536)
            frame(2, buf, o, n)
            o += n; left -= n
        }
        out.flush()
    }

    @Synchronized fun pong(payload: ByteArray) { frame(10, payload, 0, payload.size); out.flush() }

    private fun frame(opcode: Int, buf: ByteArray, off: Int, len: Int) {
        val mask = ByteArray(4).also { rnd.nextBytes(it) }
        val head = java.io.ByteArrayOutputStream()
        head.write(0x80 or opcode)
        when {
            len < 126 -> head.write(0x80 or len)
            len <= 0xFFFF -> { head.write(0x80 or 126); head.write(len shr 8); head.write(len) }
            else -> { head.write(0x80 or 127); for (i in 7 downTo 0) head.write((len.toLong() shr (8 * i)).toInt()) }
        }
        head.write(mask)
        out.write(head.toByteArray())
        val masked = ByteArray(len) { (buf[off + it].toInt() xor mask[it % 4].toInt()).toByte() }
        out.write(masked)
    }

    override fun flush() = out.flush()
    override fun close() {
        try { synchronized(this) { frame(8, ByteArray(0), 0, 0) }; out.flush() } catch (e: Exception) {}
        out.close()
    }
}

private class WsInputStream(private val inp: InputStream, private val onPing: (ByteArray) -> Unit) : InputStream() {
    private var buf = ByteArray(0)
    private var pos = 0
    private var eof = false

    override fun read(): Int {
        val one = ByteArray(1)
        val n = read(one, 0, 1)
        return if (n < 0) -1 else one[0].toInt() and 0xFF
    }

    override fun available(): Int = buf.size - pos

    override fun read(b: ByteArray, off: Int, len: Int): Int {
        if (len == 0) return 0
        while (pos >= buf.size) {
            if (eof) return -1
            if (!nextFrame()) { eof = true; return -1 }
        }
        val n = minOf(len, buf.size - pos)
        System.arraycopy(buf, pos, b, off, n)
        pos += n
        return n
    }

    /** Read one frame; true if it carried data. Ping is answered, close/EOF returns false. */
    private fun nextFrame(): Boolean {
        while (true) {
            val b0 = inp.read(); if (b0 < 0) return false
            val b1 = inp.read(); if (b1 < 0) return false
            val opcode = b0 and 0x0F
            val masked = b1 and 0x80 != 0
            var len = (b1 and 0x7F).toLong()
            if (len == 126L) len = ((readByte() shl 8) or readByte()).toLong()
            else if (len == 127L) { len = 0; repeat(8) { len = (len shl 8) or readByte().toLong() } }
            if (len < 0 || len > 16 * 1024 * 1024) throw IOException("WebSocket frame too large")
            val mask = if (masked) ByteArray(4).also { readFull(it) } else null
            val data = ByteArray(len.toInt()).also { readFull(it) }
            if (mask != null) for (i in data.indices) data[i] = (data[i].toInt() xor mask[i % 4].toInt()).toByte()
            when (opcode) {
                0, 1, 2 -> { buf = data; pos = 0; if (data.isNotEmpty()) return true }
                8 -> return false
                9 -> try { onPing(data) } catch (e: Exception) {}
                10 -> {}
                else -> throw IOException("WebSocket opcode $opcode")
            }
        }
    }

    private fun readByte(): Int { val v = inp.read(); if (v < 0) throw IOException("WebSocket EOF"); return v }
    private fun readFull(b: ByteArray) {
        var o = 0
        while (o < b.size) { val k = inp.read(b, o, b.size - o); if (k < 0) throw IOException("WebSocket EOF"); o += k }
    }
}

/** Builds the layered socket for one SSH mode. JSch calls this instead of opening TCP itself. */
/** Settings TLS type -> SSLSocket protocols. Auto/null = platform default. Pure, unit-tested. */
internal object TlsType {
    fun protocols(setting: String?): Array<String>? = when (setting?.trim()) {
        "TLSv1.3" -> arrayOf("TLSv1.3")
        "TLSv1.2" -> arrayOf("TLSv1.2")
        else -> null
    }
}

class LayeredSocketFactory(private val n: Node, private val quiet: Boolean = false,
                           private val tlsType: String = "Auto",
                           /** null = decide from the server's first byte; true/false = WebSocket frames / plain SSH. */
                           private val forceWs: Boolean? = null,
                           /** The whole login must be done by then (elapsed ms), whatever way it tries. */
                           private val deadline: Long = Long.MAX_VALUE) : SocketFactory {
    /** [max] ms, or what is left of the whole login's time when that is less. */
    private fun left(max: Int): Int {
        if (deadline == Long.MAX_VALUE) return max
        val l = deadline - System.nanoTime() / 1_000_000
        if (l <= 0) throw IOException("The server did not answer in time")
        return minOf(l, max.toLong()).toInt().coerceAtLeast(1)
    }
    /** The framing was a guess (server silent / unknown first byte): a failed login may retry the other way. */
    @Volatile var guessed = false
        private set
    /** WebSocket frames used on the last socket (null = not a WS mode). */
    @Volatile var usedWs: Boolean? = null
        private set
    fun framingKey() = n.addr + ":" + n.port + "|" + n.payload.hashCode() + "|" + n.sshMode
    /** True once the real "SSH-…" identification line was seen (and logged) on the transport. */
    @Volatile var bannerLogged = false
        private set
    private val secrets get() = listOf(n.id.substringAfter(':', ""))
    private fun log(s: String) { if (!quiet) Core.log(SshLog.maskSecrets(s, secrets)) }
    override fun createSocket(host: String, port: Int): Socket {
        // Proxy + payload (WS proxy modes): send the payload to the proxy first (the old
        // "SSH Proxy + payload" way, what injector apps do), and if the proxy refuses it,
        // fall back to CONNECT first and the payload inside. The order that worked is
        // remembered for this config, so reconnects go straight to it.
        val viaProxy0 = n.sshMode in Node.SSH_PROXY_MODES
        val useWs0 = n.sshMode in Node.SSH_WS_MODES
        if (!(viaProxy0 && useWs0 && n.payload.isNotEmpty())) return build(payloadFirst = false)
        val key = orderKey()
        val first = ORDER[key] ?: true
        return try {
            build(payloadFirst = first).also { ORDER[key] = first }
        } catch (e: IOException) {
            log((if (first) "Proxy did not take the payload first" else "CONNECT first did not work") + ": " +
                SshLog.sanitize(e.message ?: "failed", secrets, 120) + " · trying " + (if (first) "CONNECT first" else "the payload first"))
            build(payloadFirst = !first).also { ORDER[key] = !first }
        }
    }

    private fun orderKey() = n.addr + ":" + n.port + "|" + n.proxyHost + ":" + n.proxyPort + "|" + n.payload.hashCode() + "|" + n.sshMode

    private fun build(payloadFirst: Boolean): Socket {
        val mode = n.sshMode
        val viaProxy = mode in Node.SSH_PROXY_MODES
        val useTls = mode in Node.SSH_TLS_MODES
        val useWs = mode in Node.SSH_WS_MODES
        val connectHost = if (viaProxy) n.proxyHost else n.addr
        val connectPort = if (viaProxy) n.proxyPort else n.port
        if (connectHost.isEmpty()) throw IOException(if (viaProxy) "Proxy host is empty" else "Server address is empty")
        log(if (viaProxy) "Connecting to proxy " + (if (n.locked) "•••" else SshTransport.hostPort(connectHost, connectPort)) +
                " for server " + (if (n.locked) "•••" else SshTransport.hostPort(n.addr, n.port))
            else "Connecting to server " + (if (n.locked) "•••" else SshTransport.hostPort(n.addr, n.port)))
        val raw = Socket()
        raw.tcpNoDelay = true
        // Short, clear limits: a server that does not answer fails in seconds with a reason,
        // instead of leaving "Connecting…" on screen for minutes.
        try { raw.connect(InetSocketAddress(InetAddress.getByName(connectHost), connectPort), left(10000)) }
        catch (e: java.net.SocketTimeoutException) { try { raw.close() } catch (x: Exception) {}
            throw IOException((if (viaProxy) "The proxy" else "The server") + " did not answer within 10 s") }
        raw.soTimeout = left(15000)
        try {
            var inp: InputStream = raw.getInputStream()
            var out: OutputStream = raw.getOutputStream()
            var payloadSent = false
            if (viaProxy) {
                if ((mode == "proxy" || payloadFirst) && n.payload.isNotEmpty()) {
                    sendPayload(inp, out, setOf(101, 200), "Proxy payload")
                    payloadSent = true
                } else {
                    val target = SshTransport.hostPort(n.addr, n.port)
                    val req = "CONNECT $target HTTP/1.1\r\nHost: $target\r\nProxy-Connection: Keep-Alive\r\n\r\n"
                    log("Sending CONNECT request: CONNECT " + (if (n.locked) "•••" else target) + " HTTP/1.1")
                    out.write(req.toByteArray(Charsets.UTF_8)); out.flush()
                    val status = readHeaders(inp)
                    log("Proxy response: " + SshLog.sanitize(status, secrets, 120))
                    if (!SshTransport.statusMatches(status, "", setOf(200)))
                        throw IOException("Proxy CONNECT failed: " + status.take(80))
                }
            }
            if (useTls) {
                val sni = n.sni.ifEmpty { n.host.ifEmpty { n.addr } }
                val ctx = if (n.insecure) {
                    log("SSH TLS: certificate verification OFF (insecure=1)" + if (n.locked) "" else " for " + n.addr)
                    SSLContext.getInstance("TLS").apply {
                        init(null, arrayOf<TrustManager>(object : X509TrustManager {
                            override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
                            override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
                            override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
                        }), null)
                    }
                } else SSLContext.getDefault()
                // Peer host = the SNI name as entered (free-form, any domain), so the
                // certificate is verified against the SNI host, NetMod / HTTP Custom style.
                val tls = ctx.socketFactory.createSocket(raw, sni.ifEmpty { n.addr }, n.port, true) as SSLSocket
                val params = tls.sslParameters
                if (sni.isNotEmpty() && !sni.all { it.isDigit() || it == '.' })
                    try { params.serverNames = listOf(SNIHostName(sni)) } catch (e: Exception) { /* free-form SNI the platform rejects: connect without SNI instead of crashing */ }
                if (!n.insecure) params.endpointIdentificationAlgorithm = "HTTPS"
                if (useWs && android.os.Build.VERSION.SDK_INT >= 29) params.applicationProtocols = arrayOf("http/1.1")
                TlsType.protocols(tlsType)?.let { want ->
                    val ok = want.filter { it in tls.supportedProtocols }
                    if (ok.isNotEmpty()) tls.enabledProtocols = ok.toTypedArray()
                }
                tls.sslParameters = params
                tls.soTimeout = left(15000)
                log("SSL handshakes")   // the SNI name is never written to the log
                tls.startHandshake()
                log(SshLog.sslVersion(tls.session.protocol) + " · cipher " + tls.session.cipherSuite)
                // Skip TLS verification ON = certificate not checked at all (editor promise,
                // NetMod style). An explicit pin is only enforced when verification is ON.
                val wantPin = if (n.insecure) "" else Node.pinNormalize(n.pcs)
                if (wantPin.isNotEmpty()) {
                    val cert = tls.session.peerCertificates.firstOrNull() as? X509Certificate
                    val sha = cert?.let { MessageDigest.getInstance("SHA-256").digest(it.encoded).joinToString("") { b -> "%02x".format(b) } } ?: ""
                    if (sha != wantPin) throw IOException("TLS certificate pin mismatch (server certificate changed; clear the pin or turn Skip TLS verification on)")
                }
                inp = tls.inputStream; out = tls.outputStream
                return finish(raw, inp, out, useWs, tls, payloadSent)
            }
            return finish(raw, inp, out, useWs, payloadSent = payloadSent)
        } catch (e: Exception) {
            try { raw.close() } catch (x: Exception) {}
            if (e is java.net.SocketTimeoutException) throw IOException("No answer from " + (if (viaProxy) "the proxy" else "the server") + " within 15 s")
            throw if (e is IOException) e else IOException(e.message ?: "connect failed")
        }
    }

    private fun finish(raw: Socket, inp0: InputStream, out0: OutputStream, useWs: Boolean, tls: Socket? = null,
                       payloadSent: Boolean = false): Socket {
        var inp = inp0; var out = out0
        if (useWs && payloadSent) {
            // The payload already went to the proxy: no second request, just see how the server talks.
            val (i2, ws) = detectFraming(inp, tls ?: raw, assumeRaw = true)
            inp = i2
            if (ws) { val wsOut = WsOutputStream(out); inp = WsInputStream(inp) { p -> wsOut.pong(p) }; out = wsOut }
        } else if (useWs) {
            val path = n.path.ifEmpty { "/" }
            val hostHeader = n.host.ifEmpty {
                if (n.port == 80 || n.port == 443) (if (n.addr.contains(':') && !n.addr.startsWith("[")) "[${n.addr}]" else n.addr)
                else SshTransport.hostPort(n.addr, n.port)
            }
            if (n.payload.isNotEmpty()) {
                sendPayload(inp, out, setOf(101, 200), "WebSocket payload")
            } else {
                val key = java.util.Base64.getEncoder().encodeToString(ByteArray(16).also { SecureRandom().nextBytes(it) })
                val req = "GET $path HTTP/1.1\r\nHost: $hostHeader\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
                    "Sec-WebSocket-Key: $key\r\nSec-WebSocket-Version: 13\r\nUser-Agent: ReXVPN\r\n\r\n"
                log("Sending WebSocket upgrade request: GET " + (if (n.locked) "•••" else path) + " HTTP/1.1" +
                    if (n.locked) "" else " · Host: " + hostHeader)
                out.write(req.toByteArray(Charsets.UTF_8)); out.flush()
                val status = readHeaders(inp)
                log("WebSocket response: " + SshLog.sanitize(status, secrets, 120))
                if (!SshTransport.statusMatches(status, n.respStatus)) throw IOException("WebSocket upgrade failed: " + status.take(80))
            }
            // Most SSH WS servers speak plain SSH after the 101 / 200 answer; real WebSocket
            // servers send WebSocket frames. Look at the server's first byte and follow it
            // (raw=1 on an old link still forces plain SSH).
            val (i2, ws) = detectFraming(inp, tls ?: raw, assumeRaw = n.payload.isNotEmpty())
            inp = i2
            if (ws) {
                val wsOut = WsOutputStream(out)
                inp = WsInputStream(inp) { p -> wsOut.pong(p) }
                out = wsOut
            }
        }
        if (!useWs && n.payload.isNotEmpty() && n.sshMode != "proxy") {
            // Plain SSH / SSH TLS / SSH Proxy TLS with a payload: send it (inside TLS if
            // there is any) and read the response before the SSH banner starts.
            sendPayload(inp, out, setOf(101, 200), "Payload")
        }
        raw.soTimeout = 0
        tls?.soTimeout = 0   // disarm the handshake timeout on the TLS layer too
        // A guessed framing gets a short deadline for the server's "SSH-" line, so a wrong
        // guess fails fast and the login retries the other way.
        // Every SSH mode: the server's "SSH-" line must come quickly (a guessed framing: sooner,
        // so a wrong guess retries the other way at once). A silent server fails with a reason.
        inp = BannerDeadline(inp, tls ?: raw, left(if (guessed) 12000 else 15000).toLong())
        if (!quiet) inp = SshBannerSniffer(inp) { line ->
            if (line.startsWith("SSH-")) { bannerLogged = true; log("Server version: " + SshLog.sanitize(line, secrets, 120)) }
            else SshLog.serverMessageLines(line, secrets).forEach { log(it) }
        }
        return LayeredSocket(raw, inp, out, tls ?: raw)
    }

    /**
     * After the upgrade/payload answer: does the server send plain SSH ("SSH-…") or
     * WebSocket frames? The first byte decides; nothing is consumed. A second HTTP answer
     * (some payloads get two, e.g. 200 then 101) is read and skipped. If the server says
     * nothing for a few seconds, [assumeRaw] decides (payload = plain SSH, like the
     * injector apps; our own RFC upgrade = WebSocket).
     */
    private fun detectFraming(inp0: InputStream, timeoutSock: Socket, assumeRaw: Boolean): Pair<InputStream, Boolean> {
        val inp = java.io.PushbackInputStream(inp0, 1)
        guessed = false
        if (n.wsRaw) { log("WebSocket: plain SSH after the answer (raw=1)"); usedWs = false; return inp to false }
        forceWs?.let { log("WebSocket: trying " + (if (it) "WebSocket frames" else "plain SSH")); usedWs = it; return inp to it }
        val r = detectRaw(inp, timeoutSock, assumeRaw)
        usedWs = r.second
        return r
    }

    private fun detectRaw(inp: java.io.PushbackInputStream, timeoutSock: Socket, assumeRaw: Boolean): Pair<InputStream, Boolean> {
        // a guess that worked before for this server wins over the default guess
        val learned = FRAMING[framingKey()]
        val old = try { timeoutSock.soTimeout } catch (e: Exception) { 30000 }
        try {
            repeat(3) {
                try { timeoutSock.soTimeout = left(5000) } catch (e: Exception) { }
                val b = try { inp.read() } catch (e: java.net.SocketTimeoutException) {
                    guessed = true
                    val ws = learned ?: !assumeRaw
                    log("WebSocket: server waits for us · using " + (if (ws) "WebSocket frames" else "plain SSH"))
                    return inp to ws
                }
                if (b < 0) throw IOException("Server closed the connection after the answer")
                inp.unread(b)
                when (SshTransport.framingOf(b)) {
                    SshTransport.Framing.RAW -> { log("WebSocket: server speaks plain SSH"); return inp to false }
                    SshTransport.Framing.WS -> { log("WebSocket: server sends WebSocket frames"); return inp to true }
                    SshTransport.Framing.HTTP -> {
                        val st = readHeaders(inp)
                        log("Next response: " + SshLog.sanitize(st, secrets, 120))
                    }
                    SshTransport.Framing.UNKNOWN -> { guessed = true; val ws = learned ?: false
                        log("WebSocket: unknown first byte, using " + (if (ws) "WebSocket frames" else "plain SSH")); return inp to ws }
                }
            }
            return inp to false
        } finally { try { timeoutSock.soTimeout = old } catch (e: Exception) { } }
    }

    /**
     * Send the custom payload and check the response status.
     * post_request: whole payload, then read the response.
     * pre_request: with [split], read the response between the two payload parts, then send the rest.
     */
    private fun sendPayload(inp: InputStream, out: OutputStream, defaults: Set<Int>, what: String) {
        fun expand(t: String) = SshTransport.expandPayload(t, n.addr, n.port, n.proxyHost, n.proxyPort)
        fun check() {
            val status = readHeaders(inp)
            if (!SshTransport.statusMatches(status, n.respStatus, defaults))
                throw IOException(what + " failed: " + status.take(80) +
                    if (n.respStatus.isNotEmpty()) " (expected " + n.respStatus + ")" else "")
            log(what + " response: " + SshLog.sanitize(status, secrets, 120))
        }
        if (n.respPos == "pre_request" && n.payload.contains("[split]")) {
            val parts = n.payload.split("[split]")
            val first = expand(parts[0])
            SshLog.payloadLines(first, n.locked, secrets).forEach { log(it) }
            out.write(first.toByteArray(Charsets.UTF_8)); out.flush()
            log(SshLog.responsePreRequest(n.respStatus))
            check()
            val rest = expand(parts.drop(1).joinToString(""))
            SshLog.payloadLines(rest, n.locked, secrets, rest = true).forEach { log(it) }
            out.write(rest.toByteArray(Charsets.UTF_8)); out.flush()
        } else {
            val whole = expand(n.payload)
            SshLog.payloadLines(whole, n.locked, secrets).forEach { log(it) }
            out.write(whole.toByteArray(Charsets.UTF_8)); out.flush()
            if (n.respPos == "pre_request") log(SshLog.responsePreRequest(n.respStatus))
            check()
        }
    }

    private fun readHeaders(inp: InputStream): String = SshTransport.readHttpHeaders(inp)

    override fun getInputStream(socket: Socket): InputStream = socket.getInputStream()
    override fun getOutputStream(socket: Socket): OutputStream = socket.getOutputStream()

    companion object {
        /** Which proxy order worked last per config (payload first = true). */
        private val ORDER = java.util.concurrent.ConcurrentHashMap<String, Boolean>()
        /** Framing that logged in last per config, when the server gave no clear sign (true = WebSocket). */
        internal val FRAMING = java.util.concurrent.ConcurrentHashMap<String, Boolean>()
    }
}

/** One opened TCP stream to a destination (SSH channel or SOCKS5 CONNECT). */
class TcpConn(val inp: InputStream, val out: OutputStream, val close: () -> Unit)

/** Local SOCKS5 (no auth) for Xray: CONNECT opens one SSH direct-tcpip channel (or a
 *  SOCKS5 CONNECT for plain SOCKS configs); UDP ASSOCIATE relays via badvpn-udpgw
 *  when a [relay] is given, so game/voice UDP works over SSH like NetMod. */
class SshSocks(
    private val session: () -> Session?,
    private val openTcp: ((String, Int) -> TcpConn)? = null,
    val relay: UdpRelay? = null,
) {
    private var server: ServerSocket? = null
    @Volatile private var running = false
    var port = 0
        private set

    fun start() {
        val ss = ServerSocket(0, 64, InetAddress.getByName("127.0.0.1"))
        server = ss
        port = ss.localPort
        running = true
        Thread {
            while (running) {
                val s = try { ss.accept() } catch (e: Exception) { break }
                Thread { client(s) }.start()
            }
        }.start()
    }

    fun stop() {
        running = false
        try { server?.close() } catch (e: Exception) {}
        server = null
        try { relay?.stop() } catch (e: Exception) {}
    }

    private fun client(s: Socket) {
        try {
            s.tcpNoDelay = true
            val i = s.getInputStream(); val o = s.getOutputStream()
            if (i.read() != 5) { s.close(); return }
            val nm = i.read(); if (nm < 0) { s.close(); return }; repeat(nm) { i.read() }
            o.write(byteArrayOf(5, 0)); o.flush()
            if (i.read() != 5) { s.close(); return }
            val cmd = i.read(); i.read()
            val host = when (i.read()) {
                1 -> ByteArray(4).also { readFull(i, it) }.joinToString(".") { (it.toInt() and 255).toString() }
                3 -> { val len = i.read(); if (len <= 0) { s.close(); return }
                    String(ByteArray(len).also { readFull(i, it) }, Charsets.UTF_8) }
                4 -> InetAddress.getByAddress(ByteArray(16).also { readFull(i, it) }).hostAddress ?: ""
                else -> { s.close(); return }
            }
            val pHi = i.read(); val pLo = i.read()
            if (pHi < 0 || pLo < 0) { s.close(); return }
            val port = (pHi shl 8) or pLo
            fun reply(code: Int) { try { o.write(byteArrayOf(5, code.toByte(), 0, 1, 0, 0, 0, 0, 0, 0)); o.flush() } catch (e: Exception) {} }
            if (cmd == 3) {   // UDP ASSOCIATE -> badvpn-udpgw relay
                val assoc = relay?.associate() ?: run { reply(7); s.close(); return }
                val (udpSock, udpPort) = assoc
                o.write(byteArrayOf(5, 0, 0, 1, 127, 0, 0, 1,
                    (udpPort shr 8).toByte(), udpPort.toByte())); o.flush()
                try { while (i.read() >= 0) {} } catch (e: Exception) {}   // association lives with the control connection
                try { udpSock.close() } catch (e: Exception) {}
                s.close(); return
            }
            if (cmd != 1) { reply(7); s.close(); return }
            val conn = try {
                openTcp?.invoke(host, port) ?: run {
                    val ses = session() ?: run { reply(1); s.close(); return }
                    val ch = ses.openChannel("direct-tcpip") as ChannelDirectTCPIP
                    bigWindow(ch)
                    ch.setHost(host)
                    ch.setPort(port)
                    val ci = ch.inputStream
                    val co = ch.outputStream
                    try { ch.connect(20000) } catch (e: Exception) { reply(5); throw e }
                    TcpConn(ci, co) { try { ch.disconnect() } catch (e: Exception) {} }
                }
            } catch (e: Exception) { reply(5); throw e }
            o.write(byteArrayOf(5, 0, 0, 1, 0, 0, 0, 0, 0, 0)); o.flush()
            val t = Thread { pump(conn.inp, o); try { s.shutdownOutput() } catch (e: Exception) {} }
            t.start()
            pump(i, conn.out)
            try { conn.out.close() } catch (e: Exception) {}
            t.join(30000)
            conn.close()
        } catch (e: Exception) {
        } finally { try { s.close() } catch (e: Exception) {} }
    }

    /** JSch's default 128 KB channel window caps throughput on high-latency links; 4 MB / 32 KB packets fix that. */
    private fun bigWindow(ch: com.jcraft.jsch.Channel) {
        try {
            val k = com.jcraft.jsch.Channel::class.java
            fun call(m: String, v: Int) = k.getDeclaredMethod(m, Int::class.javaPrimitiveType).also { it.isAccessible = true }.invoke(ch, v)
            call("setLocalWindowSizeMax", 4 shl 20)
            call("setLocalWindowSize", 4 shl 20)
            call("setLocalPacketSize", 0x8000)
        } catch (e: Throwable) {}
    }

    private fun pump(a: InputStream, b: OutputStream) {
        val buf = ByteArray(65536)
        try {
            while (true) {
                val k = a.read(buf)
                if (k < 0) break
                b.write(buf, 0, k)
                b.flush()
            }
        } catch (e: Exception) {}
    }

    private fun readFull(i: InputStream, b: ByteArray) {
        var o = 0
        while (o < b.size) { val k = i.read(b, o, b.size - o); if (k < 0) throw IOException("eof"); o += k }
    }
}

/**
 * Answers keyboard-interactive prompts with the config password. Without a UserInfo JSch
 * cannot do keyboard-interactive at all, and servers that offer only that method (PAM-backed
 * OpenSSH, some panels) would reject a correct password.
 */
class PasswordUserInfo(
    private val pw: String,
    private val onMessage: (String) -> Unit = {},
) : UserInfo, com.jcraft.jsch.UIKeyboardInteractive {
    override fun getPassword(): String = pw
    override fun promptPassword(message: String?): Boolean = true
    override fun promptPassphrase(message: String?): Boolean = false
    override fun getPassphrase(): String? = null
    override fun promptYesNo(message: String?): Boolean = false
    override fun showMessage(message: String?) { if (!message.isNullOrBlank()) try { onMessage(message) } catch (e: Exception) {} }
    override fun promptKeyboardInteractive(
        destination: String?, name: String?, instruction: String?,
        prompt: Array<out String>?, echo: BooleanArray?,
    ): Array<String> {
        // The panel's keyboard-interactive name/instruction is its server message.
        val msg = listOf(name, instruction).filter { !it.isNullOrBlank() }.joinToString("\n")
        if (msg.isNotEmpty()) try { onMessage(msg) } catch (e: Exception) {}
        return Array(prompt?.size ?: 0) { pw }
    }
}

/** One SSH session over the layered socket, exposed to Xray as a local SOCKS5 port. */
class SshHelper(private val c: Context, private val n: Node, private val quiet: Boolean = false) : Helper {
    private var session: Session? = null
    private var socks: SshSocks? = null
    @Volatile private var running = false
    @Volatile private var dead = false
    override var port = 0
        private set
    override val alive: Boolean get() = running && session?.isConnected == true

    /** UDP via badvpn-udpgw on the server (127.0.0.1:<Settings UDPGW port>, default 7300). */
    private val relay: UdpRelay by lazy {
        lateinit var r: UdpRelay
        r = UdpRelay {
            val ses = session ?: return@UdpRelay null
            val ch = ses.openChannel("direct-tcpip") as ChannelDirectTCPIP
            bigWindow(ch)
            ch.setHost("127.0.0.1")
            ch.setPort(Core.udpgwPort(c))
            val ci = ch.inputStream; val co = ch.outputStream
            ch.connect(15000)
            UdpGwClient(ci, co, { conid, src, srcPort, payload -> r.onGwPacket(conid, src, srcPort, payload) },
                { try { ch.disconnect() } catch (e: Exception) {} }).also { it.start() }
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
        val user = n.id.substringBefore(':')
        val pw = n.id.substringAfter(':', "")
        if (user.isEmpty() || pw.isEmpty()) throw Exception("SSH username:password is missing")
        if (n.sshMode in Node.SSH_PROXY_MODES && n.proxyHost.isEmpty()) throw Exception("Proxy host is missing")
        val label = Node.SSH_MODES[n.sshMode] ?: "SSH"
        if (!quiet) Core.log(label + " · " + (if (n.locked) "•••" else n.addr + ":" + n.port) +
            (if (n.sshMode in Node.SSH_PROXY_MODES) " via proxy " + (if (n.locked) "•••" else n.proxyHost + ":" + n.proxyPort) else "") +
            (if (n.sshMode in Node.SSH_WS_MODES && !n.locked) " · " + n.path.ifEmpty { "/" } else ""))
        val deadline = System.nanoTime() / 1_000_000 + LOGIN_MS   // all tries together, not each one
        val (ses, factory) = try { login(user, pw, label, null, deadline) } catch (e: Exception) {
            // The WebSocket framing was only a guess and the login failed: try the other way once.
            val f0 = lastFactory
            if (dead || f0 == null || !f0.guessed || f0.usedWs == null || AuthFail.isAuth(e.message) || deadline - System.nanoTime() / 1_000_000 < 3000) throw e
            if (!quiet) Core.log("Login failed with " + (if (f0.usedWs == true) "WebSocket frames" else "plain SSH") + ", trying the other way")
            login(user, pw, label, f0.usedWs != true, deadline)
        }
        factory.usedWs?.let { if (factory.guessed || lastForced) LayeredSocketFactory.FRAMING[factory.framingKey()] = it }
        if (dead) { ses.disconnect(); throw Exception("stopped") }
        if (!quiet && !factory.bannerLogged) ses.serverVersion?.takeIf { it.isNotBlank() }
            ?.let { Core.log("Server version: " + SshLog.sanitize(it, listOf(pw), 120)) }
        if (!quiet) Core.log("SSH login OK ($label)")
        val ss = SshSocks({ session }, relay = relay)
        ss.start()
        socks = ss
        port = ss.port
        if (!quiet) Core.log("SSH Dynamic SOCKS forwarding listening on 127.0.0.1:" + ss.port)
        running = true
    }

    @Volatile private var lastFactory: LayeredSocketFactory? = null
    @Volatile private var lastForced = false
    /** The longest one SSH connect may take, all its ways of trying together. */
    private val LOGIN_MS = 35_000L

    private fun login(user: String, pw: String, label: String, forceWs: Boolean?, deadline: Long): Pair<Session, LayeredSocketFactory> {
        val jsch = JSch()
        jsch.hostKeyRepository = PinningHostKeyRepository(c, n.addr + ":" + n.port + ":" + user, n.hostKey, quiet)
        val ses = jsch.getSession(user, n.addr, n.port)
        ses.setPassword(pw)
        val seenMessages = java.util.Collections.synchronizedSet(mutableSetOf<String>())
        ses.userInfo = PasswordUserInfo(pw) { msg ->
            if (!quiet) for (line in SshLog.serverMessageLines(msg, listOf(pw, user)))
                if (seenMessages.add(line)) Core.log(line)
        }
        val factory = LayeredSocketFactory(n, quiet, Store.str(c, "tlstype", "Auto"), forceWs, deadline)
        lastFactory = factory; lastForced = forceWs != null
        ses.setSocketFactory(factory)
        ses.setConfig("StrictHostKeyChecking", "yes")
        ses.setConfig("PreferredAuthentications", "password,keyboard-interactive")
        ses.setConfig("compression.s2c", "none")
        ses.setConfig("compression.c2s", "none")
        val ciph = "aes128-gcm@openssh.com,aes256-gcm@openssh.com,aes128-ctr,chacha20-poly1305@openssh.com,aes256-ctr"
        ses.setConfig("cipher.s2c", ciph); ses.setConfig("cipher.c2s", ciph)
        ses.setServerAliveInterval(30000)   // battery: fewer radio wake-ups, still well inside NAT timeouts
        ses.setServerAliveCountMax(3)
        session = ses   // before connect, so stop() can interrupt a login still in progress
        try { ses.connect((deadline - System.nanoTime() / 1_000_000).coerceIn(1000, 30000).toInt()) } catch (e: Exception) { session = null
            throw Exception(AuthFail.clearOrNull(label, e.message) ?: (label + " login: " + (e.message ?: "failed"))) }
        return ses to factory
    }

    private fun bigWindow(ch: com.jcraft.jsch.Channel) {
        try {
            val k = com.jcraft.jsch.Channel::class.java
            fun call(m: String, v: Int) = k.getDeclaredMethod(m, Int::class.javaPrimitiveType).also { it.isAccessible = true }.invoke(ch, v)
            call("setLocalWindowSizeMax", 4 shl 20)
            call("setLocalWindowSize", 4 shl 20)
            call("setLocalPacketSize", 0x8000)
        } catch (e: Throwable) {}
    }

    override fun stop() {
        dead = true
        running = false
        try { socks?.stop() } catch (e: Exception) {}
        try { session?.disconnect() } catch (e: Exception) {}
        session = null
    }
}

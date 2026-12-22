package com.rex.vpn

import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Network engine behind the Tools IP + DNS leak test.
 *
 * The app process is excluded from its own TUN, so a plain socket from here would
 * always show the real (un-tunnelled) egress. When the VPN is connected the caller
 * therefore passes the port/credentials of the authenticated loopback SOCKS5 inbound
 * that Xray exposes for exactly this purpose, and every probe below is tunnelled
 * through it — the answers then describe what the outside world sees for tunnelled
 * traffic. When disconnected the probes go direct, showing the real IP/DNS.
 *
 * Pure JVM on purpose (no Android classes, no external libraries): the SOCKS5
 * handshake, the DNS-over-TCP query and the HTTP/1.1 exchanges are implemented by
 * hand so this file stays unit-testable on the JVM. All entry points block, so call
 * them off the UI thread; none of them throws — failures land in the result's
 * `error` field (empty on success).
 */
object ToolsNet {

    // ------------------------------------------------------------------ leak test

    data class LeakResult(
        val ip: String,
        val country: String,
        val countryCode: String,
        val isp: String,
        val dnsEgressIp: String,
        val dnsEgressCountryCode: String,
        val error: String,
        val city: String = ""
    )

    /**
     * Public IP / country / ISP (ipwho.is) plus the egress IP of the DNS resolver
     * that answers for us (Cloudflare's `whoami.cloudflare` TXT over DNS-over-TCP
     * to 1.1.1.1:53) and that resolver's country. Both probes use the SOCKS5 proxy
     * when [connected] and [proxyPort] is valid, otherwise they go direct.
     * ~8s timeouts per probe. A failed DNS probe only leaves its fields empty;
     * [LeakResult.error] is set when the main IP lookup fails.
     */
    fun leak(connected: Boolean, proxyPort: Int, proxyUser: String, proxyPass: String): LeakResult {
        val route = Route(connected, proxyPort, proxyUser, proxyPass)
        var ip = ""; var country = ""; var code = ""; var isp = ""; var error = ""; var city = ""
        try {
            val body = httpsGet(route, "ipwho.is", "/", LEAK_TIMEOUT_MS)
            ip = jsonString(body, "ip")
            country = jsonString(body, "country")
            code = jsonString(body, "country_code")
            isp = jsonString(body, "isp")          // nested under "connection", unique key
            city = jsonString(body, "city")
            if (ip.isEmpty()) error = "IP lookup returned no address"
        } catch (e: Exception) {
            error = "IP lookup failed: ${msg(e)}"
        }
        var dnsIp = ""; var dnsCode = ""
        try {
            dnsIp = dnsEgress(route)
            if (dnsIp.isNotEmpty()) {
                try {
                    dnsCode = jsonString(httpsGet(route, "ipwho.is", "/$dnsIp", LEAK_TIMEOUT_MS), "country_code")
                } catch (e: Exception) { /* resolver country is a bonus, not fatal */ }
            }
        } catch (e: Exception) { /* empty dns fields signal the failure */ }
        return LeakResult(ip, country, code, isp, dnsIp, dnsCode, error, city)
    }

    /**
     * Pure verdict over a [leak] result. Returns (protected, human detail).
     * [serverCountryCode] is the country the selected server is supposed to be in
     * (null/blank = unknown, then only the DNS check decides and the detail says
     * so). [dnsServers] are the resolver IPs observed/configured for the tunnel,
     * [expectedDns] the ones the tunnel is configured to use; a DNS leak is
     * flagged when resolvers were observed, an expectation exists, and none match.
     */
    fun verdict(
        connected: Boolean,
        ipCountryCode: String,
        serverCountryCode: String?,
        dnsServers: List<String>,
        expectedDns: List<String>
    ): Pair<Boolean, String> {
        if (!connected) return false to "❌ Not protected — VPN is off, this is your real IP/DNS"
        val ipCode = ipCountryCode.trim().uppercase()
        val serverCode = serverCountryCode?.trim()?.uppercase().orEmpty()
            .takeIf { it.length == 2 && it.all { c -> c in 'A'..'Z' } } ?: ""
        val dns = dnsServers.map { it.trim().lowercase() }.filter { it.isNotEmpty() }.distinct()
        val expected = expectedDns.map { it.trim().lowercase() }.filter { it.isNotEmpty() }.distinct()

        val problems = mutableListOf<String>()
        if (serverCode.isNotEmpty() && ipCode.isNotEmpty() && ipCode != serverCode)
            problems += "IP country $ipCode ≠ server country $serverCode"
        if (dns.isNotEmpty() && expected.isNotEmpty() && dns.none { it in expected })
            problems += "DNS resolver ${dns.joinToString(", ")} is not the tunnel DNS (${expected.joinToString(", ")})"

        val notes = mutableListOf<String>()
        if (serverCode.isEmpty()) notes += "server country unknown — country check skipped"
        if (ipCode.isEmpty()) notes += "IP country unknown"
        if (dns.isEmpty()) notes += "no DNS resolver reported"
        else if (expected.isEmpty()) notes += "no expected DNS to compare against"

        return if (problems.isEmpty()) {
            true to "✅ No leak detected" +
                if (notes.isEmpty()) "" else " (${notes.joinToString("; ")})"
        } else {
            false to "❌ Leak detected — " + (problems + notes).joinToString("; ")
        }
    }

    /** A DNS query packet (no TCP length prefix) asking for TXT records of [name]. */
    fun dnsTxtQuery(name: String, id: Int): ByteArray {
        val out = ByteArrayOutputStream()
        fun u16(v: Int) { out.write((v shr 8) and 0xFF); out.write(v and 0xFF) }
        u16(id and 0xFFFF)
        u16(0x0100)                 // RD set
        u16(1); u16(0); u16(0); u16(0)   // QDCOUNT=1, AN/NS/AR=0
        val labels = name.trim().trimEnd('.').split('.').filter { it.isNotEmpty() }
        for (label in labels) {
            val b = label.toByteArray(Charsets.UTF_8)
            require(b.size <= 63) { "DNS label too long: $label" }
            out.write(b.size); out.write(b)
        }
        out.write(0)                // root
        u16(16)                     // QTYPE=TXT
        u16(1)                      // QCLASS=IN
        return out.toByteArray()
    }

    /**
     * TXT answers from a DNS response packet, one string per TXT record (the
     * character-strings inside a record are joined, as DNS intends). Handles
     * compression pointers in question/answer names and skips non-TXT answers.
     * Malformed/truncated packets yield whatever was parsed before the damage —
     * never throws.
     */
    fun parseDnsTxt(resp: ByteArray): List<String> {
        val out = mutableListOf<String>()
        try {
            if (resp.size < 12) return out
            fun u16(off: Int) = ((resp[off].toInt() and 0xFF) shl 8) or (resp[off + 1].toInt() and 0xFF)
            val qd = u16(4); val an = u16(6)
            var pos = 12
            // Offset just past the name at [off]; a pointer consumes 2 bytes here
            // (its target is never followed, so pointer loops can't hang us).
            fun skipName(off: Int): Int {
                var p = off
                while (true) {
                    if (p >= resp.size) throw IOException("truncated name")
                    val len = resp[p].toInt() and 0xFF
                    when {
                        len == 0 -> return p + 1
                        len and 0xC0 == 0xC0 -> {
                            if (p + 1 >= resp.size) throw IOException("truncated pointer")
                            val target = ((len and 0x3F) shl 8) or (resp[p + 1].toInt() and 0xFF)
                            if (target >= resp.size) throw IOException("pointer out of range")
                            return p + 2
                        }
                        len and 0xC0 != 0 -> throw IOException("bad label type")
                        else -> p += 1 + len
                    }
                }
            }
            repeat(qd) { pos = skipName(pos) + 4 }              // name + QTYPE + QCLASS
            repeat(an) {
                pos = skipName(pos)
                if (pos + 10 > resp.size) return out
                val type = u16(pos)
                val rdlen = u16(pos + 8)
                val rdata = pos + 10
                if (rdata + rdlen > resp.size) return out
                if (type == 16) {                                // TXT
                    val sb = StringBuilder()
                    var p = rdata
                    val end = rdata + rdlen
                    while (p < end) {
                        val len = resp[p].toInt() and 0xFF
                        if (p + 1 + len > end) break
                        sb.append(String(resp, p + 1, len, Charsets.UTF_8))
                        p += 1 + len
                    }
                    if (sb.isNotEmpty()) out += sb.toString()
                }
                pos = rdata + rdlen
            }
        } catch (e: Exception) { /* return what we have */ }
        return out
    }

    // ------------------------------------------------------------------ routing

    private const val LEAK_TIMEOUT_MS = 8_000
    private const val MAX_COLLECT = 2_000_000L   // cap for bodies we keep (JSON)

    private class Route(val connected: Boolean, val port: Int, val user: String, val pass: String) {
        val useProxy get() = connected && port in 1..65535
    }

    private fun msg(e: Exception): String =
        (e.message?.takeIf { it.isNotBlank() } ?: e.javaClass.simpleName)

    /** Plain TCP connection to [host]:[port], via the SOCKS5 proxy when the route says so. */
    private fun openTcp(route: Route, host: String, port: Int, timeoutMs: Int): Socket {
        if (!route.useProxy) {
            val s = Socket()
            try {
                s.connect(InetSocketAddress(host, port), timeoutMs)
                s.soTimeout = timeoutMs
                return s
            } catch (e: Exception) { try { s.close() } catch (_: Exception) {}; throw e }
        }
        val s = Socket()
        try {
            s.connect(InetSocketAddress("127.0.0.1", route.port), timeoutMs)
            s.soTimeout = timeoutMs
            socks5Connect(s, route.user, route.pass, host, port)
            return s
        } catch (e: Exception) { try { s.close() } catch (_: Exception) {}; throw e }
    }

    /** SOCKS5 greeting + username/password auth (when credentials given) + CONNECT by domain name. */
    private fun socks5Connect(s: Socket, user: String, pass: String, host: String, port: Int) {
        val inp = s.getInputStream(); val out = s.getOutputStream()
        fun readFully(buf: ByteArray) {
            var n = 0
            while (n < buf.size) {
                val r = inp.read(buf, n, buf.size - n)
                if (r < 0) throw IOException("SOCKS5 proxy closed the connection")
                n += r
            }
        }
        val hasAuth = user.isNotEmpty() || pass.isNotEmpty()
        out.write(if (hasAuth) byteArrayOf(5, 2, 0, 2) else byteArrayOf(5, 1, 0))
        out.flush()
        val sel = ByteArray(2); readFully(sel)
        if (sel[0].toInt() != 5) throw IOException("SOCKS5 proxy spoke an unexpected protocol")
        when (sel[1].toInt() and 0xFF) {
            0 -> { /* no auth */ }
            2 -> {
                val u = user.toByteArray(Charsets.UTF_8); val p = pass.toByteArray(Charsets.UTF_8)
                if (u.size > 255 || p.size > 255) throw IOException("SOCKS5 credentials too long")
                out.write(1); out.write(u.size); out.write(u); out.write(p.size); out.write(p)
                out.flush()
                val auth = ByteArray(2); readFully(auth)
                if (auth[1].toInt() != 0) throw IOException("SOCKS5 authentication rejected")
            }
            else -> throw IOException("SOCKS5 proxy refused our auth methods")
        }
        val h = host.toByteArray(Charsets.UTF_8)
        if (h.size > 255) throw IOException("host name too long")
        out.write(byteArrayOf(5, 1, 0, 3, h.size.toByte())); out.write(h)
        out.write((port shr 8) and 0xFF); out.write(port and 0xFF)
        out.flush()
        val head = ByteArray(4); readFully(head)
        if (head[0].toInt() != 5) throw IOException("SOCKS5 proxy spoke an unexpected protocol")
        val rep = head[1].toInt() and 0xFF
        if (rep != 0) throw IOException("SOCKS5 CONNECT to $host:$port failed (reply $rep)")
        val addrLen = when (head[3].toInt() and 0xFF) {
            1 -> 4
            3 -> { val l = ByteArray(1); readFully(l); l[0].toInt() and 0xFF }
            4 -> 16
            else -> throw IOException("SOCKS5 reply had a bad address type")
        }
        readFully(ByteArray(addrLen + 2))    // bound address + port, unused
    }

    private class Conn(val socket: Socket, val inp: BufferedInputStream, val out: OutputStream) :
        java.io.Closeable {
        override fun close() { try { socket.close() } catch (_: Exception) {} }
    }

    /** TLS connection to [host]:443 (SNI + hostname verification) over the routed TCP connection. */
    private fun openTls(route: Route, host: String, timeoutMs: Int): Conn {
        val plain = openTcp(route, host, 443, timeoutMs)
        try {
            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
            val tls = factory.createSocket(plain, host, 443, true) as SSLSocket
            tls.soTimeout = timeoutMs
            tls.sslParameters = tls.sslParameters.apply {
                serverNames = listOf(SNIHostName(host))
                endpointIdentificationAlgorithm = "HTTPS"
            }
            tls.startHandshake()
            return Conn(tls, BufferedInputStream(tls.inputStream, 64 * 1024), tls.outputStream)
        } catch (e: Exception) { try { plain.close() } catch (_: Exception) {}; throw e }
    }

    // --------------------------------------------------------------------- HTTP

    private class HttpResult(val status: Int, val body: ByteArray)


    /** One-shot HTTPS GET returning the body as text; throws on non-200. */
    /**
     * Ping through the tunnel's own authenticated loopback SOCKS inbound: time (ms) of one
     * HTTPS request to [url] (e.g. generate_204), or -1. Fallback when Xray's measureDelay fails.
     */
    fun socksPing(port: Int, user: String, pass: String, url: String, timeoutMs: Int = 6000): Int {
        if (port !in 1..65535) return -1
        return try {
            val u = java.net.URI(url)
            val host = u.host ?: return -1
            if (u.scheme != "https") return -1
            val path = (u.rawPath?.ifEmpty { "/" } ?: "/") + (u.rawQuery?.let { "?$it" } ?: "")
            val t0 = System.nanoTime()
            openTls(Route(true, port, user, pass), host, timeoutMs).use { conn ->
                val r = exchange(conn, host, path)
                if (r.status !in 200..399) return -1
            }
            ((System.nanoTime() - t0) / 1_000_000).toInt().coerceAtLeast(1)
        } catch (e: Exception) { -1 }
    }

    private fun httpsGet(route: Route, host: String, path: String, timeoutMs: Int): String {
        openTls(route, host, timeoutMs).use { conn ->
            val r = exchange(conn, host, path)
            if (r.status != 200) throw IOException("$host answered HTTP ${r.status}")
            return String(r.body, Charsets.UTF_8)
        }
    }

    /** One HTTP/1.1 GET on an open [conn]; the (small) body is collected. */
    private fun exchange(conn: Conn, host: String, path: String): HttpResult {
        val head = "GET " + path + " HTTP/1.1\r\nHost: " + host +
            "\r\nUser-Agent: ReXVPN-Tools\r\nAccept: */*\r\nConnection: close\r\n\r\n"
        conn.out.write(head.toByteArray(Charsets.US_ASCII))
        conn.out.flush()
        val (status, headers) = readHead(conn)
        val stored = ByteArrayOutputStream()
        readBody(conn, status, headers, 0L) { buf, off, len ->
            if (stored.size() < MAX_COLLECT)
                stored.write(buf, off, minOf(len.toLong(), MAX_COLLECT - stored.size()).toInt())
        }
        return HttpResult(status, stored.toByteArray())
    }

    /** Status line + headers, up to the blank line. Header names lower-cased. */
    private fun readHead(conn: Conn): Pair<Int, Map<String, String>> {
        val buf = ByteArrayOutputStream()
        var last4 = 0
        while (buf.size() < 64 * 1024) {
            val b = conn.inp.read()
            if (b < 0) throw IOException("connection closed before the response")
            buf.write(b)
            last4 = (last4 shl 8) or b
            if (last4 == 0x0D0A0D0A || (buf.size() >= 2 && last4 and 0xFFFF == 0x0A0A)) break
        }
        val lines = String(buf.toByteArray(), Charsets.ISO_8859_1).split("\r\n", "\n")
        val status = lines.firstOrNull()?.split(' ')?.getOrNull(1)?.toIntOrNull()
            ?: throw IOException("unparseable HTTP response")
        val headers = mutableMapOf<String, String>()
        for (line in lines.drop(1)) {
            val i = line.indexOf(':')
            if (i > 0) headers[line.substring(0, i).trim().lowercase()] = line.substring(i + 1).trim()
        }
        return status to headers
    }

    /** Body per Content-Length / chunked / close-delimited framing; stops at [deadline] if set. */
    private fun readBody(
        conn: Conn, status: Int, headers: Map<String, String>, deadline: Long,
        sink: (ByteArray, Int, Int) -> Unit
    ) {
        if (status == 204 || status == 304 || status in 100..199) return
        val buf = ByteArray(64 * 1024)
        fun expired() = deadline != 0L && System.nanoTime() > deadline
        // Read up to [want] bytes (or to EOF when want<0); false when we should stop.
        fun pump(want: Long): Boolean {
            var left = want
            while (want < 0 || left > 0) {
                if (expired()) return false
                if (deadline != 0L) {
                    val remainMs = (deadline - System.nanoTime()) / 1_000_000
                    if (remainMs <= 0) return false
                    conn.socket.soTimeout = minOf(conn.socket.soTimeout.toLong(), remainMs + 1_000).toInt()
                        .coerceAtLeast(1)
                }
                val toRead = if (want < 0) buf.size else minOf(buf.size.toLong(), left).toInt()
                val n = try { conn.inp.read(buf, 0, toRead) } catch (e: Exception) {
                    if (expired()) return false else throw e
                }
                if (n < 0) return want < 0     // EOF: fine only for close-delimited bodies
                if (n > 0) { sink(buf, 0, n); left -= n }
            }
            return true
        }
        when {
            headers["transfer-encoding"]?.contains("chunked", ignoreCase = true) == true -> {
                while (true) {
                    val sizeLine = readLine(conn) ?: return
                    val size = sizeLine.substringBefore(';').trim().toLongOrNull(16) ?: return
                    if (size == 0L) {           // trailers until the blank line
                        while (true) { val t = readLine(conn); if (t.isNullOrEmpty()) break }
                        return
                    }
                    if (!pump(size)) return
                    readLine(conn)              // CRLF after the chunk
                }
            }
            headers["content-length"]?.toLongOrNull() != null ->
                pump(headers.getValue("content-length").toLong())
            else -> pump(-1)                    // close-delimited
        }
    }

    /** One CRLF/LF-terminated line without the terminator; null at EOF with nothing read. */
    private fun readLine(conn: Conn): String? {
        val sb = StringBuilder()
        while (sb.length < 8192) {
            val b = conn.inp.read()
            if (b < 0) return if (sb.isEmpty()) null else sb.toString()
            if (b == '\n'.code) return sb.toString().trimEnd('\r')
            sb.append(b.toChar())
        }
        return sb.toString()
    }

    // -------------------------------------------------------------- DNS egress

    /**
     * Asks 1.1.1.1 (DNS-over-TCP) for the `whoami.cloudflare` TXT record; the
     * answer is the public IP of the resolver that actually recursed for us,
     * which is what a DNS leak test needs. "" when anything goes wrong.
     */
    private fun dnsEgress(route: Route): String {
        val query = dnsTxtQuery("whoami.cloudflare", (System.nanoTime() and 0xFFFF).toInt())
        openTcp(route, "1.1.1.1", 53, LEAK_TIMEOUT_MS).use { s ->
            val out = s.getOutputStream(); val inp = s.getInputStream()
            out.write((query.size shr 8) and 0xFF); out.write(query.size and 0xFF)
            out.write(query); out.flush()
            fun readFully(n: Int): ByteArray {
                val buf = ByteArray(n); var got = 0
                while (got < n) {
                    val r = inp.read(buf, got, n - got)
                    if (r < 0) throw IOException("DNS server closed the connection")
                    got += r
                }
                return buf
            }
            val lenBytes = readFully(2)
            val len = ((lenBytes[0].toInt() and 0xFF) shl 8) or (lenBytes[1].toInt() and 0xFF)
            if (len <= 0 || len > 65535) throw IOException("bad DNS response length")
            val answers = parseDnsTxt(readFully(len))
            return answers.firstOrNull { looksLikeIp(it) }?.trim() ?: ""
        }
    }

    private fun looksLikeIp(s: String): Boolean {
        val t = s.trim()
        if (t.contains(':')) return t.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' || it == ':' || it == '.' }
        val parts = t.split('.')
        return parts.size == 4 && parts.all { p -> p.isNotEmpty() && p.all { it.isDigit() } && (p.toIntOrNull() ?: 999) <= 255 }
    }

    // -------------------------------------------------------------------- JSON

    /** First `"key": "value"` string in a flat-ish JSON body, unescaped; "" when absent. */
    private fun jsonString(json: String, key: String): String {
        val m = Regex("\"" + Regex.escape(key) + "\"\\s*:\\s*\"((?:\\\\.|[^\"\\\\])*)\"").find(json)
            ?: return ""
        val raw = m.groupValues[1]
        if (!raw.contains('\\')) return raw
        val sb = StringBuilder()
        var i = 0
        while (i < raw.length) {
            val c = raw[i]
            if (c == '\\' && i + 1 < raw.length) {
                when (val e = raw[i + 1]) {
                    'u' -> {
                        val hex = raw.substring(i + 2, minOf(i + 6, raw.length))
                        val code = hex.toIntOrNull(16)
                        if (code != null && hex.length == 4) { sb.append(code.toChar()); i += 6 }
                        else { sb.append(e); i += 2 }
                    }
                    'n' -> { sb.append('\n'); i += 2 }
                    't' -> { sb.append('\t'); i += 2 }
                    'r' -> { sb.append('\r'); i += 2 }
                    else -> { sb.append(e); i += 2 }   // \" \\ \/ and anything else, literally
                }
            } else { sb.append(c); i++ }
        }
        return sb.toString()
    }
}

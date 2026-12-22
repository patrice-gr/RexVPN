package com.rex.vpn

import android.net.Uri
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.Executors

/**
 * Loopback HTTP CONNECT proxy (random port, only while one app request runs: update
 * check / download, country lookup) that forwards through the authenticated SOCKS5
 * test inbound, adding the per-session credentials inside the process. Only the hosts
 * that [allow] names can be reached through it. stop() closes every open connection.
 */
internal class LocalConnectProxy(private val socksPort: Int, private val user: String, private val pass: String,
                                  private val allow: (String?) -> Boolean) {
    @Volatile private var server: ServerSocket? = null
    @Volatile private var stopped = false
    private val pool = Executors.newCachedThreadPool { r -> Thread(r).apply { isDaemon = true } }
    /** Every socket still open (client and upstream): stop() closes them, nothing keeps running. */
    private val open = java.util.Collections.newSetFromMap(java.util.concurrent.ConcurrentHashMap<Socket, Boolean>())
    private fun track(s: Socket): Socket { open.add(s); if (stopped) { try { s.close() } catch (e: Exception) { } }; return s }

    fun start(): Int = try {
        val s = ServerSocket(0, 64, InetAddress.getByName("127.0.0.1"))
        server = s
        pool.execute {
            while (!s.isClosed) {
                val c = try { s.accept() } catch (e: Exception) { break }
                pool.execute { handle(c) }
            }
        }
        s.localPort
    } catch (e: Exception) { -1 }

    fun stop() {
        stopped = true
        try { server?.close() } catch (e: Exception) { }
        server = null
        for (s in open.toList()) try { s.close() } catch (e: Exception) { }
        open.clear()
        pool.shutdownNow()
    }

    private fun handle(client: Socket) {
        var upstream: Socket? = null
        track(client)
        try {
            client.soTimeout = 30_000
            val head = readHead(client.getInputStream()) ?: return
            val first = head.lineSequence().firstOrNull() ?: return
            val parts = first.split(' ')
            if (parts.size < 2) return
            val target = parseTarget(parts[0], parts[1]) ?: run {
                client.getOutputStream().write("HTTP/1.1 405 Method Not Allowed\r\n\r\n".toByteArray()); return
            }
            if (!allow(target.first)) {
                client.getOutputStream().write("HTTP/1.1 403 Forbidden\r\n\r\n".toByteArray()); return
            }
            val up = track(Socket("127.0.0.1", socksPort))
            upstream = up
            up.soTimeout = 30_000
            socks5Connect(up, user, pass, target.first, target.second)
            up.soTimeout = 0; client.soTimeout = 0
            if (parts[0].equals("CONNECT", true)) {
                client.getOutputStream().write("HTTP/1.1 200 Connection Established\r\n\r\n".toByteArray())
                client.getOutputStream().flush()
            } else {
                // Plain HTTP absolute-form: rewrite to origin-form and forward the head.
                val uri = Uri.parse(parts[1])
                val path = (uri.encodedPath?.ifEmpty { "/" } ?: "/") + (uri.encodedQuery?.let { "?$it" } ?: "")
                val lines = head.split("\r\n").toMutableList()
                lines[0] = parts[0] + " " + path + " " + (parts.getOrNull(2) ?: "HTTP/1.1")
                up.getOutputStream().write(lines.joinToString("\r\n").toByteArray())
                up.getOutputStream().flush()
            }
            val t = Thread { pipe(up.getInputStream(), client.getOutputStream()) }.apply { isDaemon = true; start() }
            pipe(client.getInputStream(), up.getOutputStream())
            t.join(2_000)
        } catch (e: Exception) {
            try { client.getOutputStream().write("HTTP/1.1 502 Bad Gateway\r\n\r\n".toByteArray()) } catch (e2: Exception) { }
        } finally {
            upstream?.let { open.remove(it); try { it.close() } catch (e: Exception) { } }
            open.remove(client); try { client.close() } catch (e: Exception) { }
        }
    }

    private fun pipe(inp: InputStream, out: OutputStream) {
        val buf = ByteArray(64 * 1024)
        try {
            while (true) {
                val n = inp.read(buf)
                if (n < 0) break
                out.write(buf, 0, n); out.flush()
            }
        } catch (e: Exception) { }
        try { out.flush() } catch (e: Exception) { }
    }

    /** Read request head byte-by-byte so no tunnel bytes are swallowed. */
    private fun readHead(inp: InputStream): String? {
        val sb = StringBuilder()
        var matched = 0
        while (sb.length < 32_768) {
            val b = inp.read()
            if (b < 0) return null
            sb.append(b.toChar())
            matched = when {
                matched == 0 && b == '\r'.code -> 1
                matched == 1 && b == '\n'.code -> 2
                matched == 2 && b == '\r'.code -> 3
                matched == 3 && b == '\n'.code -> return sb.toString()
                else -> if (b == '\r'.code) 1 else 0
            }
        }
        return null
    }

    private fun socks5Connect(s: Socket, user: String, pass: String, host: String, port: Int) {
        val out = s.getOutputStream(); val inp = s.getInputStream()
        val auth = user.isNotEmpty()
        out.write(if (auth) byteArrayOf(5, 2, 0, 2) else byteArrayOf(5, 1, 0)); out.flush()
        val sel = ByteArray(2); readFully(inp, sel)
        if (sel[0].toInt() != 5) throw Exception("socks version")
        if (sel[1].toInt() == 2) {
            val u = user.toByteArray(); val p = pass.toByteArray()
            out.write(byteArrayOf(1, u.size.toByte()) + u + byteArrayOf(p.size.toByte()) + p); out.flush()
            val r = ByteArray(2); readFully(inp, r)
            if (r[1].toInt() != 0) throw Exception("socks auth")
        } else if (sel[1].toInt() != 0) throw Exception("socks method")
        val hb = host.toByteArray(Charsets.UTF_8)
        require(hb.size <= 255)
        out.write(byteArrayOf(5, 1, 0, 3, hb.size.toByte()) + hb +
            byteArrayOf((port ushr 8).toByte(), port.toByte())); out.flush()
        val head = ByteArray(4); readFully(inp, head)
        if (head[1].toInt() != 0) throw Exception("socks connect " + head[1])
        val skip = when (head[3].toInt()) {
            1 -> 4; 4 -> 16
            3 -> { val l = inp.read(); if (l < 0) throw Exception("socks addr"); l }
            else -> throw Exception("socks addr type")
        }
        readFully(inp, ByteArray(skip + 2))
    }

    private fun readFully(inp: InputStream, buf: ByteArray) {
        var off = 0
        while (off < buf.size) {
            val n = inp.read(buf, off, buf.size - off)
            if (n < 0) throw Exception("eof")
            off += n
        }
    }

    companion object {
        /** CONNECT host:port, or absolute http(s) URI → (host, port). Pure, unit-tested. */
        internal fun parseTarget(method: String, target: String): Pair<String, Int>? {
            if (method.equals("CONNECT", true)) {
                val i = target.lastIndexOf(':')
                if (i <= 0) return null
                val host = target.substring(0, i).trim('[', ']')
                val port = target.substring(i + 1).toIntOrNull() ?: return null
                return if (host.isNotEmpty() && port in 1..65535) host to port else null
            }
            val uri = try { java.net.URI(target) } catch (e: Exception) { return null }
            val host = uri.host ?: return null
            val port = if (uri.port > 0) uri.port else if (uri.scheme == "https") 443 else 80
            return host to port
        }
    }
}

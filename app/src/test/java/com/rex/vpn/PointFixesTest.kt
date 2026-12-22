package com.rex.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PointFixesTest {
    // 1. A guessed WebSocket framing waits only a short time for the server's "SSH-" line.
    @Test fun bannerDeadlinePassesThroughAndSeesSsh() {
        val d = BannerDeadline(java.io.ByteArrayInputStream("HTTP/1.1 200\r\nSSH-2.0-OpenSSH\r\n".toByteArray()), java.net.Socket())
        val all = d.readBytes()
        assertEquals("HTTP/1.1 200\r\nSSH-2.0-OpenSSH\r\n", String(all))
        assertTrue(d.done)
    }

    @Test fun bannerDeadlineTimesOutWhenTheServerIsSilent() {
        val srv = java.net.ServerSocket(0, 1, java.net.InetAddress.getByName("127.0.0.1"))
        val held = java.util.concurrent.CopyOnWriteArrayList<java.net.Socket>()
        Thread { try { held.add(srv.accept()) } catch (e: Exception) { } }.apply { isDaemon = true; start() }
        val s = java.net.Socket("127.0.0.1", srv.localPort)
        s.soTimeout = 45000   // what the SSH login sets: the deadline must win
        val d = BannerDeadline(s.getInputStream(), s, limitMs = 1500)
        val t0 = System.currentTimeMillis()
        val r = try { d.read(); "read" } catch (e: java.net.SocketTimeoutException) { "timeout" }
        val took = System.currentTimeMillis() - t0
        assertEquals("timeout", r)
        assertTrue("took $took ms", took < 5000)
        assertEquals(45000, s.soTimeout)   // the login's own timeout is put back
        s.close(); srv.close(); held.forEach { it.close() }
    }

    // 2. Update download limits.
    @Test fun downloadLimits() {
        assertNull(Installer.downloadProblem(0, 70L shl 20, 0))
        assertNull(Installer.downloadProblem(70L shl 20, 70L shl 20, 60_000))
        assertEquals("the file is too large", Installer.downloadProblem(0, Installer.MAX_APK_BYTES + 1, 0))
        assertEquals("the file is too large", Installer.downloadProblem(Installer.MAX_APK_BYTES + 1, -1, 0))
        assertEquals("the file is larger than announced", Installer.downloadProblem(101, 100, 0))
        assertEquals("the download took too long", Installer.downloadProblem(10, 100, Installer.MAX_DOWNLOAD_MS + 1))
    }

    @Test fun readCappedRefusesHugeAnswers() {
        assertEquals("abc", Net.readCapped(java.io.ByteArrayInputStream("abc".toByteArray()), 10))
        val r = try { Net.readCapped(java.io.ByteArrayInputStream(ByteArray(100)), 10); "ok" } catch (e: Exception) { e.message }
        assertEquals("answer too large", r)
    }

    // 4. Turning the phone clock back does not bring an expired locked config back.
    @Test fun trustedClockNeverGoesBack() {
        val day = 86_400_000L
        val real = 1_800_000_000_000L
        // clock set back a week, but the app has already seen today: today counts
        assertEquals(real, TrustedClock.pick(real - 7 * day, real, 0, -1, 1000, -1, 5))
        // internet time 2 h ago (same boot, 2 h of uptime passed) and the clock set back: real time counts
        val up0 = 10_000L; val up = up0 + 2 * 3_600_000L
        assertEquals(real + 2 * 3_600_000L, TrustedClock.pick(real - 30 * day, 0, real, up0, up, 7, 7))
        // after a reboot the old uptime means nothing: only the latest seen time counts
        assertEquals(real, TrustedClock.pick(real - 30 * day, real, real, up0, 500, 7, 8))
        // a clock that is ahead is used as it is
        assertEquals(real + day, TrustedClock.pick(real + day, real, 0, -1, 0, -1, -1))
        // expiry uses that time
        assertTrue(Lock.expired(real - 1, TrustedClock.pick(real - 7 * day, real, 0, -1, 0, -1, -1)))
    }

    @Test fun httpDateParses() {
        assertEquals(1_798_761_600_000L, TrustedClock.parseDate("Fri, 01 Jan 2027 00:00:00 GMT"))
        assertNull(TrustedClock.parseDate("garbage"))
        assertNull(TrustedClock.parseDate(null))
        assertNull(TrustedClock.parseDate("Thu, 01 Jan 1970 00:00:00 GMT"))
    }

    // 8. Username, password and TLS SNI never reach the log; the rest stays.
    @Test fun sshLoginAndSniHiddenInLogs() {
        val n = Node().apply { type = "ssh"; sshMode = "wstls"; addr = "vpn.example.com"; port = 443; id = "ali77:S3cretPass"; sni = "bug.host.example"; host = "bug.host.example" }
        val m = Core.logSecrets(n)
        assertTrue(m.contains("ali77")); assertTrue(m.contains("S3cretPass")); assertTrue(m.contains("bug.host.example"))
        assertFalse(m.contains("vpn.example.com"))
        val line = Core.maskText("Login ali77 / S3cretPass via SNI bug.host.example to vpn.example.com:443", m)
        assertEquals("Login ••• / ••• via SNI ••• to vpn.example.com:443", line)
        // a short username is hidden only as a whole word
        val m2 = Core.logSecrets(Node().apply { type = "ssh"; sshMode = "ssh"; addr = "1.2.3.4"; id = "ab:xy12" })
        assertEquals("user ••• connecting to about.example", Core.maskText("user ab connecting to about.example", m2))
    }

    @Test fun sniFallsBackToHostOnlyForTls() {
        val tls = Node().apply { type = "vless"; sec = "tls"; addr = "1.2.3.4"; id = "uuid-1234-5678"; host = "cdn.example" }
        assertTrue(Core.logSecrets(tls).contains("cdn.example"))
        val plain = Node().apply { type = "vless"; sec = "none"; net = "ws"; addr = "1.2.3.4"; id = "uuid-1234-5678"; host = "cdn.example" }
        assertFalse(Core.logSecrets(plain).contains("cdn.example"))
        // Shadowsocks "method:password": the method name is not a secret
        val ss = Node().apply { type = "ss"; addr = "1.2.3.4"; id = "aes-256-gcm:pw123456" }
        assertFalse(Core.logSecrets(ss).contains("aes-256-gcm"))
    }

    // Auto update subscription: ON by default, every 1440 minutes.
    @Test fun subscriptionAutoUpdateDue() {
        val m = 60_000L; val now = 1_800_000_000_000L
        assertEquals(1440, SubSync.DEFAULT_EVERY_MIN)
        assertTrue(SubSync.due(now, now - 1441 * m, 1440, true, true, 0))
        assertFalse(SubSync.due(now, now - 100 * m, 1440, true, true, 0))
        assertFalse(SubSync.due(now, 0, 1440, false, true, 0))        // turned off in Settings
        assertFalse(SubSync.due(now, 0, 1440, true, false, 0))        // turned off for this subscription
        assertTrue(SubSync.due(now, 0, 1440, true, true, 0))          // never updated
        assertFalse(SubSync.due(now, 0, 1440, true, true, now - 5 * m))   // tried 5 minutes ago and failed: wait
        assertTrue(SubSync.due(now, now + 99 * m, 1440, true, true, 0))   // a time in the future (clock moved): due
    }

    @Test fun groupKeepsLastUpdateAndSwitch() {
        val g = Group("g1", "Sub", "https://example.com/sub/x")
        g.updated = 1_800_000_000_000L; g.auto = false
        val back = Store.decodeGroups(Store.encodeGroups(listOf(g))).first { it.id == "g1" }
        assertEquals(1_800_000_000_000L, back.updated)
        assertFalse(back.auto)
        // older saves without these fields: auto update on, never updated
        val old = Store.decodeGroups("""[{"id":"g2","name":"Old","url":"https://example.com/s"}]""").first { it.id == "g2" }
        assertTrue(old.auto); assertEquals(0L, old.updated)
    }

    // Keystore not working: a config is never written to disk as plain text.
    @Test fun neverSavedWithoutLock() {
        val disk = mutableMapOf<String, String>()
        val pending = mutableMapOf<String, String>()
        // Keystore down: nothing written, the value waits in memory
        assertFalse(Store.saveLocked("profiles", "vless://secret", { null }, { disk["profiles"] = it }, pending))
        assertTrue(disk.isEmpty())
        assertEquals("vless://secret", pending["profiles"])
        // a broken encrypt that hands back plain text is refused too
        assertFalse(Store.saveLocked("profiles", "vless://secret", { it }, { disk["profiles"] = it }, pending))
        assertTrue(disk.isEmpty())
        // Keystore back: saved locked, nothing left waiting
        assertTrue(Store.saveLocked("profiles", "vless://secret", { "enc1:abc" }, { disk["profiles"] = it }, pending))
        assertEquals("enc1:abc", disk["profiles"])
        assertTrue(pending.isEmpty())
    }
}

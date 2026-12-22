package com.rex.vpn

import android.content.Context
import java.io.File
import java.util.concurrent.TimeUnit

/**
 * Every engine program this app starts (DNS tunnels, UDP Custom, OpenVPN). They run outside the VPN and send data on
 * their own, so they must never outlive a disconnect: stop() asks politely, then kills.
 */
object Procs {
    private val live = java.util.Collections.synchronizedSet(HashSet<Process>())

    fun add(p: Process): Process { live.add(p); return p }

    /** Ask the program to quit (SIGTERM), and kill it (SIGKILL) if it is still there after a moment. */
    fun stop(p: Process?, waitMs: Long = 1200) {
        if (p == null) return
        try {
            p.destroy()
            if (!p.waitFor(waitMs, TimeUnit.MILLISECONDS)) { p.destroyForcibly(); p.waitFor(800, TimeUnit.MILLISECONDS) }
        } catch (e: Throwable) { try { p.destroyForcibly() } catch (x: Throwable) { } }
        live.remove(p)
    }

    /** Disconnect: every engine of this app process. */
    fun stopAll() { live.toList().forEach { stop(it, 600) } }

    /**
     * Engines left from an earlier app process (a crash, or the system restarting the app): they are not in [live],
     * so find them by their file (they all live in this app's native library folder) and kill them.
     */
    fun reap(c: Context) {
        val dir = c.applicationInfo.nativeLibraryDir ?: return
        val me = android.os.Process.myPid()
        val mine = live.mapNotNull { pidOf(it) }.toSet()
        try {
            File("/proc").listFiles()?.forEach { f ->
                val pid = f.name.toIntOrNull() ?: return@forEach
                if (pid == me || pid in mine) return@forEach
                val cmd = try { File(f, "cmdline").readText() } catch (e: Exception) { return@forEach }
                if (cmd.startsWith(dir)) {
                    try { android.os.Process.killProcess(pid); Core.log("Stopped an engine left running (" + cmd.substringAfterLast('/').substringBefore('\u0000') + ")") } catch (e: Throwable) { }
                }
            }
        } catch (e: Throwable) { }
    }

    private fun pidOf(p: Process): Int? = try {
        p.javaClass.getDeclaredField("pid").also { it.isAccessible = true }.getInt(p)
    } catch (e: Throwable) { null }
}

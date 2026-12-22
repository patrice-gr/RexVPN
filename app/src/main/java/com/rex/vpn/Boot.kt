package com.rex.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService

/** Connect after the phone starts (if turned on in Settings and the VPN permission is already given). */
class Boot : BroadcastReceiver() {
    override fun onReceive(c: Context, i: Intent) {
        // MY_PACKAGE_REPLACED too (manifest): an app update while "connect on start" is on
        // should bring the VPN back without waiting for a reboot. Both are protected broadcasts.
        if (i.action != Intent.ACTION_BOOT_COMPLETED && i.action != Intent.ACTION_MY_PACKAGE_REPLACED) return
        Lock.arm(c)
        if (!Store.flag(c, "boot", false) || Store.selected(c) == null || VpnService.prepare(c) != null) return
        // After an app update: only if the VPN was on when the update came, never after the user stopped it.
        if (i.action == Intent.ACTION_MY_PACKAGE_REPLACED && !Store.flag(c, "was_on", false)) return
        try { TunService.start(c) } catch (e: Throwable) { }
    }
}

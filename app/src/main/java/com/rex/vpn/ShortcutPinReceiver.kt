package com.rex.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.widget.Toast

/** Launcher callback: Rex Toggle was really pinned to the home screen. */
class ShortcutPinReceiver : BroadcastReceiver() {
    override fun onReceive(c: Context, i: Intent?) {
        Toast.makeText(c, "Rex Toggle added to your home screen", Toast.LENGTH_LONG).show()
    }
}

package com.rex.vpn

import android.app.Activity
import android.content.Intent
import android.os.Bundle

/**
 * Invisible trampoline for the long-press / pinned "Rex Toggle" shortcut.
 * App shortcuts can only launch an activity, so this forwards straight to
 * RexWidget.toggle() — the exact widget click action: connect/stop without
 * opening the app. No UI is ever shown (Theme.NoDisplay, finishes at once).
 *
 * Only the app's own token (carried by the dynamic shortcut we publish, and
 * by pinned copies of it) is obeyed directly; anything else falls back to
 * MainActivity's confirmation, so other apps cannot toggle the VPN.
 */
class ToggleActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (intent?.getStringExtra("rx_token") == Store.internalToken(this)) {
            RexWidget.toggle(this)
        } else {
            startActivity(Intent(this, MainActivity::class.java)
                .setAction(MainActivity.TOGGLE)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        }
        finish()
        @Suppress("DEPRECATION") overridePendingTransition(0, 0)
    }
}

package com.rex.vpn

import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.widget.RemoteViews

/** Home-screen widget: one tap connects / stops the selected config, without opening the app. */
class RexWidget : AppWidgetProvider() {
    companion object {
        private const val TOGGLE = "com.rex.vpn.WIDGET_TOGGLE"

        fun refresh(c: Context) {
            val m = AppWidgetManager.getInstance(c) ?: return
            val ids = m.getAppWidgetIds(ComponentName(c, RexWidget::class.java))
            if (ids == null || ids.isEmpty()) return
            for (id in ids) m.updateAppWidget(id, view(c))
        }

        /** THE Rex Toggle action (widget click): connect/stop without opening the app.
         *  The long-press shortcut reuses this exact function — no second toggle path. */
        fun toggle(c: Context) {
            if (Core.state != Core.OFF) { TunService.stop(c); refresh(c); return }
            // first time (needs VPN permission) or no config selected -> open the app
            if (Store.selected(c) == null || VpnService.prepare(c) != null) {
                c.startActivity(Intent(c, MainActivity::class.java).setAction(MainActivity.CONNECT).putExtra("rx_token", Store.internalToken(c)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                return
            }
            TunService.start(c)
            Core.go(Core.CONNECTING)
            refresh(c)
        }

        private fun view(c: Context): RemoteViews {
            val v = RemoteViews(c.packageName, R.layout.widget)
            val on = Core.state == Core.ON
            v.setImageViewResource(R.id.w_icon, if (on) R.drawable.ic_toggle_on else R.drawable.ic_toggle_off)
            v.setTextViewText(R.id.w_label, when (Core.state) {
                Core.ON -> "Connected"
                Core.CONNECTING -> "Connecting…"
                Core.BLOCKED -> "🛡 Blocked"
                else -> "Rex Toggle"
            })
            val pi = PendingIntent.getBroadcast(c, 7, Intent(c, RexWidget::class.java).setAction(TOGGLE),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
            v.setOnClickPendingIntent(R.id.w_root, pi)
            return v
        }
    }

    override fun onUpdate(c: Context, m: AppWidgetManager, ids: IntArray) {
        for (id in ids) m.updateAppWidget(id, view(c))
    }

    override fun onReceive(c: Context, i: Intent) {
        super.onReceive(c, i)
        if (i.action == TOGGLE) toggle(c)
    }
}

package com.rex.vpn

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.graphics.drawable.Icon
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService

/** Quick Settings toggle: connect / disconnect with the selected config. */
class QuickTile : TileService() {
    companion object {
        fun refresh(c: Context) = try { TileService.requestListeningState(c, ComponentName(c, QuickTile::class.java)) } catch (e: Throwable) { }

        /** Android 13+: ask to put the tile in the quick panel. */
        fun askAdd(c: android.app.Activity, done: (String) -> Unit) {
            if (Build.VERSION.SDK_INT < 33) { done("Pull down the quick panel, tap the pencil (edit) and drag \"ReX VPN\" up"); return }
            val sb = c.getSystemService(android.app.StatusBarManager::class.java)
            sb.requestAddTileService(ComponentName(c, QuickTile::class.java), "ReX VPN", Icon.createWithResource(c, R.drawable.ic_stat), c.mainExecutor) { r ->
                done(when (r) { 1 -> "Already in the quick panel"; 2 -> "Added to the quick panel"; else -> "Not added" })
            }
        }
    }

    private val onCore: () -> Unit = { draw() }

    override fun onStartListening() { super.onStartListening(); Core.listen(onCore); draw() }
    override fun onStopListening() { Core.unlisten(onCore); super.onStopListening() }

    private fun draw() {
        val t = qsTile ?: return
        val p = Store.selected(this)?.node
        t.state = when (Core.state) { Core.OFF -> Tile.STATE_INACTIVE; else -> Tile.STATE_ACTIVE }
        t.label = "ReX VPN"
        if (Build.VERSION.SDK_INT >= 29) t.subtitle = when (Core.state) {
            Core.ON -> p?.name?.ifEmpty { "Connected" } ?: "Connected"
            Core.CONNECTING -> "Connecting…"
            Core.BLOCKED -> "🛡 Blocked"
            else -> p?.name?.ifEmpty { "Off" } ?: "No config"
        }
        t.icon = Icon.createWithResource(this, R.drawable.ic_stat)
        t.updateTile()
    }

    override fun onClick() {
        super.onClick()
        if (Core.state != Core.OFF) { TunService.stop(this); return }
        if (Store.selected(this) == null || VpnService.prepare(this) != null) {
            // first time (VPN permission) or no config: open the app
            val i = Intent(this, MainActivity::class.java).setAction(MainActivity.CONNECT).putExtra("rx_token", Store.internalToken(this)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            if (Build.VERSION.SDK_INT >= 34) startActivityAndCollapse(android.app.PendingIntent.getActivity(this, 5, i, android.app.PendingIntent.FLAG_IMMUTABLE))
            else @Suppress("DEPRECATION") startActivityAndCollapse(i)
            return
        }
        TunService.start(this)
        Core.go(Core.CONNECTING)
    }
}

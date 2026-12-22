package com.rex.vpn

import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.view.Gravity
import android.view.View
import android.widget.FrameLayout
import android.widget.HorizontalScrollView
import android.widget.LinearLayout
import android.widget.ScrollView

/** Tallest the Switch sheet may grow: ~80% of the screen, however many configs there are. */
internal fun switchSheetMaxHeight(screenHeightPx: Int): Int = (screenHeightPx * 0.80).toInt().coerceAtLeast(0)

/** Room left for the scrolling list once the sheet chrome (handle, title, chips, divider, padding) is counted. */
internal fun switchListMaxHeight(screenHeightPx: Int, chromePx: Int, minPx: Int): Int =
    maxOf(minPx, switchSheetMaxHeight(screenHeightPx) - chromePx)

/** Sheet width: full width on a phone, capped (and centred) on a tablet / in landscape. */
internal fun switchSheetMaxWidth(screenWidthPx: Int, capPx: Int): Int =
    minOf(screenWidthPx, capPx).coerceAtLeast(0)

/**
 * Scroll offset that brings the selected card fully into view on open: 0 when it is already
 * fully visible, otherwise its top (less the gap above it), never a partial card at the edge.
 */
internal fun switchScrollTarget(cardTopPx: Int, cardBottomPx: Int, viewportHeightPx: Int, topGapPx: Int): Int =
    if (viewportHeightPx <= 0 || cardBottomPx <= viewportHeightPx) 0
    else (cardTopPx - topGapPx).coerceAtLeast(0)

/** Sheet panel: wraps its content, but never wider than [switchSheetMaxWidth]. */
private class SheetLayout(context: Context) : LinearLayout(context) {
    override fun onMeasure(widthSpec: Int, heightSpec: Int) {
        val cap = switchSheetMaxWidth(resources.displayMetrics.widthPixels, context.dp(560))
        val mode = MeasureSpec.getMode(widthSpec)
        val capped = if (mode == MeasureSpec.UNSPECIFIED) MeasureSpec.makeMeasureSpec(cap, MeasureSpec.AT_MOST)
            else MeasureSpec.makeMeasureSpec(minOf(MeasureSpec.getSize(widthSpec), cap), mode)
        super.onMeasure(capped, heightSpec)
    }
}

/**
 * The config list: wraps a few configs, caps at [maxHeightPx] for many and scrolls the rest.
 * (Capping the ScrollView itself, rather than fixing the sheet height, is what lets a short
 * list shrink the sheet while a long one still scrolls inside the ~80% sheet.)
 */
private class CappedScrollView(context: Context, private val maxHeightPx: () -> Int) : ScrollView(context) {
    override fun onMeasure(widthSpec: Int, heightSpec: Int) {
        val cap = maxHeightPx()
        val mode = MeasureSpec.getMode(heightSpec)
        val capped = if (cap > 0 && (mode == MeasureSpec.UNSPECIFIED || MeasureSpec.getSize(heightSpec) > cap))
            MeasureSpec.makeMeasureSpec(cap, MeasureSpec.AT_MOST) else heightSpec
        super.onMeasure(widthSpec, capped)
    }
}

/**
 * "Switch" from the notification (or the quick tile long press): a sheet over whatever is on screen with the
 * configs of each group. Tap one: it is selected and connected (a running VPN moves to it in a second).
 */
class SwitchActivity : Base() {
    private lateinit var list: LinearLayout
    private lateinit var tabs: LinearLayout
    private lateinit var tabsRow: HorizontalScrollView
    private lateinit var divider: View
    private lateinit var scroller: ScrollView
    private var selectedCard: View? = null
    private var firstDraw = true
    private var tab = ""
    private val geoCodes = HashMap<String, String?>()
    private val geoBusy = HashSet<String>()

    /** Same flag rules as the main list: name first, cached lookup next, locked = name only. */
    private fun flagCode(p: Profile, n: Node?): String? {
        Geo.codeFromName(n?.name)?.let { return it }
        if (n == null || n.locked || Lock.isLockedLink(p.link)) return null
        val host = n.addr.trim(); if (host.isEmpty()) return null
        synchronized(geoCodes) { if (geoCodes.containsKey(host)) return geoCodes[host] }
        // Cache only: opening the sheet never contacts a server (lookups happen on ping).
        val cached = Store.geoCache(this, host)
        synchronized(geoCodes) { geoCodes[host] = cached?.code }
        return cached?.code
    }
    override val sheet = true

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val sel = Store.selected(this)
        tab = sel?.group ?: Store.tab.takeIf { it != MainActivity.ALL } ?: "default"
        val dim = FrameLayout(this)
        dim.setBackgroundColor(0x99000000.toInt())
        dim.setOnClickListener { finish() }
        // Edge-to-edge (Android 15+): keep the sheet clear of the status/navigation bars.
        // Without this the sheet's bottom (and the last config) sits under the nav bar.
        dim.safeArea()
        val panel = SheetLayout(this)
        panel.orientation = LinearLayout.VERTICAL
        panel.background = glass(C.card, dp(26).toFloat(), C.line, 1)
        panel.elevation = dp(18).toFloat()
        panel.isClickable = true   // taps on the sheet itself don't fall through to the dim/dismiss
        panel.setPadding(0, dp(6), 0, dp(4))
        val handle = View(this)
        handle.background = box(C.line, dp(3).toFloat())
        panel.addView(handle, lp(dp(40), dp(5)).also { it.gravity = Gravity.CENTER_HORIZONTAL; it.topMargin = dp(2); it.bottomMargin = dp(4) })
        val bar = LinearLayout(this)
        bar.orientation = LinearLayout.HORIZONTAL
        bar.gravity = Gravity.CENTER_VERTICAL
        bar.setPadding(dp(8), dp(2), dp(16), dp(2))
        val x = label("✕", 20f, C.muted, true)
        x.gravity = Gravity.CENTER
        x.contentDescription = "Close"
        x.setOnClickListener { finish() }
        bar.addView(x, lp(dp(44), dp(44)))
        bar.addView(label("Switch", 19f, C.text, true), lp(0, WRAP, 1f))
        panel.addView(bar, lp(MATCH, WRAP))
        // Group chips: their own row, measured and laid out above the list (never over it).
        tabs = LinearLayout(this)
        tabs.orientation = LinearLayout.HORIZONTAL
        tabs.gravity = Gravity.CENTER_VERTICAL
        tabs.setPadding(dp(14), dp(4), dp(14), dp(10))
        tabsRow = HorizontalScrollView(this)
        tabsRow.isHorizontalScrollBarEnabled = false
        tabsRow.addView(tabs, FrameLayout.LayoutParams(WRAP, WRAP))
        panel.addView(tabsRow, lp(MATCH, WRAP))
        divider = View(this)
        divider.setBackgroundColor(C.line)
        panel.addView(divider, lp(MATCH, 1).also { it.marginStart = dp(14); it.marginEnd = dp(14) })
        list = LinearLayout(this)
        list.orientation = LinearLayout.VERTICAL
        // Top gap so the first card clears the chips/divider; bottom padding (inside the
        // scrolling child, so it is part of the scroll range) so the last card can be
        // scrolled fully clear of the sheet's rounded bottom edge.
        list.setPadding(dp(12), dp(8), dp(12), dp(16))
        scroller = CappedScrollView(this) {
            val chrome = panel.paddingTop + panel.paddingBottom +
                handle.measuredHeight + dp(6) + bar.measuredHeight +
                (if (tabsRow.visibility == View.VISIBLE) tabsRow.measuredHeight else 0) +
                (if (divider.visibility == View.VISIBLE) divider.measuredHeight else 0) + dp(8)
            switchListMaxHeight(resources.displayMetrics.heightPixels, chrome, dp(140))
        }
        scroller.isVerticalScrollBarEnabled = true
        scroller.overScrollMode = View.OVER_SCROLL_IF_CONTENT_SCROLLS
        scroller.addView(list, FrameLayout.LayoutParams(MATCH, WRAP))
        panel.addView(scroller, lp(MATCH, WRAP))
        // Height wraps the content (few configs = short sheet); the capped list keeps the
        // whole sheet within ~80% of the screen when there are many.
        dim.addView(panel, FrameLayout.LayoutParams(MATCH, WRAP, Gravity.BOTTOM or Gravity.CENTER_HORIZONTAL)
            .also { it.setMargins(dp(8), dp(8), dp(8), dp(8)) })
        setContentView(dim)
        draw()
    }

    /** Re-entered from the notification/tile/widget while already open (singleTask): show fresh state. */
    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        tab = Store.selected(this)?.group ?: Store.tab.takeIf { it != MainActivity.ALL } ?: "default"
        firstDraw = true
        if (::list.isInitialized) draw()
    }

    private fun draw() {
        val groups = Store.groups(this)
        val all = Store.profiles(this)
        // Settings → "All configs in Default": the Default chip lists every config, like the main screen.
        val allIn = Store.flag(this, "all_tab", false)
        val names = groups.associate { it.id to it.name }
        val shown = groups.filter { g -> if (g.id == "default" && allIn) all.isNotEmpty() else all.any { it.group == g.id } }
        if (shown.none { it.id == tab }) tab = shown.firstOrNull()?.id ?: ""
        tabs.removeAllViews()
        for (g in shown) {
            val t = chip(g.name, g.id == tab)
            t.setOnClickListener { tab = g.id; draw() }
            tabs.addView(t, lp(WRAP, WRAP).also { it.marginEnd = dp(8) })
        }
        val chipsVisible = if (shown.isEmpty()) View.GONE else View.VISIBLE
        tabsRow.visibility = chipsVisible
        divider.visibility = chipsVisible
        list.removeAllViews()
        selectedCard = null
        val sel = Store.selected(this)?.id
        val on = Core.state != Core.OFF
        val mine = if (tab == "default" && allIn) all else all.filter { it.group == tab }
        if (mine.isEmpty()) {
            val empty = label(
                if (all.isEmpty()) "No configs yet\nAdd one in ReX VPN, then tap Switch again." else "No configs here",
                14f, C.muted)
            empty.gravity = Gravity.CENTER
            empty.setPadding(dp(16), dp(28), dp(16), dp(28))
            list.addView(empty, lp(MATCH, WRAP))
        }
        for ((idx, p) in mine.withIndex()) {
            val n = p.node
            val cur = p.id == sel
            val card = LinearLayout(this)
            card.orientation = LinearLayout.VERTICAL
            card.background = press(if (cur) C.sel else C.card, dp(18).toFloat(), if (cur) C.green else C.line, if (cur) dp(2) else 1)
            card.setPadding(dp(16), dp(12), dp(16), dp(12))
            card.isSelected = cur
            val name = n?.name ?: "Config"
            card.contentDescription = when {
                cur && Core.state == Core.ON -> "$name, connected"
                cur && on -> "$name, connecting"
                cur -> "$name, selected"
                else -> name
            }
            val r1 = LinearLayout(this)
            r1.orientation = LinearLayout.HORIZONTAL
            r1.gravity = Gravity.CENTER_VERTICAL
            val code = flagCode(p, n)
            val fl = label(Geo.flag(code), 19f, C.text)
            fl.contentDescription = Geo.countryName(code).ifEmpty { "Server country unknown" }
            r1.addView(fl, lp(WRAP, WRAP).also { it.marginEnd = dp(9) })
            r1.addView(label(name, 15.5f, C.text, true).also { it.maxLines = 1; it.ellipsize = android.text.TextUtils.TruncateAt.END }, lp(0, WRAP, 1f))
            if (cur) r1.addView(
                pill(when { Core.state == Core.ON -> "Connected"; Core.state == Core.BLOCKED -> "🛡 Blocked"; on -> "Connecting…"; else -> "Selected" },
                    when { Core.state == Core.ON -> C.green; on -> C.amber; else -> C.accent }),
                lp(WRAP, WRAP).also { it.marginStart = dp(8) })
            card.addView(r1, lp(MATCH, WRAP))
            val r2 = LinearLayout(this)
            r2.orientation = LinearLayout.HORIZONTAL
            r2.gravity = Gravity.CENTER_VERTICAL
            r2.setPadding(0, dp(4), 0, 0)
            val addr = (if (n == null) "" else if (n.locked) "locked config" else n.addr + ":" + n.port) +
                (if (tab == "default" && p.group != "default") "  ·  📂 " + (names[p.group] ?: "Subscription") else "")
            val proto = n?.label?.trim('(', ')') ?: ""
            val c2 = LinearLayout(this)
            c2.orientation = LinearLayout.VERTICAL
            if (addr.isNotEmpty()) c2.addView(label(addr, 12.5f, C.muted).also { it.maxLines = 1; it.ellipsize = android.text.TextUtils.TruncateAt.END })
            if (proto.isNotEmpty()) c2.addView(label(proto, 12.5f, C.accent).also { it.maxLines = 1; it.ellipsize = android.text.TextUtils.TruncateAt.END })
            r2.addView(c2, lp(0, WRAP, 1f))
            if (p.ping > 0) r2.addView(label("${p.ping} ms", 13.5f, if (p.ping < 300) C.green else if (p.ping < 800) C.amber else C.red, true),
                lp(WRAP, WRAP).also { it.marginStart = dp(8) })
            card.addView(r2, lp(MATCH, WRAP))
            card.setOnClickListener { pick(p) }
            list.addView(card, lp(MATCH, WRAP).also { it.bottomMargin = dp(10) })
            card.enterAnim(idx)
            if (cur) selectedCard = card
        }
        // On open only: if the selected/connected card is below the fold, align it fully
        // in view (its top under the chips, not half-clipped at the bottom edge).
        if (firstDraw) {
            firstDraw = false
            scroller.post {
                val card = selectedCard ?: return@post
                val target = switchScrollTarget(card.top, card.bottom, scroller.height, dp(8))
                if (target > 0) scroller.scrollTo(0, target)
            }
        }
    }

    private fun pick(p: Profile) {
        if (Core.alreadyRunning(Core.state, Core.runningId, Core.runningLink, Store.selected(this)?.id, p.id, p.link)) {
            toast(if (Core.state == Core.ON) "Already connected" else "Already connecting"); finish(); return
        }
        Store.select(this, p.id)
        Store.tab = p.group
        val name = p.node?.name ?: ""
        if (Core.state != Core.OFF) { toast("Switching to $name"); TunService.switchTo(this) }
        else if (android.net.VpnService.prepare(this) != null) {
            // No VPN permission yet (sheet outlived the connection): starting the service here
            // would fail to get a TUN and retry forever. Open the app, which asks properly.
            startActivity(android.content.Intent(this, MainActivity::class.java).setAction(MainActivity.CONNECT)
                .putExtra("rx_token", Store.internalToken(this)).addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK))
        }
        else { toast("Connecting $name"); TunService.start(this) }
        RexWidget.refresh(this)
        finish()
    }
}

package com.rex.vpn

import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.RectF
import android.os.Bundle
import android.text.TextUtils
import android.view.Gravity
import android.view.View
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ScrollView
import java.time.LocalDate

/**
 * Usage card (drawer → Tools → Usage): DAY / WEEK / MONTH tabs, highlights
 * (longest session, peak speed, active streak), connection summary with a
 * download/upload bar, and a server/protocol donut breakdown. All numbers
 * come from the recorded daily history (see UsageHist) plus the live,
 * not-yet-saved remainder of the current session.
 */
class UsageActivity : Base() {
    private var period = UsageHist.Period.MONTH
    private var byServer = true
    private lateinit var pane: LinearLayout

    private val palette = intArrayOf(
        0xFF7C3AED.toInt(), 0xFF14B8A6.toInt(), 0xFF22C55E.toInt(),
        0xFFF59E0B.toInt(), 0xFF3B82F6.toInt(), 0xFF94A3B8.toInt()
    )

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val root = LinearLayout(this)
        root.orientation = LinearLayout.VERTICAL
        root.background = pageBg()
        val bar = LinearLayout(this)
        bar.gravity = Gravity.CENTER_VERTICAL
        bar.setPadding(dp(8), dp(12), dp(8), dp(4))
        val back = label("←", 22f, C.accent, true)
        back.gravity = Gravity.CENTER
        back.contentDescription = "Back"
        back.setOnClickListener { finish() }
        bar.addView(back, lp(dp(44), dp(44)))
        bar.addView(label("Usage", 18f, C.text, true))
        root.addView(bar)
        pane = LinearLayout(this)
        pane.orientation = LinearLayout.VERTICAL
        pane.setPadding(dp(14), dp(4), dp(14), dp(30))
        val sv = ScrollView(this)
        sv.isVerticalScrollBarEnabled = false
        sv.addView(pane)
        root.addView(sv, lp(MATCH, 0, 1f))
        root.safeArea()
        setContentView(root)
        draw()
    }

    override fun onResume() { super.onResume(); if (::pane.isInitialized) draw() }

    private fun card(): LinearLayout {
        val c = LinearLayout(this)
        c.orientation = LinearLayout.VERTICAL
        // very light subtle outline so white cards don't look flat/plain
        val border = if (C.light) 0x1F000000 else 0x2EFFFFFF
        c.background = glass(C.card, dp(20).toFloat(), border, dp(1))
        c.setPadding(dp(18), dp(16), dp(18), dp(16))
        pane.addView(c, lp(MATCH, WRAP).also { it.topMargin = dp(12) })
        return c
    }

    /** Segmented tabs (DAY/WEEK/MONTH or SERVER/PROTOCOL): equal widths,
     *  label centred in its tab and the underline centred under the label. */
    private fun tabs(labels: List<String>, selected: Int, onPick: (Int) -> Unit): LinearLayout {
        val row = LinearLayout(this)
        row.gravity = Gravity.CENTER_VERTICAL
        row.weightSum = labels.size.toFloat()
        labels.forEachIndexed { i, t ->
            val col = LinearLayout(this)
            col.orientation = LinearLayout.VERTICAL
            col.gravity = Gravity.CENTER
            col.minimumHeight = dp(52)
            col.setPadding(dp(6), dp(6), dp(6), dp(6))
            col.addView(label(t, 13f, if (i == selected) C.text else C.muted, i == selected).also {
                it.gravity = Gravity.CENTER; it.maxLines = 1
            }, lp(MATCH, WRAP))
            val under = View(this)
            under.background = box(if (i == selected) C.accent else 0, dp(2).toFloat())
            col.addView(under, lp(dp(32), dp(3)).also {
                it.topMargin = dp(6); it.gravity = Gravity.CENTER_HORIZONTAL
            })
            col.setOnClickListener { if (i != selected) onPick(i) }
            row.addView(col, lp(0, WRAP, 1f))
        }
        return row
    }

    private fun draw() {
        pane.removeAllViews()
        val today = LocalDate.now()
        val hist = Store.usageHist(this)
        val (from, to) = UsageHist.range(today, period)
        var agg = UsageHist.aggregate(hist, from, to)
        // Live remainder of the current session (saved to history every 30 s)
        if (Core.state == Core.ON && !today.isBefore(from) && !today.isAfter(to)) {
            val liveDown = (Core.sessRx - Core.histSavedRx).coerceAtLeast(0)
            val liveUp = (Core.sessTx - Core.histSavedTx).coerceAtLeast(0)
            if (liveDown + liveUp > 0) {
                val node = Store.selected(this)?.node
                val srv = agg.servers.toMutableMap(); val pro = agg.protos.toMutableMap()
                val sName = node?.displayName ?: Core.name
                val pName = node?.label?.trim('(', ')') ?: ""
                if (sName.isNotBlank()) srv[sName] = (srv[sName] ?: 0) + liveDown + liveUp
                if (pName.isNotBlank()) pro[pName] = (pro[pName] ?: 0) + liveDown + liveUp
                agg = UsageHist.Agg(agg.down + liveDown, agg.up + liveUp, agg.sessSec,
                    agg.longestSec, maxOf(agg.peakBps, Core.rxSpeed + Core.txSpeed), srv, pro)
            }
        }

        // Period tabs
        val tabCard = card().also { it.setPadding(dp(8), dp(2), dp(8), dp(2)) }
        tabCard.addView(tabs(listOf("DAY", "WEEK", "MONTH"), period.ordinal) {
            period = UsageHist.Period.values()[it]; draw()
        })

        // Your Highlights
        val hl = card()
        hl.addView(label("Your Highlights", 16f, C.text, true))
        val hlRow = LinearLayout(this)
        hlRow.setPadding(0, dp(14), 0, dp(2))
        fun highlight(value: String, name: String) {
            val col = LinearLayout(this)
            col.orientation = LinearLayout.VERTICAL
            col.setPadding(0, 0, dp(8), 0)
            col.addView(label(value, 18f, C.text, true).also { it.maxLines = 1; it.ellipsize = TextUtils.TruncateAt.END })
            col.addView(label(name, 12f, C.muted).also { it.setPadding(0, dp(4), 0, 0); it.maxLines = 1; it.ellipsize = TextUtils.TruncateAt.END })
            hlRow.addView(col, lp(0, WRAP, 1f))
        }
        highlight(UsageHist.fmtDuration(agg.longestSec), "Longest Session")
        highlight(speed(agg.peakBps.toDouble()), "Peak Speed")
        val streak = UsageHist.streak(hist, today)
        highlight(if (streak == 1) "1d" else "${streak}d", "Active Streak")
        hl.addView(hlRow)

        // Connection Summary
        val sum = card()
        sum.addView(label("Connection Summary", 16f, C.text, true))
        sum.addView(label(UsageHist.rangeLabel(from, to, period), 12f, C.muted).also { it.setPadding(0, dp(3), 0, 0) })
        sum.addView(label("TOTAL TRAFFIC", 11f, C.muted, true).also {
            it.setPadding(0, dp(16), 0, 0); it.letterSpacing = 0.1f
        })
        sum.addView(label(Store.size(agg.total), 28f, C.text, true).also { it.setPadding(0, dp(2), 0, 0) })
        // download / upload proportion bar
        val barRow = LinearLayout(this)
        barRow.orientation = LinearLayout.HORIZONTAL
        val downF = UsageHist.share(agg.down, agg.total).toFloat()
        val downBar = View(this); downBar.background = box(0xFF14B8A6.toInt(), dp(5).toFloat())
        val upBar = View(this); upBar.background = box(0xFF3B82F6.toInt(), dp(5).toFloat())
        if (agg.total == 0L) {
            val empty = View(this); empty.background = box(C.line, dp(5).toFloat())
            barRow.addView(empty, lp(0, dp(9), 1f))
        } else {
            if (downF > 0f) barRow.addView(downBar, lp(0, dp(9), downF))
            if (downF < 1f) barRow.addView(upBar, lp(0, dp(9), 1f - downF))
        }
        sum.addView(barRow, lp(MATCH, dp(9)).also { it.topMargin = dp(12) })
        val amounts = LinearLayout(this)
        amounts.setPadding(0, dp(10), 0, 0)
        amounts.addView(label("↓ " + Store.size(agg.down) + " Download", 13f, C.muted), lp(0, WRAP, 1f))
        amounts.addView(label("↑ " + Store.size(agg.up) + " Upload", 13f, C.muted).also { it.gravity = Gravity.END }, lp(0, WRAP, 1f))
        sum.addView(amounts)
        val sess = LinearLayout(this)
        sess.setPadding(0, dp(16), 0, 0)
        val left = LinearLayout(this); left.orientation = LinearLayout.VERTICAL
        left.addView(label("Active session", 12f, C.muted))
        left.addView(label(
            if (Core.state == Core.ON) Core.name.ifEmpty { "Connected" } +
                " · " + fmtElapsed((System.currentTimeMillis() - Core.since) / 1000)
            else "Offline", 14f, C.text, true).also {
            it.setPadding(0, dp(3), 0, 0); it.maxLines = 1; it.ellipsize = TextUtils.TruncateAt.END
        })
        val right = LinearLayout(this); right.orientation = LinearLayout.VERTICAL; right.gravity = Gravity.END
        right.addView(label("Total session time", 12f, C.muted).also { it.gravity = Gravity.END })
        right.addView(label(UsageHist.fmtDuration(agg.sessSec), 14f, C.text, true).also {
            it.gravity = Gravity.END; it.setPadding(0, dp(3), 0, 0)
        })
        sess.addView(left, lp(0, WRAP, 1f))
        sess.addView(right, lp(0, WRAP, 1f))
        sum.addView(sess)

        // Usage Breakdown
        val bd = card()
        bd.addView(label("Usage Breakdown", 16f, C.text, true))
        bd.addView(tabs(listOf("SERVER", "PROTOCOL"), if (byServer) 0 else 1) {
            byServer = it == 0; draw()
        }.also { it.setPadding(0, dp(2), 0, 0) })
        val entries = UsageHist.breakdown(if (byServer) agg.servers else agg.protos)
        if (entries.isEmpty() || agg.total == 0L) {
            bd.addView(label("No usage yet in this period.\nConnect and use the VPN — your usage will appear here.", 13f, C.muted).also {
                it.setPadding(0, dp(14), 0, dp(6)); it.setLineSpacing(0f, 1.3f)
            })
        } else {
            val row = LinearLayout(this)
            row.gravity = Gravity.CENTER_VERTICAL
            row.setPadding(0, dp(16), 0, dp(6))
            val donutBox = FrameLayout(this)
            donutBox.addView(Donut(this, entries.map { it.second }, palette), FrameLayout.LayoutParams(dp(126), dp(126)))
            val centre = LinearLayout(this)
            centre.orientation = LinearLayout.VERTICAL
            centre.gravity = Gravity.CENTER
            centre.setPadding(dp(24), 0, dp(24), 0)
            centre.addView(label("Total", 11f, C.muted).also { it.gravity = Gravity.CENTER })
            centre.addView(label(Store.size(agg.total), 16f, C.text, true).also {
                it.gravity = Gravity.CENTER; it.maxLines = 1; it.ellipsize = TextUtils.TruncateAt.END
            })
            donutBox.addView(centre, FrameLayout.LayoutParams(dp(126), dp(126)))
            row.addView(donutBox, lp(dp(126), dp(126)))
            val legend = LinearLayout(this)
            legend.orientation = LinearLayout.VERTICAL
            legend.gravity = Gravity.CENTER_VERTICAL
            legend.setPadding(dp(14), 0, 0, 0)
            entries.forEachIndexed { i, (name, bytes) ->
                val lr = LinearLayout(this)
                lr.gravity = Gravity.CENTER_VERTICAL
                lr.setPadding(0, dp(5), 0, dp(5))
                val dot = View(this)
                dot.background = box(palette[i % palette.size], dp(5).toFloat())
                lr.addView(dot, lp(dp(9), dp(9)))
                lr.addView(label(name, 13f, C.text).also {
                    it.maxLines = 2; it.ellipsize = TextUtils.TruncateAt.END; it.setLineSpacing(0f, 1.15f)
                }, lp(0, WRAP, 1f).also { it.marginStart = dp(10) })
                lr.addView(label(Store.size(bytes), 13f, C.text, true).also {
                    it.maxLines = 1; it.gravity = Gravity.END
                }, lp(WRAP, WRAP).also { it.marginStart = dp(8) })
                legend.addView(lr)
            }
            row.addView(legend, lp(0, WRAP, 1f))
            bd.addView(row)
        }

        // Subscriptions (kept from the old summary, panel figures)
        val groups = Store.groups(this).filter { it.id != "default" }
        if (groups.isNotEmpty()) {
            val profiles = Store.profiles(this)
            val sc = card()
            sc.addView(label("Subscriptions", 16f, C.text, true))
            for (g in groups) {
                val panelUsed = g.up + g.down
                val cfgUsed = profiles.filter { it.group == g.id }.sumOf { it.used }
                val used = if (panelUsed > 0 || g.total > 0) panelUsed else cfgUsed
                val line = StringBuilder(g.name).append("  ·  ").append(Store.size(used))
                if (g.total > 0) line.append(" / ").append(Store.size(g.total))
                    .append("  (").append(Store.size((g.total - used).coerceAtLeast(0))).append(" left)")
                else if (panelUsed > 0) line.append("  ·  unlimited")
                if (g.expire > 0) {
                    val days = (g.expire * 1000 - System.currentTimeMillis()).let {
                        if (it <= 0) -1 else (it + 86_399_999L) / 86_400_000L }
                    line.append(if (days < 0) "  ·  expired" else if (days == 1L) "  ·  ends today" else "  ·  $days days left")
                }
                sc.addView(label(line.toString(), 13f, C.muted).also {
                    it.setPadding(0, dp(10), 0, 0); it.maxLines = 2
                    it.ellipsize = TextUtils.TruncateAt.END; it.setLineSpacing(0f, 1.25f)
                })
            }
        }

        pane.addView(label(
            "History is recorded on this phone from v1.0.14 onwards. " +
                "Earlier usage stays in each config's all-time total.",
            11f, C.muted).also { it.setPadding(dp(4), dp(14), dp(4), 0); it.setLineSpacing(0f, 1.3f) })
    }

    /** Donut chart: slim elegant arcs, small gaps, grey ring when empty. */
    private class Donut(ctx: android.content.Context, private val values: List<Long>, private val colors: IntArray) : View(ctx) {
        private val p = Paint(Paint.ANTI_ALIAS_FLAG)
        override fun onDraw(c: Canvas) {
            super.onDraw(c)
            val total = values.sum().toDouble()
            val stroke = width * 0.11f
            val r = RectF(stroke / 2 + 2, stroke / 2 + 2, width - stroke / 2 - 2, height - stroke / 2 - 2)
            p.style = Paint.Style.STROKE
            p.strokeWidth = stroke
            p.strokeCap = Paint.Cap.BUTT
            if (total <= 0) {
                p.color = C.line
                c.drawArc(r, 0f, 360f, false, p)
                return
            }
            var start = -90f
            values.forEachIndexed { i, v ->
                val sweep = (v / total * 360.0).toFloat()
                p.color = colors[i % colors.size]
                // 2-degree gap between slices (not on a single full slice)
                val gap = if (values.size > 1) 2f else 0f
                c.drawArc(r, start + gap / 2, (sweep - gap).coerceAtLeast(0.5f), false, p)
                start += sweep
            }
        }
    }
}

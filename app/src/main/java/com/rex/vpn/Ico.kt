package com.rex.vpn

import android.content.Context
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.Path
import android.graphics.RectF
import android.view.View

/** Simple line icons drawn in code (clear on every screen, same weight everywhere). */
class Ico(ctx: Context, kind: String) : View(ctx) {
    var kind: String = kind
        set(v) { if (field != v) { field = v; invalidate() } }
    var color = C.accent
        set(v) { field = v; invalidate() }
    /** Glyph size as a fraction of the view box (default half). The bottom
     *  capsule sets this larger so HOME/LOGS read clearly at the edges. */
    var glyphScale = 0.5f
        set(v) { field = v; invalidate() }
    private val p = Paint(Paint.ANTI_ALIAS_FLAG)

    init {
        // Every icon button gets a spoken name (screen readers said nothing before); callers can set a better one.
        contentDescription = mapOf("paste" to "Paste", "pulse" to "Ping all", "bolt" to "Ping", "watch" to "Ping", "edit" to "Edit",
            "share" to "Share", "trash" to "Delete", "lock" to "Locked config", "copy" to "Copy", "qr" to "QR code", "sort" to "Sort",
            "refresh" to "Refresh", "link" to "Add subscription", "log" to "Logs", "power" to "Connect", "menu" to "Menu",
            "more" to "More", "settings" to "Settings", "add" to "Add", "scan" to "Scan QR", "game" to "Game mode")[kind]
            ?: kind.replaceFirstChar { it.uppercase() }
    }

    override fun onDraw(c: Canvas) {
        super.onDraw(c)
        val s = minOf(width, height) * glyphScale
        val ox = (width - s) / 2f; val oy = (height - s) / 2f
        fun x(v: Float) = ox + v * s / 24f
        fun y(v: Float) = oy + v * s / 24f
        p.color = color
        p.style = Paint.Style.STROKE
        p.strokeWidth = s / 12f
        p.strokeCap = Paint.Cap.ROUND
        p.strokeJoin = Paint.Join.ROUND
        when (kind) {
            "menu" -> for (yy in listOf(6f, 12f, 18f)) c.drawLine(x(3f), y(yy), x(21f), y(yy), p)
            "more" -> { p.style = Paint.Style.FILL; for (yy in listOf(5f, 12f, 19f)) c.drawCircle(x(12f), y(yy), s / 11f, p) }
            "paste" -> {
                c.drawRoundRect(RectF(x(5f), y(4f), x(19f), y(22f)), s / 10f, s / 10f, p)
                c.drawRoundRect(RectF(x(9f), y(2f), x(15f), y(6f)), s / 20f, s / 20f, p)
                c.drawLine(x(9f), y(12f), x(15f), y(12f), p); c.drawLine(x(9f), y(16f), x(13f), y(16f), p)
            }
            "qr" -> {
                for ((a, b) in listOf(3f to 3f, 14f to 3f, 3f to 14f)) {
                    c.drawRoundRect(RectF(x(a), y(b), x(a + 7f), y(b + 7f)), s / 24f, s / 24f, p)
                }
                p.style = Paint.Style.FILL
                for ((a, b) in listOf(14f to 14f, 18f to 18f, 14f to 19f, 19f to 14f)) c.drawRect(x(a), y(b), x(a + 2.6f), y(b + 2.6f), p)
            }
            "sun" -> {
                c.drawCircle(x(12f), y(12f), s * 0.18f, p)
                for (i in 0 until 8) {
                    val a = Math.toRadians(i * 45.0)
                    val cx = Math.cos(a).toFloat(); val sy = Math.sin(a).toFloat()
                    c.drawLine(x(12f + cx * 7.5f), y(12f + sy * 7.5f), x(12f + cx * 10f), y(12f + sy * 10f), p)
                }
            }
            "moon" -> {
                val path = Path()
                path.moveTo(x(20f), y(14.5f))
                path.cubicTo(x(15f), y(16f), x(9f), y(11f), x(11f), y(4f))
                path.cubicTo(x(6f), y(5f), x(3f), y(9.5f), x(4f), y(14f))
                path.cubicTo(x(5.5f), y(20f), x(15f), y(22f), x(20f), y(14.5f))
                c.drawPath(path, p)
            }
            "plus" -> { c.drawLine(x(12f), y(4f), x(12f), y(20f), p); c.drawLine(x(4f), y(12f), x(20f), y(12f), p) }
            "copy" -> {
                c.drawRoundRect(RectF(x(8f), y(8f), x(20f), y(20f)), s / 10f, s / 10f, p)
                val r = Path(); r.moveTo(x(16f), y(5f)); r.lineTo(x(16f), y(4.5f)); r.quadTo(x(16f), y(4f), x(15f), y(4f)); r.lineTo(x(5f), y(4f)); r.quadTo(x(4f), y(4f), x(4f), y(5f)); r.lineTo(x(4f), y(15f)); r.quadTo(x(4f), y(16f), x(5f), y(16f)); r.lineTo(x(5.5f), y(16f)); c.drawPath(r, p)
            }
            "lock" -> {
                c.drawRoundRect(RectF(x(5f), y(10.5f), x(19f), y(21f)), s / 10f, s / 10f, p)
                c.drawArc(RectF(x(8f), y(3f), x(16f), y(13f)), 180f, 180f, false, p)
                c.drawLine(x(8f), y(8f), x(8f), y(10.5f), p); c.drawLine(x(16f), y(8f), x(16f), y(10.5f), p)
                c.drawLine(x(12f), y(14.5f), x(12f), y(17f), p)
            }
            "pulse" -> {
                val r = Path(); r.moveTo(x(2.5f), y(12f)); r.lineTo(x(7f), y(12f)); r.lineTo(x(9.5f), y(5f)); r.lineTo(x(14f), y(19f)); r.lineTo(x(16.5f), y(12f)); r.lineTo(x(21.5f), y(12f)); c.drawPath(r, p)
            }
            "id" -> {
                c.drawRoundRect(RectF(x(2.5f), y(5f), x(21.5f), y(19f)), s / 10f, s / 10f, p)
                c.drawCircle(x(8.5f), y(11f), s * 0.09f, p)
                c.drawLine(x(5.5f), y(16f), x(11.5f), y(16f), p)
                c.drawLine(x(14f), y(10f), x(19f), y(10f), p); c.drawLine(x(14f), y(14f), x(18f), y(14f), p)
            }
            "share" -> {
                c.drawLine(x(12f), y(3f), x(12f), y(15f), p)
                c.drawLine(x(7.5f), y(7.5f), x(12f), y(3f), p); c.drawLine(x(16.5f), y(7.5f), x(12f), y(3f), p)
                val r = Path(); r.moveTo(x(7f), y(11f)); r.lineTo(x(5f), y(11f)); r.lineTo(x(5f), y(21f)); r.lineTo(x(19f), y(21f)); r.lineTo(x(19f), y(11f)); r.lineTo(x(17f), y(11f)); c.drawPath(r, p)
            }
            "edit" -> {
                val r = Path(); r.moveTo(x(4f), y(20f)); r.lineTo(x(4.5f), y(16f)); r.lineTo(x(15.5f), y(5f)); r.lineTo(x(19f), y(8.5f)); r.lineTo(x(8f), y(19.5f)); r.close(); c.drawPath(r, p)
                c.drawLine(x(13f), y(7.5f), x(16.5f), y(11f), p)
            }
            "trash" -> {
                c.drawLine(x(4f), y(6.5f), x(20f), y(6.5f), p)
                c.drawLine(x(9.5f), y(6.5f), x(10f), y(3.5f), p); c.drawLine(x(10f), y(3.5f), x(14f), y(3.5f), p); c.drawLine(x(14f), y(3.5f), x(14.5f), y(6.5f), p)
                val r = Path(); r.moveTo(x(6f), y(6.5f)); r.lineTo(x(7f), y(21f)); r.lineTo(x(17f), y(21f)); r.lineTo(x(18f), y(6.5f)); c.drawPath(r, p)
                c.drawLine(x(10f), y(10.5f), x(10f), y(17f), p); c.drawLine(x(14f), y(10.5f), x(14f), y(17f), p)
            }
            "gear" -> {
                c.drawCircle(x(12f), y(12f), s * 0.13f, p)
                c.drawCircle(x(12f), y(12f), s * 0.29f, p)
                for (i in 0 until 8) {
                    val a = Math.toRadians(i * 45.0); val cx = Math.cos(a).toFloat(); val sy = Math.sin(a).toFloat()
                    c.drawLine(x(12f + cx * 7f), y(12f + sy * 7f), x(12f + cx * 10f), y(12f + sy * 10f), p)
                }
            }
            "globe" -> {
                c.drawCircle(x(12f), y(12f), s * 0.38f, p)
                c.drawOval(RectF(x(8f), y(3f), x(16f), y(21f)), p)
                c.drawLine(x(3f), y(12f), x(21f), y(12f), p)
            }
            "log" -> {
                c.drawRoundRect(RectF(x(4f), y(3f), x(20f), y(21f)), s / 10f, s / 10f, p)
                for (yy in listOf(8f, 12f, 16f)) c.drawLine(x(8f), y(yy), x(16f), y(yy), p)
            }
            "info" -> {
                c.drawCircle(x(12f), y(12f), s * 0.38f, p)
                c.drawLine(x(12f), y(11f), x(12f), y(17f), p)
                p.style = Paint.Style.FILL; c.drawCircle(x(12f), y(7.5f), s / 18f, p)
            }
            "bolt" -> {
                val r = Path(); r.moveTo(x(13f), y(2.5f)); r.lineTo(x(5f), y(13.5f)); r.lineTo(x(11.5f), y(13.5f)); r.lineTo(x(10.5f), y(21.5f)); r.lineTo(x(19f), y(10f)); r.lineTo(x(12.5f), y(10f)); r.close(); c.drawPath(r, p)
            }
            "sort" -> { c.drawLine(x(4f), y(7f), x(20f), y(7f), p); c.drawLine(x(4f), y(12f), x(15f), y(12f), p); c.drawLine(x(4f), y(17f), x(10f), y(17f), p) }
            "refresh" -> {
                // open circle whose end runs into a clear arrow head at the top right
                c.drawArc(RectF(x(4f), y(4f), x(20f), y(20f)), 20f, 295f, false, p)
                val r = Path(); r.moveTo(x(17.7f), y(6.3f)); r.lineTo(x(21f), y(9.5f))
                r.moveTo(x(21f), y(4f)); r.lineTo(x(21f), y(9.5f)); r.lineTo(x(15.5f), y(9.5f)); c.drawPath(r, p)
            }
            "back" -> {
                val r = Path(); r.moveTo(x(20f), y(12f)); r.lineTo(x(4f), y(12f)); r.moveTo(x(11f), y(5f)); r.lineTo(x(4f), y(12f)); r.lineTo(x(11f), y(19f)); c.drawPath(r, p)
            }
            "link" -> {
                c.drawRoundRect(RectF(x(2.5f), y(9f), x(13f), y(15f)), s / 8f, s / 8f, p)
                c.drawRoundRect(RectF(x(11f), y(9f), x(21.5f), y(15f)), s / 8f, s / 8f, p)
            }
            "tile" -> {
                c.drawRoundRect(RectF(x(3f), y(6f), x(21f), y(18f)), s / 4f, s / 4f, p)
                p.style = Paint.Style.FILL; c.drawCircle(x(15f), y(12f), s * 0.16f, p)
            }
            "home" -> {
                val r = Path()
                r.moveTo(x(3.5f), y(11f)); r.lineTo(x(12f), y(3.5f)); r.lineTo(x(20.5f), y(11f))
                r.moveTo(x(5.5f), y(9.5f)); r.lineTo(x(5.5f), y(20.5f)); r.lineTo(x(18.5f), y(20.5f)); r.lineTo(x(18.5f), y(9.5f))
                c.drawPath(r, p)
                c.drawRoundRect(RectF(x(9.8f), y(14f), x(14.2f), y(20.5f)), s / 20f, s / 20f, p)
            }
            "logs" -> {
                val r = Path()
                r.moveTo(x(6f), y(3f)); r.lineTo(x(14.5f), y(3f)); r.lineTo(x(19f), y(7.5f)); r.lineTo(x(19f), y(21f)); r.lineTo(x(6f), y(21f)); r.close()
                c.drawPath(r, p)
                val f = Path(); f.moveTo(x(14.5f), y(3f)); f.lineTo(x(14.5f), y(7.5f)); f.lineTo(x(19f), y(7.5f)); c.drawPath(f, p)
                for ((yy, x2) in listOf(12f to 15.5f, 15.5f to 15.5f, 19f to 12.5f)) c.drawLine(x(9f), y(yy), x(x2), y(yy), p)
            }
            "usage" -> {
                // Clean pie chart: three-quarter pie + one separated slice.
                // Main pie, centre (11,13) r=8: from top, counter-clockwise
                // 270 degrees to the right-hand point, closed via the centre.
                c.drawArc(RectF(x(3f), y(5f), x(19f), y(21f)), -90f, -270f, false, p)
                c.drawLine(x(11f), y(13f), x(11f), y(5f), p)
                c.drawLine(x(11f), y(13f), x(19f), y(13f), p)
                // Separated slice, centre (14.5,9.5) r=7.5, top-right quarter.
                c.drawArc(RectF(x(7f), y(2f), x(22f), y(17f)), -90f, 90f, false, p)
                c.drawLine(x(14.5f), y(9.5f), x(14.5f), y(2f), p)
                c.drawLine(x(14.5f), y(9.5f), x(22f), y(9.5f), p)
            }
            "power" -> {
                c.drawArc(RectF(x(5f), y(6f), x(19f), y(20f)), -55f, 290f, false, p)
                c.drawLine(x(12f), y(2.5f), x(12f), y(11f), p)
            }
            "plane" -> {
                val r = Path()
                r.moveTo(x(21f), y(3f)); r.lineTo(x(10.5f), y(13.5f))
                r.moveTo(x(21f), y(3f)); r.lineTo(x(14f), y(21f)); r.lineTo(x(10.5f), y(13.5f)); r.lineTo(x(3f), y(10f)); r.close()
                c.drawPath(r, p)
            }
            "watch" -> {
                // stopwatch: top button, round dial, one hand (ping this config)
                c.drawLine(x(9.5f), y(2.5f), x(14.5f), y(2.5f), p)
                c.drawLine(x(12f), y(2.5f), x(12f), y(5.5f), p)
                c.drawCircle(x(12f), y(14f), s * 0.34f, p)
                c.drawLine(x(12f), y(14f), x(12f), y(9.5f), p)
                c.drawLine(x(12f), y(14f), x(15.5f), y(16f), p)
            }
            "apps" -> for ((a, b) in listOf(4f to 4f, 14f to 4f, 4f to 14f, 14f to 14f)) c.drawRoundRect(RectF(x(a), y(b), x(a + 6f), y(b + 6f)), s / 16f, s / 16f, p)
        }
    }
}

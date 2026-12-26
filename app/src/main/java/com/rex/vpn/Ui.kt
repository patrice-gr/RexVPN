package com.rex.vpn

import android.content.Context
import android.graphics.drawable.Drawable
import android.graphics.drawable.GradientDrawable
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.LinearLayout
import android.widget.TextView
import java.util.Locale

/** ReX colours: dark (neutral grey) or light (white), violet accent. onAccent = text on the accent colour. */
object C {
    var bg = 0; var card = 0; var card2 = 0; var sel = 0; var line = 0; var text = 0; var muted = 0; var logc = 0
    var accent = 0; var deep = 0; var gold = 0; var green = 0; var red = 0; var amber = 0; var coral = 0; var ripple = 0
    var light = false
    const val onAccent = -0x1
    init { set(false) }
    fun set(l: Boolean) {
        light = l
        deep = 0xFF00CFFF.toInt()
        if (l) {
            // high contrast: pure white page, black text, readable grey (owner's choice)
            bg = 0xFFFFFFFF.toInt(); card = 0xFFFFFFFF.toInt(); card2 = 0xFFF4F4F4.toInt(); sel = 0xFFF1EDFF.toInt(); line = 0x40000000
            text = 0xFF000000.toInt(); muted = 0xFF2E2E2E.toInt(); logc = 0xFF111111.toInt(); accent = 0xFF00CFFF.toInt()
            gold = 0xFFB45309.toInt(); green = 0xFF0F9F5F.toInt(); red = 0xFFDC2626.toInt(); amber = 0xFFC27803.toInt(); coral = 0xFFC2410C.toInt(); ripple = 0x1F000000
        } else {
            // high contrast: pure black page, white text, light grey (owner's choice); the accent stays violet
            bg = 0xFF000000.toInt(); card = 0xFF0C0C0C.toInt(); card2 = 0xFF161616.toInt(); sel = 0xFF16132A.toInt(); line = 0x47FFFFFF
            text = 0xFFFFFFFF.toInt(); muted = 0xFFD9D9D9.toInt(); logc = 0xFFF0F0F0.toInt(); accent = 0xFF00CFFF.toInt()
            gold = 0xFFFAC775.toInt(); green = 0xFF3FD18B.toInt(); red = 0xFFF26B6B.toInt(); amber = 0xFFF0B44C.toInt(); coral = 0xFFF0997B.toInt(); ripple = 0x22FFFFFF
        }
    }
}

/** Every screen: the chosen theme. A screen opened before a theme change redraws itself when it comes back. */
open class Base : androidx.appcompat.app.AppCompatActivity() {
    private var shown = false
    /** A see-through screen over other apps (the Switch sheet). */
    open val sheet = false
    override fun onCreate(savedInstanceState: android.os.Bundle?) {
        Lock.arm(this)   // signature gate before any locked config is parsed
        shown = Store.flag(this, "light", false)
        C.set(shown)
        setTheme(if (sheet) (if (shown) R.style.Theme_RT_Sheet_Light else R.style.Theme_RT_Sheet) else if (shown) R.style.Theme_RT_Light else R.style.Theme_RT)
        super.onCreate(savedInstanceState)
    }
    override fun onResume() {
        super.onResume()
        if (Store.flag(this, "light", false) != shown) recreate()
    }
}

fun Context.dp(v: Int) = (v * resources.displayMetrics.density).toInt()

fun box(color: Int, radius: Float, stroke: Int = 0, strokeW: Int = 0): GradientDrawable = glass(color, radius, stroke, strokeW)

/** Light glass: translucent vertical gradient + soft luminous border (fake blur, cheap on lists). */
fun glass(color: Int, radius: Float, stroke: Int = 0, strokeW: Int = 0): GradientDrawable {
    fun shift(c: Int, f: Float): Int {
        val a = (c ushr 24) and 0xFF
        fun ch(v: Int) = (v + (255 - v) * f).toInt().coerceIn(0, 255)
        return (a shl 24) or (ch((c shr 16) and 0xFF) shl 16) or (ch((c shr 8) and 0xFF) shl 8) or ch(c and 0xFF)
    }
    val g = GradientDrawable(GradientDrawable.Orientation.TL_BR, intArrayOf(shift(color, if (C.light) 0.0f else 0.05f), color))
    g.cornerRadius = radius
    if (strokeW > 0) g.setStroke(strokeW, stroke)
    return g
}

/** Page backdrop: soft violet-tinted gradient so glass cards have something to float over. */
fun pageBg(): GradientDrawable = GradientDrawable(
    GradientDrawable.Orientation.TL_BR,
    if (C.light) intArrayOf(0xFFFFFFFF.toInt(), 0xFFFFFFFF.toInt()) else intArrayOf(0xFF000000.toInt(), 0xFF000000.toInt()))

fun Context.press(color: Int, radius: Float, stroke: Int = 0, strokeW: Int = 0): Drawable =
    android.graphics.drawable.RippleDrawable(android.content.res.ColorStateList.valueOf(C.ripple), glass(color, radius, stroke, strokeW), box(-0x1, radius))

/** Gentle entrance: fade + rise, staggered by [index]. Cheap, list-safe. */
fun View.enterAnim(index: Int = 0) {
    alpha = 0f; translationY = 14f
    animate().alpha(1f).translationY(0f).setStartDelay((index.coerceIn(0, 8) * 35).toLong())
        .setDuration(260).setInterpolator(android.view.animation.DecelerateInterpolator()).start()
}

/** Smooth background colour morph (connect pill state changes). */
fun View.morphBg(from: Int, to: Int, radius: Float) {
    val anim = android.animation.ValueAnimator.ofArgb(from, to)
    anim.duration = 420
    anim.addUpdateListener { background = glass(it.animatedValue as Int, radius, 0x40FFFFFF, 1) }
    anim.start()
}

fun Context.label(text: CharSequence, size: Float, color: Int, bold: Boolean = false): TextView {
    val t = TextView(this)
    t.text = text
    t.textSize = size
    t.setTextColor(color)
    if (bold) t.setTypeface(t.typeface, android.graphics.Typeface.BOLD)
    return t
}

fun Context.chip(text: String, on: Boolean): TextView {
    val t = label(text, 13f, if (on) C.onAccent else C.text, on)
    t.background = press(if (on) C.accent else C.card, dp(16).toFloat(), if (on) C.accent else C.line, 1)
    t.setPadding(dp(13), dp(7), dp(13), dp(7))
    return t
}

fun Context.input(hint: String, value: String = "", type: Int = android.text.InputType.TYPE_CLASS_TEXT or android.text.InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS): android.widget.EditText {
    val e = android.widget.EditText(this)
    e.hint = hint
    e.inputType = type
    e.setText(value)
    e.setTextColor(C.text)
    e.setHintTextColor(C.muted)
    e.textSize = 15f
    e.background = glass(C.card, dp(14).toFloat(), C.line, 1)
    e.setPadding(dp(14), dp(11), dp(14), dp(11))
    return e
}

fun Context.button(text: String, primary: Boolean): TextView {
    val b = label(text, 15f, if (primary) C.onAccent else C.text, true)
    b.gravity = Gravity.CENTER
    b.background = press(if (primary) C.accent else C.card2, dp(14).toFloat())
    b.setPadding(dp(14), dp(13), dp(14), dp(13))
    return b
}

fun Context.pill(text: String, color: Int): TextView {
    val t = label(text, 10f, color, true)
    t.background = box((color and 0x00FFFFFF) or 0x2A000000, dp(8).toFloat())
    t.setPadding(dp(7), dp(2), dp(7), dp(2))
    return t
}

fun lp(w: Int, h: Int, weight: Float = 0f) = LinearLayout.LayoutParams(w, h, weight)
const val MATCH = ViewGroup.LayoutParams.MATCH_PARENT
const val WRAP = ViewGroup.LayoutParams.WRAP_CONTENT

/** Speed like 1.2 MB/s. */
fun speed(bps: Double): String {
    val u = arrayOf("B", "KB", "MB", "GB")
    var v = maxOf(0.0, bps)
    var i = 0
    while (v >= 1024 && i < 3) { v /= 1024; i++ }
    return String.format(Locale.US, if (i > 0 && v < 10) "%.1f %s/s" else "%.0f %s/s", v, u[i])
}

fun size(b: Double): String {
    val u = arrayOf("B", "KB", "MB", "GB", "TB")
    var v = maxOf(0.0, b)
    var i = 0
    while (v >= 1024 && i < 4) { v /= 1024; i++ }
    return String.format(Locale.US, if (i > 0 && v < 10) "%.2f %s" else "%.1f %s", v, u[i])
}

/** A bottom sheet with big rows. */
class Item(val icon: String, val text: String, val color: Int = C.text, val go: () -> Unit)

fun android.app.Activity.sheet(title: String, items: List<Item>) {
    val d = android.app.Dialog(this)
    d.requestWindowFeature(android.view.Window.FEATURE_NO_TITLE)
    val root = LinearLayout(this)
    root.orientation = LinearLayout.VERTICAL
    val bg = GradientDrawable()
    bg.colors = intArrayOf(C.card, C.card2)
    val r = dp(22).toFloat()
    bg.cornerRadii = floatArrayOf(r, r, r, r, 0f, 0f, 0f, 0f)
    root.background = bg
    root.setPadding(dp(16), dp(12), dp(16), dp(18))
    val h = View(this)
    h.background = box(C.line, dp(3).toFloat())
    root.addView(h, lp(dp(40), dp(5)).also { it.gravity = Gravity.CENTER_HORIZONTAL; it.bottomMargin = dp(12) })
    if (title.isNotEmpty()) root.addView(label(title, 17f, C.text, true).also { it.setPadding(dp(4), 0, 0, dp(6)) })
    for (it in items) {
        val row = LinearLayout(this)
        row.gravity = Gravity.CENTER_VERTICAL
        row.background = press(C.card2, dp(12).toFloat())
        row.setPadding(dp(12), dp(10), dp(14), dp(10))
        if (it.icon.matches(Regex("[a-z]+"))) {
            val tint = if (it.color == C.text) C.accent else it.color
            val ib = android.widget.FrameLayout(this)
            ib.background = box((tint and 0x00FFFFFF) or 0x22000000, dp(10).toFloat())
            ib.addView(Ico(this, it.icon).also { v -> v.color = tint }, android.widget.FrameLayout.LayoutParams(dp(32), dp(32)))
            row.addView(ib, lp(dp(32), dp(32)))
        } else {
            val ic = label(it.icon, 16f, it.color)
            ic.gravity = Gravity.CENTER
            row.addView(ic, lp(dp(30), WRAP))
        }
        row.addView(label(it.text, 15f, it.color), lp(0, WRAP, 1f).also { l -> l.marginStart = dp(8) })
        row.setOnClickListener { _ -> d.dismiss(); it.go() }
        root.addView(row, lp(MATCH, WRAP).also { l -> l.topMargin = dp(8) })
    }
    val sv = android.widget.ScrollView(this)
    sv.addView(root)
    d.setContentView(sv)
    d.window?.let { w ->
        w.setBackgroundDrawable(android.graphics.drawable.ColorDrawable(android.graphics.Color.TRANSPARENT))
        w.setGravity(Gravity.BOTTOM)
        w.setLayout(MATCH, WRAP)
    }
    d.show()
    root.translationY = 60f; root.alpha = 0f
    root.animate().translationY(0f).alpha(1f).setDuration(240).setInterpolator(android.view.animation.DecelerateInterpolator()).start()
}

fun Context.toast(t: String) = android.widget.Toast.makeText(this, t, android.widget.Toast.LENGTH_SHORT).show()

/**
 * The bar that slides up from the bottom after a connection setting changed while the VPN is
 * on: "Reconnect to apply changes" + Apply. Apply reconnects with a new VPN interface, so
 * MTU, DNS and the app list really change. It stays until Apply or until the VPN is off.
 */
class ApplyBar(private val a: android.app.Activity, parent: android.widget.FrameLayout, bottomPx: Int) {
    private val view = LinearLayout(a)
    private var shown = false
    init {
        view.orientation = LinearLayout.HORIZONTAL
        view.gravity = Gravity.CENTER_VERTICAL
        view.background = box(C.card2, a.dp(18).toFloat(), C.accent, a.dp(1))
        view.elevation = a.dp(8).toFloat()
        view.setPadding(a.dp(16), a.dp(10), a.dp(10), a.dp(10))
        view.isClickable = true   // taps on the bar never reach the list under it
        view.addView(a.label("Reconnect to apply changes", 14f, C.text, true), lp(0, WRAP, 1f))
        val b = a.button("Apply", true)
        b.setPadding(a.dp(18), a.dp(9), a.dp(18), a.dp(9))
        b.setOnClickListener { apply() }
        view.addView(b, lp(WRAP, WRAP))
        view.visibility = View.GONE
        parent.addView(view, android.widget.FrameLayout.LayoutParams(MATCH, WRAP, Gravity.BOTTOM).also {
            it.leftMargin = a.dp(12); it.rightMargin = a.dp(12); it.bottomMargin = bottomPx + a.dp(12) })
    }

    /** Show or hide to match the current state (call on resume and on every state change). */
    fun sync() {
        val want = Core.pendingApply && Core.state != Core.OFF
        if (want == shown) return
        shown = want
        if (want) {
            view.visibility = View.VISIBLE
            view.translationY = a.dp(80).toFloat(); view.alpha = 0f
            view.animate().translationY(0f).alpha(1f).setDuration(240)
                .setInterpolator(android.view.animation.DecelerateInterpolator()).start()
        } else {
            view.animate().cancel()
            view.visibility = View.GONE
        }
    }

    /** A setting changed: connected = show the bar (nothing restarts until Apply). */
    fun changed() {
        if (Core.state == Core.OFF) return
        Core.pendingApply = true
        sync()
    }

    private fun apply() {
        Core.pendingApply = false
        sync()
        if (Core.state != Core.OFF) { TunService.restart(a); a.toast("Reconnecting with the new settings") }
    }
}

/** Free Host / SNI (NetMod / HTTP Custom style): any hostname is allowed, on any domain.
 *  Only basic sanity is checked so the value can't break headers or link parsing:
 *  letters, digits, dots, hyphens, underscores, an optional "*." wildcard prefix, an
 *  optional trailing dot, and an optional :port (or [IPv6]:port). Empty = allowed. */
fun validHostName(h: String): Boolean {
    val a = h.trim()
    if (a.isEmpty()) return true
    return Regex("^\\[[0-9a-fA-F:]+\\](:[0-9]{1,5})?$").matches(a) ||
        Regex("^(\\*\\.)?[A-Za-z0-9_]([A-Za-z0-9_-]*[A-Za-z0-9_])?(\\.[A-Za-z0-9_]([A-Za-z0-9_-]*[A-Za-z0-9_])?)*\\.?(:[0-9]{1,5})?$").matches(a)
}

/** Keep the screen clear of the status and navigation bars (Android 15+ draws apps edge to edge). */
fun View.safeArea() {
    if (android.os.Build.VERSION.SDK_INT >= 30) {
        setOnApplyWindowInsetsListener { v, i ->
            val b = i.getInsets(android.view.WindowInsets.Type.systemBars() or android.view.WindowInsets.Type.ime())
            v.setPadding(b.left, b.top, b.right, b.bottom)
            i
        }
    } else fitsSystemWindows = true
}

/** Elapsed session time like 01:23:45 (hours grow past 24). */
fun fmtElapsed(sec: Long): String {
    val s = maxOf(0L, sec)
    return String.format(Locale.US, "%02d:%02d:%02d", s / 3600, (s % 3600) / 60, s % 60)
}

/** Pill speed line: down first, then up (like the old status line). */
fun speedLine(rxBps: Long, txBps: Long): String = "↓ " + speed(rxBps.toDouble()) + "   ↑ " + speed(txBps.toDouble())

/** Pill usage line shown under the speed. */
fun usageLine(sessRx: Long, sessTx: Long): String = "Usage  ↓ " + size(sessRx.toDouble()) + "  ↑ " + size(sessTx.toDouble())

/** Battery gate for notification reposts (pure, unit-tested): never repost while the screen
 *  is off, and never repost identical content. The chronometer keeps time by itself, so an
 *  unchanged card needs no work at all. */
object NotifGate {
    fun shouldPost(screenInteractive: Boolean, contentChanged: Boolean): Boolean =
        screenInteractive && contentChanged
    /** Fully disconnected = no notification at all. Connecting / connected /
     *  kill-switch blocked keep theirs; OFF must never (re)post one — a late
     *  speed repost after disconnect left a standing notification behind. */
    fun shouldShow(state: Int): Boolean = state != Core.OFF
}

/** Notification / switch title with the server flag in front, globe when unknown. */
fun flagTitle(code: String?, title: String): String = Geo.flag(code) + "  " + title

/** NekoBox-style notification speed line, e.g. "Proxy:  12 KB/s↑  1.5 MB/s↓". */
fun notifSpeedLine(label: String, up: String, down: String): String = "$label:  $up↑  $down↓"

/** Professional glass update popup: logo, new version, highlights, Update now / Later / Skip. */
private fun core_dismissLater(d: android.app.Dialog) { Core.main.postDelayed({ try { d.dismiss() } catch (e: Exception) { } }, 1500) }

fun android.app.Activity.updatePopup(info: Update.Info, onLater: () -> Unit, onSkip: () -> Unit) {
    val d = android.app.Dialog(this)
    d.requestWindowFeature(android.view.Window.FEATURE_NO_TITLE)
    val root = LinearLayout(this)
    root.orientation = LinearLayout.VERTICAL
    root.gravity = Gravity.CENTER_HORIZONTAL
    root.background = glass(C.card, dp(26).toFloat(), C.line, 1)
    root.setPadding(dp(24), dp(24), dp(24), dp(18))
    val logo = android.widget.ImageView(this)
    logo.setImageResource(R.drawable.logo)
    root.addView(logo, lp(dp(72), dp(72)))
    root.addView(label("🎉 New update available", 19f, C.text, true).also { it.gravity = Gravity.CENTER; it.setPadding(0, dp(14), 0, 0) })
    root.addView(label("ReX VPN v" + info.latest + "  ·  you have v" + info.current, 13f, C.muted).also { it.gravity = Gravity.CENTER; it.setPadding(0, dp(5), 0, 0) })
    val hl = Update.highlights(info.notes)
    if (hl.isNotEmpty()) root.addView(label(hl, 13f, C.text).also { it.setPadding(0, dp(14), 0, 0); it.setLineSpacing(0f, 1.25f) })
    val upd = button("⬇  Update now", true)
    root.addView(upd, lp(MATCH, WRAP).also { it.topMargin = dp(20) })
    val row = LinearLayout(this); row.gravity = Gravity.CENTER
    // Update inside the app: download (through the VPN when it is on), install; the APK stays in the Download folder
    var cancelled = false
    val bar = android.widget.ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal)
    bar.max = 100; bar.progressTintList = android.content.res.ColorStateList.valueOf(C.accent); bar.visibility = View.GONE
    val status = label("", 12f, C.muted).also { it.gravity = Gravity.CENTER; it.visibility = View.GONE; it.setPadding(0, dp(6), 0, 0) }
    upd.setOnClickListener {
        if (info.apk.isEmpty()) { d.dismiss(); try { startActivity(android.content.Intent(android.content.Intent.ACTION_VIEW, android.net.Uri.parse(info.url))) } catch (e: Exception) { }; return@setOnClickListener }
        if (!Installer.allowed(this)) return@setOnClickListener
        upd.visibility = View.GONE; row.visibility = View.GONE
        bar.visibility = View.VISIBLE; status.visibility = View.VISIBLE; status.setTextColor(C.muted); status.text = "Downloading…"
        d.setCancelable(false)
        Installer.run(this, info.apk, info.sha, { cancelled },
            note = { t -> status.setTextColor(C.muted); status.text = t },
            progress = { pct, got ->
                bar.isIndeterminate = pct < 0; if (pct >= 0) bar.progress = pct
                status.text = (if (pct >= 0) "Downloading…  $pct%" else "Downloading…") + "  ·  " + String.format(Locale.US, "%.1f MB", got / 1048576.0)
            },
            done = { err ->
                if (err == null) { status.text = "Saved in Download · installing…"; d.setCancelable(true); core_dismissLater(d) }
                else if (err.isNotEmpty()) { status.text = err; status.setTextColor(C.red); upd.visibility = View.VISIBLE; row.visibility = View.VISIBLE; bar.visibility = View.GONE; d.setCancelable(true) }
            })
    }
    d.setOnDismissListener { cancelled = true }
    root.addView(bar, lp(MATCH, WRAP).also { it.topMargin = dp(18) })
    root.addView(status, lp(MATCH, WRAP))
    val later = label("Later", 14f, C.accent, true); later.setPadding(dp(18), dp(12), dp(18), dp(6))
    later.setOnClickListener { d.dismiss(); onLater() }
    val skip = label("Skip this version", 14f, C.muted); skip.setPadding(dp(18), dp(12), dp(18), dp(6))
    skip.setOnClickListener { d.dismiss(); onSkip() }
    row.addView(later); row.addView(skip)
    root.addView(row)
    d.setContentView(root)
    d.window?.let { w ->
        w.setBackgroundDrawable(android.graphics.drawable.ColorDrawable(android.graphics.Color.TRANSPARENT))
        w.setLayout((resources.displayMetrics.widthPixels * 0.88).toInt(), WRAP)
    }
    d.show()
    root.alpha = 0f; root.scaleX = 0.92f; root.scaleY = 0.92f
    root.animate().alpha(1f).scaleX(1f).scaleY(1f).setDuration(260)
        .setInterpolator(android.view.animation.DecelerateInterpolator()).start()
}

/**
 * Bottom capsule geometry (dp), Ali's screenshot design: HOME segment, big
 * glowing power button, centre status/timer + outlined speed pill + config
 * chip, LOGS segment with a dot badge. Shared by MainActivity and
 * unit-tested so everything fits inside the capsule — nothing clipped —
 * at small, typical and large widths.
 */
object CapsuleGeo {
    const val HEIGHT = 100       // compact capsule, like Ali's reference
    const val EDGE = 6           // capsule side margin
    const val BOTTOM = 12        // capsule bottom margin
    /** Logs overlay bottom margin: flush with the capsule top edge
     *  (HEIGHT + BOTTOM). Any larger leaves a gap strip where the config
     *  list underneath peeks through — the glitch line Ali saw. */
    const val OVERLAY_BOTTOM = HEIGHT + BOTTOM
    const val BUTTON = 68        // big round power button, easy to press - BLEU NEON PHOTO 2
    const val RING = 76          // single glowing ring frame around the button
    const val ICON = 32          // icon box; capsule glyph scale makes it ~26dp
    const val GAP = 4            // button right beside the centre text group
    // HOME/LOGS moved 7% of the capsule width inward from each border,
    // symmetric, so there is a clearly visible gap from the border.
    // At 412dp screen: capsule 400dp, inset 28dp. Segment width is
    // derived from the inset; icon/ring/stack scale down on small
    // screens so nothing overlaps.
    const val SEG_INSET = 28     // 7% of a 400dp capsule (412dp screen)
    /** HOME/LOGS inset from capsule border: 7% of capsule width. */
    fun segInset(screenDp: Int): Int =
        kotlin.math.round(capsuleWidth(screenDp) * 0.07).toInt()
    /** Icon box; a touch smaller on small screens so the inset HOME/LOGS
     *  never reach the power button. */
    fun iconSize(screenDp: Int): Int = when {
        screenDp <= 340 -> 28
        screenDp <= 380 -> 30
        else -> ICON
    }
    /** HOME/LOGS touch segment width: inset + icon + a little room, so
     *  the icon is never clipped by its own segment. */
    fun segWidth(screenDp: Int): Int = segInset(screenDp) + iconSize(screenDp) + 4
    /** Ring size; a touch smaller on small screens so the centred pill
     *  column, button and inset HOME icon never overlap. */
    fun ringSize(screenDp: Int): Int = when {
        screenDp <= 340 -> 46
        screenDp <= 380 -> 52
        else -> RING
    }
    fun buttonSize(screenDp: Int): Int = when {
        screenDp <= 340 -> 40
        screenDp <= 380 -> 46
        else -> BUTTON
    }
    /** Capsule width: screen minus the two small side margins. */
    fun capsuleWidth(screenDp: Int): Double = (screenDp - 2 * EDGE).toDouble()
    /** Centre area width between the HOME/LOGS segments. */
    fun centerWidth(screenDp: Int): Double =
        capsuleWidth(screenDp) - 2 * segWidth(screenDp)
    /** Pill column (status / speed pill / config chip), centred exactly
     *  on the capsule centre so the text is never shifted to a side. */
    fun stackWidth(screenDp: Int): Double =
        minOf(116.0, maxOf(88.0, screenDp * 0.28))
    /** Free width between the pill column and the game button: the config chip may grow into it. */
    fun chipExtra(screenDp: Int): Double = (capsuleWidth(screenDp) - segWidth(screenDp) - 2 - gameSize(screenDp) - 6 -
        stackLeft(screenDp) - stackWidth(screenDp)).coerceAtLeast(0.0)
    fun gameSize(screenDp: Int): Int = if (screenDp <= 340) 34 else 40
    /** Widest protocol badge that leaves room for the dot and "1234 ms" beside it. */
    fun badgeMax(screenDp: Int): Int = (stackWidth(screenDp) + chipExtra(screenDp) - 76).toInt().coerceAtLeast(34)
    /** Pill column left edge inside the capsule: centred, offset ~0. */
    fun stackLeft(screenDp: Int): Double =
        (capsuleWidth(screenDp) - stackWidth(screenDp)) / 2.0
    /** Pill column centre as a fraction of screen width: exactly 0.5. */
    fun stackCenterFrac(screenDp: Int): Double =
        (EDGE + stackLeft(screenDp) + stackWidth(screenDp) / 2.0) / screenDp
    /** Power ring left edge inside the capsule, just left of the pills. */
    fun ringLeft(screenDp: Int): Double =
        stackLeft(screenDp) - GAP - ringSize(screenDp)
    /** Power button centre as a fraction of screen width. */
    fun buttonCenterFrac(screenDp: Int): Double =
        (EDGE + ringLeft(screenDp) + ringSize(screenDp) / 2.0) / screenDp
    /** HOME icon centre distance from the screen edge (typical width). */
    fun homeIconCenterFromEdge(): Double = EDGE + SEG_INSET + ICON / 2.0
    /** Right edge of the HOME icon box inside the capsule. */
    fun homeIconRight(screenDp: Int): Double =
        (segInset(screenDp) + iconSize(screenDp)).toDouble()
    /** Left edge of the power button inside the capsule. */
    fun buttonLeft(screenDp: Int): Double =
        ringLeft(screenDp) + (ringSize(screenDp) - buttonSize(screenDp)) / 2.0
}

/** Config-row protocol label + colour (NekoBox-style inner row, our card):
 *  e.g. "VLESS TCP TLS", "SSH WS TLS", "HYSTERIA2". Pure, unit-tested. */
object RowStyle {
    fun protoLabel(n: Node?): String {
        n ?: return ""
        if (n.locked || n.type == "locked") return "LOCKED"
        return when (n.type) {
            "vless", "vmess", "trojan", "ss" -> {
                val t = mapOf("vless" to "VLESS", "vmess" to "VMESS", "trojan" to "TROJAN", "ss" to "SHADOWSOCKS")[n.type]
                val net = when (n.net.lowercase()) {
                    "tcp", "raw", "" -> "TCP"; "ws" -> "WS"; "grpc" -> "GRPC"
                    "xhttp" -> "XHTTP"; "httpupgrade" -> "HTTP-UP"; "kcp" -> "KCP"
                    else -> n.net.uppercase()
                }
                val sec = when {
                    n.sec == "tls" -> " TLS"
                    n.sec == "reality" -> " REALITY"
                    n.type == "vless" && n.venc.isNotEmpty() && n.venc != "none" -> " ENCRYPTION"
                    else -> ""
                }
                "$t $net$sec"
            }
            "hy2" -> "HYSTERIA2" + if (n.hop.isNotEmpty()) " HOP" else ""
            "wg" -> "WIREGUARD"
            "ovpn" -> "OPENVPN " + n.net.uppercase().ifEmpty { "UDP" }
            "udp" -> "UDP CUSTOM"
            "v2dns" -> "V2RAY DNS"
            "ssh" -> (Node.SSH_MODES[n.sshMode] ?: "SSH").uppercase()
            "socks" -> "SOCKS5" + if (n.sec == "tls") " TLS" else ""
            "http" -> "HTTP PROXY" + if (n.sec == "tls") " TLS" else ""
            in Node.DNS -> "SSH " + (Node.DNS[n.type] ?: "").uppercase()
            else -> n.type.uppercase()
        }
    }

    /** Compact row metrics (Ali: bottom line = protocol chip, then apne apne
     *  colour ke small boxes [ms] [usage] [plain rectangular flag]; icons right). */
    const val ICON_DP = 27
    const val NAME_SP = 14f
    const val HOST_SP = 11.5f
    const val PROTO_SP = 9.5f
    const val PING_SP = 9.5f
    const val USAGE_SP = 9.5f
    const val FLAG_SP = 13f
    const val CHIP_RADIUS_DP = 6
    const val CHIP_GAP_DP = 4

    /** Bottom-line box order, left to right, before the action icons. */
    val BOTTOM_BOXES = listOf("proto", "ping", "usage", "flag")

    /** Top lines (Ali): remarks/name, then address:port. user:pass is
     *  NEVER shown in the config list — sharing a screenshot of the
     *  design must not leak the password. */
    val TOP_LINES = listOf("name", "host")

    /** Ping box text: measured ms, measuring, error, timeout, or not measured yet. */
    fun pingLabel(ping: Int, why: String?): String = when {
        ping == -2 -> "… ms"
        ping > 0 -> "$ping ms"
        why != null -> why
        ping == 0 -> "timeout"
        else -> "– ms"
    }

    /** Usage box text: one compact total, e.g. "100 GB". A pre-split lifetime
     *  total (no up/down split yet) is shown as-is, never invented. */
    fun usageLabel(up: Long, down: Long, total: Long): String =
        Store.size(if (up == 0L && down == 0L && total > 0) total else up + down)

    /** Server address:port, same style for every protocol. Locked configs
     *  reveal nothing. DNS tunnels fall back to the tunnel domain. */
    fun addrLine(n: Node?): String {
        if (n == null || n.locked || n.type == "locked") return ""
        val host = n.addr.trim().ifEmpty { n.ns.trim() }
        if (host.isEmpty()) return ""
        val h = if (host.contains(':') && !host.startsWith("[")) "[$host]" else host
        return if (n.port in 1..65535) "$h:${n.port}" else h
    }

    /** One steady colour per protocol family (theme-aware via C). */
    fun protoColor(n: Node?): Int = when (n?.type) {
        "vless" -> C.accent
        "vmess" -> C.coral
        "trojan" -> C.amber
        "ss" -> C.green
        "hy2" -> C.gold
        "wg" -> C.green
        "ssh", "dnstt", "vay", "slip" -> C.accent
        "locked" -> C.amber
        else -> if (n?.locked == true) C.amber else C.muted
    }
}

/** Manual config editor field order (Ali): where a protocol has a
 *  user:pass, that field sits directly under Remarks. Pure, unit-tested. */
object EditorStyle {
    fun credUnderRemarks(type: String): Boolean =
        type in setOf("ssh", "socks", "http", "hy2", "udp", "dnstt", "vay", "slip")
}

/** Settings toggle behaviour (pure, unit-tested): a toggle flips in place and
 *  only its own switch is repainted. Only toggles that show/hide dependent
 *  rows redraw the list (without entrance animation, keeping scroll). */
object ToggleUi {
    fun next(current: Boolean): Boolean = !current
    fun needsRedraw(key: String): Boolean = key in setOf("frag", "share", "autore", "sub_auto")
}

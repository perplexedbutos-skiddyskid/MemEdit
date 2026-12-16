package dev.ixxx.memedit

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.content.res.ColorStateList
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.Path
import android.graphics.PixelFormat
import android.graphics.RectF
import android.graphics.Typeface
import android.graphics.drawable.ColorDrawable
import android.graphics.drawable.Drawable
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.RippleDrawable
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.text.Editable
import android.text.SpannableStringBuilder
import android.text.Spanned
import android.text.TextUtils
import android.text.TextWatcher
import android.text.style.ForegroundColorSpan
import android.view.Gravity
import android.view.MotionEvent
import android.view.View
import android.view.WindowInsets
import android.view.WindowManager
import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputMethodManager
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import java.util.concurrent.Executors
import kotlin.math.abs

/** One entry of the value-type picker. [key] is the token the native scanner understands. */
private class ScanType(val key: String, val label: String, val range: String, val hint: String, val color: Int, val code: String)

private const val HINT_NUMBER = "number to search"
private const val HINT_TEXT = "text to search"
private const val HINT_HEX = "hex bytes, ?? = any byte, e.g. 48 65 ?? 6C"
private const val HINT_INSN = "instruction bytes in memory order, hex"

private val scanTypes = listOf(
    ScanType("auto", "Auto", "every number type that fits the value (slow)", HINT_NUMBER, 0xFFCFD8DC.toInt(), "any"),
    ScanType("i32", "Dword", "-2,147,483,648 to 4,294,967,295", HINT_NUMBER, 0xFF4FC3F7.toInt(), "i32"),
    ScanType("f32", "Float", "32-bit float", HINT_NUMBER, 0xFFFF8A65.toInt(), "f32"),
    ScanType("f64", "Double", "64-bit float", HINT_NUMBER, 0xFFFFD54F.toInt(), "f64"),
    ScanType("i16", "Word", "-32,768 to 65,535", HINT_NUMBER, 0xFF81C784.toInt(), "i16"),
    ScanType("i8", "Byte", "-128 to 255", HINT_NUMBER, 0xFFF48FB1.toInt(), "i8"),
    ScanType("i64", "Qword", "64-bit integer", HINT_NUMBER, 0xFF82A8FF.toInt(), "i64"),
    ScanType("xor", "Xor", "two adjacent dwords, value = first xor second", HINT_NUMBER, 0xFFB39DDB.toInt(), "xor"),
    ScanType("utf8", "Text UTF-8", "text as UTF-8 bytes", HINT_TEXT, 0xFFFFB74D.toInt(), "u8"),
    ScanType("utf16", "Text UTF-16LE", "text as UTF-16LE bytes", HINT_TEXT, 0xFFDCE775.toInt(), "u16"),
    ScanType("hex", "HEX", "raw bytes, ?? matches any byte", HINT_HEX, 0xFFE0E0E0.toInt(), "hex"),
    ScanType("textall", "Text UTF-8 + UTF-16LE", "the text in both encodings in one scan", HINT_TEXT, 0xFFBCAAA4.toInt(), "txt"),
    ScanType("arm32", "ARM (x32)", "4-byte instruction encoding, hex", HINT_INSN, 0xFF4DD0E1.toInt(), "a32"),
    ScanType("thumb", "Thumb", "2 or 4-byte instruction encoding, hex", HINT_INSN, 0xFF26A69A.toInt(), "thm"),
    ScanType("arm64", "ARM (x64)", "4-byte instruction encoding, hex", HINT_INSN, 0xFF80DEEA.toInt(), "a64"),
)

// ---- palette: flat OLED, one white focus accent, emerald only for "attached" and "frozen" ----
private val COLOR_BACKDROP = 0xE008090B.toInt()   // #08090B at 88%
private val COLOR_VOID = 0xFF08090B.toInt()
private val COLOR_SURFACE = 0xFF0D0F12.toInt()    // matte obsidian: bars and sheets
private val COLOR_HAIR = 0xFF1C1F26.toInt()       // 1px dividers
private val COLOR_TEXT = 0xFFF4F4F5.toInt()
private val COLOR_MUTED = 0xFF71717A.toInt()
private val COLOR_ACCENT = 0xFFFFFFFF.toInt()
private val COLOR_LIVE = 0xFF10B981.toInt()

private const val HAIRLINE_PX = 1
private const val MATCH = -1  // ViewGroup.LayoutParams.MATCH_PARENT
private const val WRAP = -2   // ViewGroup.LayoutParams.WRAP_CONTENT

// table column weights; header and rows share them so the columns line up
private const val COL_ADDR = 1.5f
private const val COL_VALUE = 1.3f
private const val COL_TYPE = 0.6f
private const val LOCK_COL_DP = 44

private fun blend(a: Int, b: Int, t: Float): Int {
    fun ch(shift: Int) = ((((a shr shift) and 0xFF) * (1f - t)) + (((b shr shift) and 0xFF) * t)).toInt()
    return (0xFF shl 24) or (ch(16) shl 16) or (ch(8) shl 8) or ch(0)
}

/** Type colours stay recognisable but sit 70% of the way to zinc, so the table reads as one monochrome surface. */
private fun muteColor(c: Int) = blend(0xFFA1A1AA.toInt(), c, 0.30f)

private fun kindColor(key: String) = scanTypes.firstOrNull { it.key == key }?.color ?: COLOR_MUTED
private fun kindTone(key: String) = muteColor(kindColor(key))
private fun kindCode(key: String) = scanTypes.firstOrNull { it.key == key }?.code ?: key

private val sequenceKeys = setOf("utf8", "utf16", "hex", "arm32", "thumb", "arm64", "textall")
private val numericKinds = setOf("i8", "i16", "i32", "i64", "f32", "f64")
private val hexBytePattern = Regex("([0-9A-Fa-f]{2}|\\?\\?)+")
private const val MAX_SEQUENCE_BYTES = 256

/** Scanner mode tokens (same order as the old [modes] list), with the short label shown in the toggle and the menu text. */
private val modeKeys = listOf("eq", "changed", "unchanged", "inc", "dec", "incby", "decby")
private val modeTokens = listOf("==", "chg", "same", "inc", "dec", "+by", "-by")
private val modeNames = listOf(
    "equals the value (or lo~hi range)", "changed", "unchanged", "increased", "decreased",
    "increased by the value", "decreased by the value",
)

/** Memory range classes the scanner understands (RANGES command). The scanner's default is [defaultRanges]. */
private class RangeClass(val tok: String, val label: String, val hint: String)

private val rangeClasses = listOf(
    RangeClass("Ch", "C++ heap", "[heap]"),
    RangeClass("Ca", "C++ alloc", "malloc arenas (scudo, jemalloc)"),
    RangeClass("Cd", "C++ data", "writable data of .so files"),
    RangeClass("Cb", "C++ bss", ".bss"),
    RangeClass("Jh", "Java heap", "ART heap spaces"),
    RangeClass("J", "Java", "other dalvik / ART mappings"),
    RangeClass("A", "Anonymous", "unnamed private memory"),
    RangeClass("As", "Ashmem", "/dev/ashmem"),
    RangeClass("S", "Stack", "[stack]"),
    RangeClass("V", "Video / device", "/dev and dmabuf"),
    RangeClass("Xa", "Code app", "executable, /data and /mnt (ARM and HEX search)"),
    RangeClass("Xs", "Code system", "executable, /system /apex /vendor"),
    RangeClass("O", "Other", "other writable private mappings"),
    RangeClass("Sy", "System data", "writable data of the system image"),
)
private val defaultRanges = setOf("Ch", "Ca", "Cd", "Cb", "Jh", "J", "A", "S", "O")

private fun formatBytes(b: Long): String = when {
    b >= (1L shl 30) -> "%.1f GB".format(b / 1073741824.0)
    b >= (1L shl 20) -> "%.1f MB".format(b / 1048576.0)
    else -> "${b / 1024} KB"
}

private fun toHex(b: ByteArray) = b.joinToString("") { "%02X".format(it.toInt() and 0xFF) }

private fun textHex(raw: String, cs: java.nio.charset.Charset): String? {
    val b = raw.toByteArray(cs)
    return if (b.isEmpty() || b.size > MAX_SEQUENCE_BYTES) null else toHex(b)
}

/** Scanner argument for [key] built from what the person typed, or null when it does not fit that type. */
private fun encodeArg(key: String, raw: String, allowWildcards: Boolean): String? = when (key) {
    "utf8" -> textHex(raw, Charsets.UTF_8)
    "utf16" -> textHex(raw, Charsets.UTF_16LE)
    "hex", "arm32", "thumb", "arm64" -> {
        val s = raw.filter { !it.isWhitespace() && it != ',' }
        if (s.isEmpty() || !hexBytePattern.matches(s) || (!allowWildcards && '?' in s)) null else s.uppercase()
    }
    else -> raw.trim().let { if (it.isEmpty() || it.any { c -> c.isWhitespace() }) null else it }
}

private fun scanCommand(key: String, raw: String): String? {
    if (key == "textall") {
        val u8 = textHex(raw, Charsets.UTF_8) ?: return null
        val u16 = textHex(raw, Charsets.UTF_16LE) ?: return null
        return "SCAN textall $u8 $u16"
    }
    return encodeArg(key, raw, allowWildcards = key == "hex")?.let { "SCAN $key $it" }
}

private fun inputProblem(key: String) = when (key) {
    "utf8", "utf16", "textall" -> "Enter text (up to $MAX_SEQUENCE_BYTES bytes encoded)"
    "hex" -> "Enter hex bytes, e.g. 48 65 ?? 6C"
    "arm32", "arm64" -> "Enter exactly 4 bytes in hex"
    "thumb" -> "Enter 2 or 4 bytes in hex"
    else -> "Enter a value (no spaces)"
}

/** Placeholder short enough to fit the inline input without clipping; the long description lives in the type menu. */
private fun shortHint(key: String) = when (key) {
    "utf8", "utf16", "textall" -> "Enter text..."
    "hex" -> "Hex, ?? = any"
    "arm32", "thumb", "arm64" -> "Insn bytes, hex"
    else -> "Enter value..."
}

private fun groupOf(key: String) = when (key) {
    "utf8", "utf16", "hex", "textall" -> "Text and bytes"
    "arm32", "thumb", "arm64" -> "Instructions"
    else -> "Numbers"
}

/** One row of the current result page, as reported by the scanner's LIST command. */
private class Hit(val addr: String, val kind: String, val frozen: Boolean, val value: String)

/** One entry of the saved list: an address and how to read it. Number types only. */
private class SavedEntry(val addr: String, val kind: String)

/** One row of the scanner's PROCS reply. [label] is the app name when the package manager can resolve it. */
private class ProcInfo(val pid: Int, val uid: Int, val rssKb: Long, val name: String, val label: String?) {
    /** Regular apps run as appId 10000..19999 (plus userId * 100000 on secondary users); isolated and system uids are not apps. */
    val isApp: Boolean get() = uid % 100000 in 10000..19999
}

// ---- vector icons drawn on a 24-unit grid, so there are no drawable resources to ship ----
private enum class Ico { MINIMIZE, CLOSE, CHEVRON_DOWN, CHEVRON_LEFT, CHEVRON_RIGHT, LOCK, UNLOCK, UNLOCK_ALL, FUNNEL, PENCIL, FUZZY, MORE }

private class IconView(context: Context, private val ico: Ico, tint: Int, private val strokeDp: Float = 1.5f) : View(context) {
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        strokeCap = Paint.Cap.ROUND
        strokeJoin = Paint.Join.ROUND
        color = tint
    }
    private val path = Path()
    private val rect = RectF()

    override fun onDraw(canvas: Canvas) {
        val side = minOf(width, height).toFloat()
        if (side <= 0f) return
        val u = side / 24f
        paint.style = Paint.Style.STROKE
        paint.strokeWidth = strokeDp * resources.displayMetrics.density / u
        canvas.save()
        canvas.translate((width - side) / 2f, (height - side) / 2f)
        canvas.scale(u, u)
        path.reset()
        when (ico) {
            Ico.MINIMIZE -> { path.moveTo(6f, 18f); path.lineTo(18f, 18f) }
            Ico.CLOSE -> { path.moveTo(6f, 6f); path.lineTo(18f, 18f); path.moveTo(18f, 6f); path.lineTo(6f, 18f) }
            Ico.CHEVRON_DOWN -> { path.moveTo(6f, 9f); path.lineTo(12f, 15f); path.lineTo(18f, 9f) }
            Ico.CHEVRON_LEFT -> { path.moveTo(15f, 6f); path.lineTo(9f, 12f); path.lineTo(15f, 18f) }
            Ico.CHEVRON_RIGHT -> { path.moveTo(9f, 6f); path.lineTo(15f, 12f); path.lineTo(9f, 18f) }
            Ico.LOCK, Ico.UNLOCK_ALL -> {
                rect.set(6f, 11f, 18f, 20f)
                path.addRoundRect(rect, 1.5f, 1.5f, Path.Direction.CW)
                path.moveTo(8.5f, 11f)
                path.lineTo(8.5f, 8f)
                rect.set(8.5f, 4.5f, 15.5f, 11.5f)
                path.arcTo(rect, 180f, 180f)
                path.lineTo(15.5f, 11f)
                if (ico == Ico.UNLOCK_ALL) { path.moveTo(4f, 4f); path.lineTo(20f, 20f) }
            }
            Ico.UNLOCK -> {
                rect.set(6f, 11f, 18f, 20f)
                path.addRoundRect(rect, 1.5f, 1.5f, Path.Direction.CW)
                path.moveTo(8.5f, 11f)
                path.lineTo(8.5f, 8f)
                rect.set(8.5f, 4.5f, 15.5f, 11.5f)
                path.arcTo(rect, 180f, 180f)
            }
            Ico.FUNNEL -> {
                path.moveTo(4f, 5f); path.lineTo(20f, 5f); path.lineTo(14f, 12.5f)
                path.lineTo(14f, 19f); path.lineTo(10f, 17f); path.lineTo(10f, 12.5f); path.close()
            }
            Ico.PENCIL -> {
                path.moveTo(5f, 19f); path.lineTo(6f, 15f); path.lineTo(15f, 6f)
                path.lineTo(18f, 9f); path.lineTo(9f, 18f); path.close()
                path.moveTo(13f, 8f); path.lineTo(16f, 11f)
                path.moveTo(12f, 21f); path.lineTo(19f, 21f)
            }
            Ico.FUZZY -> {
                for (y in floatArrayOf(9f, 15f)) {
                    path.moveTo(4f, y)
                    path.rQuadTo(2f, -3f, 4f, 0f)
                    path.rQuadTo(2f, 3f, 4f, 0f)
                    path.rQuadTo(2f, -3f, 4f, 0f)
                    path.rQuadTo(2f, 3f, 4f, 0f)
                }
            }
            Ico.MORE -> Unit
        }
        canvas.drawPath(path, paint)
        if (ico == Ico.MORE) {
            paint.style = Paint.Style.FILL
            for (x in floatArrayOf(5f, 12f, 19f)) canvas.drawCircle(x, 12f, 1.7f, paint)
        }
        canvas.restore()
    }
}

/** ScrollView that never grows past [maxH]; popups use it so long menus scroll instead of leaving the screen. */
private class MaxHeightScroll(context: Context, private val maxH: Int) : ScrollView(context) {
    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
        super.onMeasure(widthMeasureSpec, MeasureSpec.makeMeasureSpec(maxH, MeasureSpec.AT_MOST))
    }
}

class OverlayService : Service() {
    private lateinit var wm: WindowManager
    private lateinit var lp: WindowManager.LayoutParams
    private lateinit var scanner: RootScanner
    private var panel: View? = null
    private val ui = Handler(Looper.getMainLooper())
    private val worker = Executors.newSingleThreadExecutor()

    private lateinit var fMono: Typeface
    private lateinit var fMonoMed: Typeface
    private lateinit var fSans: Typeface
    private lateinit var fSansMed: Typeface

    private lateinit var full: LinearLayout
    private lateinit var mini: FrameLayout
    private lateinit var popupLayer: FrameLayout
    private lateinit var chip: LinearLayout
    private lateinit var pkgRow: LinearLayout
    private lateinit var etPkg: EditText
    private lateinit var dotTarget: View
    private lateinit var dotMini: View
    private lateinit var ivTargetIcon: ImageView
    private lateinit var tvTarget: TextView
    private lateinit var etValue: EditText
    private lateinit var tvType: TextView
    private lateinit var tvMode: TextView
    private lateinit var tvPage: TextView
    private lateinit var tvRegion: TextView
    private lateinit var tvStatus: TextView
    private lateinit var statusBar: LinearLayout
    private lateinit var tvEmpty: TextView
    private lateinit var results: LinearLayout
    private lateinit var editWrap: LinearLayout
    private lateinit var etSet: EditText
    private lateinit var btnFreeze: TextView
    private lateinit var btnSave: TextView
    private lateinit var progressFill: View

    private var typeIdx = scanTypes.indexOfFirst { it.key == "i32" }
    private var modeIdx = 0
    private var scannedType: String? = null
    private var hitCount = 0
    private var pageOffset = 0
    private val pageSize = 40

    private var pageHits: List<Hit> = emptyList()
    private var selected: Hit? = null
    private var editBatch = false
    private var minimized = false
    private var miniX = 0
    private var miniY = 0
    private var lastPkg = ""
    private var currentPid: String? = null

    // process picker
    private var pickerOpen = false
    private var procs: List<ProcInfo> = emptyList()
    private var procQuery = ""
    private var procAppsOnly = true
    private var pickListView: LinearLayout? = null
    private var pickNote: TextView? = null
    private val iconCache = HashMap<String, Drawable?>()

    // fuzzy search: the scanner holds a snapshot and reports only a candidate count until the list fits in memory
    private var fuzzy = false
    private val saved = ArrayList<SavedEntry>()
    private var savedMode = false
    private var selectedRanges: Set<String> = defaultRanges
    private var rangeInfo: Map<String, String> = emptyMap()

    private val hideStatus = Runnable { if (::statusBar.isInitialized) statusBar.visibility = View.GONE }

    // Live values: the rows on screen are re-read from the target on a timer, so changes made by the game show up
    // without pressing anything. One poll is in flight at a time; it is dropped if the page changed meanwhile.
    private val livePollMs = 500L
    private val livePoll = Runnable { liveTick() }
    private var pollInFlight = false
    private var pollPaused = false   // set when the scanner lost the target; cleared by the next user-driven refresh
    private var busyScans = 0        // scans / filters running on the worker; no polling meanwhile

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        startAsForeground()
        wm = getSystemService(Context.WINDOW_SERVICE) as WindowManager
        scanner = RootScanner(applicationInfo.nativeLibraryDir + "/libscanner.so")
        loadFonts()
        miniX = dp(8)
        miniY = dp(120)
        buildPanel()
        ui.postDelayed(livePoll, livePollMs)
        worker.execute {
            val r = scanner.start()
            ui.post { status(if (r == "OK pong uid=0") "Root scanner ready" else "Scanner: $r") }
        }
    }

    override fun onDestroy() {
        ui.removeCallbacksAndMessages(null)
        panel?.let { runCatching { wm.removeView(it) } }
        panel = null
        scanner.stop()
        worker.shutdownNow()
        super.onDestroy()
    }

    private fun startAsForeground() {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel("memedit", "MemEdit overlay", NotificationManager.IMPORTANCE_LOW))
        val n = Notification.Builder(this, "memedit")
            .setSmallIcon(android.R.drawable.ic_menu_edit)
            .setContentTitle("MemEdit overlay running")
            .build()
        if (Build.VERSION.SDK_INT >= 34) startForeground(1, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        else startForeground(1, n)
    }

    private fun dp(v: Int) = (v * resources.displayMetrics.density).toInt()

    // ---- fonts: drop JetBrains Mono / Inter into res/font to use them, otherwise the system faces are used ----
    private fun font(resName: String, fallback: Typeface): Typeface {
        val id = resources.getIdentifier(resName, "font", packageName)
        if (id == 0) return fallback
        return runCatching { resources.getFont(id) }.getOrDefault(fallback)
    }

    private fun loadFonts() {
        fMono = font("jetbrains_mono_regular", Typeface.MONOSPACE)
        fMonoMed = font("jetbrains_mono_medium", Typeface.create(Typeface.MONOSPACE, Typeface.BOLD))
        fSans = font("inter_regular", Typeface.SANS_SERIF)
        fSansMed = font("inter_medium", Typeface.create("sans-serif-medium", Typeface.NORMAL))
    }

    // ---- focus handling: the overlay is not focusable (game keeps input) until a text field is touched ----
    private fun acquireFocus() {
        if ((lp.flags and WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE) != 0) {
            lp.flags = lp.flags and WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE.inv()
            wm.updateViewLayout(panel, lp)
        }
    }

    private fun releaseFocus() {
        val p = panel ?: return
        (getSystemService(Context.INPUT_METHOD_SERVICE) as InputMethodManager).hideSoftInputFromWindow(p.windowToken, 0)
        if ((lp.flags and WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE) == 0) {
            lp.flags = lp.flags or WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE
            wm.updateViewLayout(p, lp)
        }
    }

    /** Focuses [et] and raises the keyboard; the short delay lets the window become focusable first. */
    private fun focusField(et: EditText) {
        acquireFocus()
        ui.postDelayed({
            if (panel != null) {
                et.requestFocus()
                (getSystemService(Context.INPUT_METHOD_SERVICE) as InputMethodManager).showSoftInput(et, InputMethodManager.SHOW_IMPLICIT)
            }
        }, 80)
    }

    // ---- view helpers ----
    private fun rounded(color: Int, radiusDp: Int) = GradientDrawable().apply {
        setColor(color)
        cornerRadius = dp(radiusDp).toFloat()
    }

    private fun outlined(fill: Int, stroke: Int, radiusDp: Int) = rounded(fill, radiusDp).apply { setStroke(HAIRLINE_PX, stroke) }

    private fun flatRipple(fill: Int) =
        RippleDrawable(ColorStateList.valueOf(0x22FFFFFF), ColorDrawable(fill), ColorDrawable(COLOR_ACCENT))

    private fun params(w: Int, h: Int, weight: Float = 0f) = LinearLayout.LayoutParams(w, h, weight)

    private fun hairline() = View(this).apply { setBackgroundColor(COLOR_HAIR) }

    private fun vHair() = hairline()

    /** Interface text: sans. */
    private fun label(s: CharSequence, sizeSp: Float = 12f, color: Int = COLOR_TEXT, medium: Boolean = false) = TextView(this).apply {
        text = s
        textSize = sizeSp
        setTextColor(color)
        typeface = if (medium) fSansMed else fSans
        includeFontPadding = false
    }

    /** Memory data (addresses, values, PIDs, counters): monospace with tabular figures. */
    private fun mono(s: CharSequence, sizeSp: Float = 12f, color: Int = COLOR_TEXT, bold: Boolean = false) = TextView(this).apply {
        text = s
        textSize = sizeSp
        setTextColor(color)
        typeface = if (bold) fMonoMed else fMono
        fontFeatureSettings = "tnum"
        includeFontPadding = false
    }

    /** Flat icon button; the caller sizes it, the glyph sits centred at [glyphDp]. */
    private fun iconBtn(ico: Ico, tint: Int, glyphDp: Int = 18, onClick: (View) -> Unit) = FrameLayout(this).apply {
        background = flatRipple(0)
        isClickable = true
        setOnClickListener { v -> releaseFocus(); onClick(v) }
        addView(IconView(this@OverlayService, ico, tint), FrameLayout.LayoutParams(dp(glyphDp), dp(glyphDp), Gravity.CENTER))
    }

    /** The one solid control: off-white fill, void-black text, 4dp corners. */
    private fun solidBtn(text: String, onClick: () -> Unit) = TextView(this).apply {
        this.text = text
        textSize = 13f
        typeface = fSansMed
        gravity = Gravity.CENTER
        includeFontPadding = false
        setTextColor(COLOR_VOID)
        setPadding(dp(14), 0, dp(14), 0)
        isClickable = true
        background = RippleDrawable(ColorStateList.valueOf(0x33000000), rounded(COLOR_TEXT, 4), rounded(COLOR_TEXT, 4))
        setOnClickListener { releaseFocus(); onClick() }
    }

    /** Secondary text button: transparent, hairline outline, off-white label. */
    private fun flatBtn(text: String, onClick: () -> Unit) = TextView(this).apply {
        this.text = text
        textSize = 12f
        typeface = fSansMed
        gravity = Gravity.CENTER
        includeFontPadding = false
        setTextColor(COLOR_TEXT)
        setPadding(dp(12), 0, dp(12), 0)
        isClickable = true
        background = RippleDrawable(ColorStateList.valueOf(0x22FFFFFF), outlined(0, COLOR_HAIR, 4), rounded(COLOR_TEXT, 4))
        setOnClickListener { releaseFocus(); onClick() }
    }

    /** Borderless inline input. [onGo] runs on the keyboard's Go key. */
    private fun edit(hint: String, sizeSp: Float = 13f, onGo: (() -> Unit)? = null) = EditText(this).apply {
        this.hint = hint
        setHintTextColor(COLOR_MUTED)
        setTextColor(COLOR_TEXT)
        textSize = sizeSp
        typeface = fMono
        fontFeatureSettings = "tnum"
        isSingleLine = true
        includeFontPadding = false
        background = null
        gravity = Gravity.CENTER_VERTICAL or Gravity.START
        setPadding(dp(12), 0, dp(8), 0)
        setOnTouchListener { _, ev ->
            if (ev.action == MotionEvent.ACTION_DOWN) acquireFocus()
            false
        }
        if (onGo != null) {
            imeOptions = EditorInfo.IME_ACTION_GO
            setOnEditorActionListener { _, actionId, _ ->
                if (actionId == EditorInfo.IME_ACTION_GO) { releaseFocus(); onGo(); true } else false
            }
        }
    }

    /** Compact dropdown toggle: the label plus a small chevron. */
    private fun toggle(tv: TextView, onClick: (View) -> Unit) = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER
        minimumWidth = dp(56)
        setPadding(dp(10), 0, dp(10), 0)
        background = flatRipple(0)
        isClickable = true
        setOnClickListener { v -> releaseFocus(); onClick(v) }
        addView(tv)
        addView(IconView(this@OverlayService, Ico.CHEVRON_DOWN, COLOR_MUTED, 1.6f), params(dp(10), dp(10)).apply { leftMargin = dp(4) })
    }

    private fun paintDot(v: View, on: Boolean) {
        v.background = GradientDrawable().apply {
            shape = GradientDrawable.OVAL
            if (on) setColor(COLOR_LIVE) else { setColor(0); setStroke(dp(1), COLOR_MUTED) }
        }
    }

    // ---- target (process) state: the bar shows the attached process; tapping it opens the process picker ----
    private fun setTarget(pkg: String?, pid: String? = null) {
        currentPid = if (pkg == null) null else pid
        if (pkg == null) {
            tvTarget.typeface = fSans
            tvTarget.text = "Select process"
            tvTarget.setTextColor(COLOR_MUTED)
            ivTargetIcon.visibility = View.GONE
        } else {
            tvTarget.typeface = fMono
            val sb = SpannableStringBuilder(pkg)
            sb.setSpan(ForegroundColorSpan(COLOR_TEXT), 0, sb.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
            if (pid != null) {
                val from = sb.length
                sb.append("  ·  pid $pid")
                sb.setSpan(ForegroundColorSpan(COLOR_MUTED), from, sb.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
            }
            tvTarget.text = sb
            val icon = runCatching { packageManager.getApplicationIcon(pkg.substringBefore(':')) }.getOrNull()
            if (icon != null) { ivTargetIcon.setImageDrawable(icon); ivTargetIcon.visibility = View.VISIBLE }
            else ivTargetIcon.visibility = View.GONE
        }
        paintDot(dotTarget, pkg != null)
        paintDot(dotMini, pkg != null)
    }

    /** Manual entry of a package name; the picker keeps it as a fallback row. */
    private fun openTargetEditor() {
        chip.visibility = View.GONE
        pkgRow.visibility = View.VISIBLE
        etPkg.setText(lastPkg)
        etPkg.setSelection(etPkg.text.length)
        focusField(etPkg)
    }

    private fun closeTargetEditor() {
        pkgRow.visibility = View.GONE
        chip.visibility = View.VISIBLE
        releaseFocus()
    }

    private fun attachPackage() {
        val pkg = etPkg.text.toString().trim()
        if (!Regex("[A-Za-z0-9._]+").matches(pkg)) { status("Enter a valid package name"); return }
        status("Looking for $pkg…")
        run("FIND $pkg") { r ->
            val last = r.last()
            if (!last.startsWith("OK")) { status(last); return@run }
            attachPid(pkg, last.split(" ")[1])
        }
    }

    /** Attaches the scanner to [pid] and resets everything that belonged to the previous target. [done] gets the outcome and the scanner's reply line. */
    private fun attachPid(name: String, pid: String, done: (Boolean, String) -> Unit = { _, _ -> }) {
        run("ATTACH $pid") { a ->
            scannedType = null; hitCount = 0; pageOffset = 0; pageHits = emptyList()
            fuzzy = false; savedMode = false; saved.clear()  // addresses belong to the previous process
            hideEditBar()
            updatePager()
            val last = a.last()
            val ok = last.startsWith("OK")
            val target = if (ok) last.removePrefix("OK attached ").trim().ifEmpty { name } else name  // the scanner's own cmdline wins
            if (ok) { lastPkg = target; setTarget(target, pid) } else setTarget(null)
            showEmpty(if (ok) "Attached. Enter a value and press Scan" else "Not attached")
            status(last)
            if (ok) closeTargetEditor()
            done(ok, last)
        }
    }

    // ---- status: a transient strip over the bottom of the table, never a permanent row ----
    private fun status(s: String, sticky: Boolean = s.endsWith("…")) {
        if (!::tvStatus.isInitialized) return
        ui.removeCallbacks(hideStatus)
        if (s.isBlank()) { statusBar.visibility = View.GONE; return }
        tvStatus.text = s
        tvStatus.setTextColor(if (s.contains("ERR")) COLOR_TEXT else COLOR_MUTED)
        statusBar.visibility = View.VISIBLE
        if (!sticky) ui.postDelayed(hideStatus, 4000)
        if (s.contains("(detached)")) setTarget(null)  // the scanner dropped the target because it exited
    }

    private fun showEmpty(msg: String) {
        results.removeAllViews()
        tvEmpty.text = msg
        tvEmpty.visibility = View.VISIBLE
    }

    /** Thin bar under the input strip: [f] in 0..1 fills it, anything else empties it. */
    private fun setProgress(f: Float) {
        if (!::progressFill.isInitialized) return
        val track = progressFill.parent as? View ?: return
        val params = progressFill.layoutParams
        params.width = if (f in 0f..1f) (track.width * f).toInt() else 0
        progressFill.layoutParams = params
    }

    private fun buildProgress(): View {
        progressFill = View(this).apply { setBackgroundColor(COLOR_LIVE) }
        return FrameLayout(this).apply {
            setBackgroundColor(COLOR_HAIR)
            addView(progressFill, FrameLayout.LayoutParams(0, MATCH))
        }
    }

    /** Like [run], but the scanner's progress lines drive the bar and the status text while the command works. */
    private fun runProgress(cmd: String, label: String, done: (List<String>) -> Unit) {
        setProgress(0f)
        busyScans++
        val queued = runCatching {
            worker.execute {
                val r = scanner.command(cmd) { d, t ->
                    ui.post {
                        if (panel != null && t > 0) {
                            val f = (d.toFloat() / t).coerceIn(0f, 1f)
                            setProgress(f)
                            status("$label ${(f * 100).toInt()}%", sticky = true)
                        }
                    }
                }
                ui.post {
                    busyScans = maxOf(0, busyScans - 1)
                    if (panel != null) {
                        setProgress(-1f)
                        done(r)
                    }
                }
            }
        }
        if (queued.isFailure) busyScans = maxOf(0, busyScans - 1)
    }

    /** " · 0.84 s, 8 threads" from the scanner's "I <size> <ms> <threads>" line, or "" when there is none. */
    private fun timingText(r: List<String>): String {
        val p = r.firstOrNull { it.startsWith("I ") }?.split(" ") ?: return ""
        val ms = p.getOrNull(2)?.toLongOrNull() ?: return ""
        val threads = p.getOrNull(3) ?: return ""
        return " · %.2f s, %s threads".format(ms / 1000.0, threads)
    }

    private fun run(cmd: String, done: (List<String>) -> Unit) {
        runCatching { worker.execute { val r = scanner.command(cmd); ui.post { if (panel != null) done(r) } } }
    }

    // ---- type and compare-mode state ----
    private fun selectType(i: Int) {
        typeIdx = i
        val t = scanTypes[i]
        tvType.text = t.code
        tvType.setTextColor(muteColor(t.color))
        etValue.hint = shortHint(t.key)
    }

    private fun updatePager() {
        val end = minOf(pageOffset + pageSize, hitCount)
        tvPage.text = when {
            savedMode -> "${saved.size} saved"
            fuzzy -> "fuzzy $hitCount"
            hitCount == 0 -> "0 / 0"
            else -> "${pageOffset + 1}-$end / $hitCount"
        }
    }

    private fun pageForward() {
        if (!savedMode && !fuzzy && pageOffset + pageSize < hitCount) { pageOffset += pageSize; refresh() }
    }

    private fun fuzzyMessage() =
        "Fuzzy: $hitCount candidates. Change the value in the game, then press Next (chg, same, inc, dec, +by, -by, ==)"

    // ---- scan actions ----
    private fun runScan() {
        val t = scanTypes[typeIdx].key
        val cmd = scanCommand(t, etValue.text.toString())
        if (cmd == null) { status(inputProblem(t)); return }
        status("Scanning…")
        runProgress(cmd, "Scanning") { r ->
            val last = r.last()
            if (!last.startsWith("OK")) { status(last); return@runProgress }
            scannedType = t; pageOffset = 0; fuzzy = false; savedMode = false
            hitCount = last.split(" ")[1].toIntOrNull() ?: 0
            status("Hits: $hitCount" + (if (last.endsWith("truncated")) " (truncated, narrow with a Next scan)" else "") + timingText(r))
            refresh()
        }
    }

    /** Unknown initial value: the scanner snapshots the selected ranges for the current number type. */
    private fun runFuzzy() {
        val t = scanTypes[typeIdx].key
        if (t !in numericKinds) { status("Fuzzy search needs Dword, Float, Double, Word, Byte or Qword"); return }
        status("Taking snapshot…")
        runProgress("SCAN fuzzy $t", "Snapshot") { r ->
            val last = r.last()
            if (!last.startsWith("OK")) { status(last); return@runProgress }
            scannedType = t; pageOffset = 0; fuzzy = true; savedMode = false
            hitCount = last.split(" ")[1].toIntOrNull() ?: 0
            hideEditBar()
            status("Snapshot taken: $hitCount candidates" + timingText(r))
            refresh()
        }
    }

    private fun runNext() {
        val t = scannedType
        if (t == null) { status("Run a scan first"); return }
        val m = modeKeys[modeIdx]
        // Byte sequences re-check the original pattern on eq, so they need no value.
        val cmd = when {
            m == "incby" || m == "decby" ->
                if (t in sequenceKeys) null else encodeArg(t, etValue.text.toString(), allowWildcards = false)?.let { "NEXT $m $it" }
            m != "eq" -> "NEXT $m"
            t in sequenceKeys -> "NEXT eq"
            else -> encodeArg(t, etValue.text.toString(), allowWildcards = false)?.let { "NEXT eq $it" }
        }
        if (cmd == null) { status("Enter a number for ${modeTokens[modeIdx]}"); return }
        status("Filtering…")
        runProgress(cmd, "Filtering") { r ->
            val last = r.last()
            if (!last.startsWith("OK")) { status(last); return@runProgress }
            hitCount = last.split(" ")[1].toIntOrNull() ?: 0
            pageOffset = 0
            fuzzy = last.endsWith(" fuzzy")
            savedMode = false
            status((if (fuzzy) "Candidates: $hitCount (still fuzzy)" else "Hits: $hitCount") + timingText(r))
            refresh()
        }
    }

    // ---- results ----
    private fun parseHitLine(l: String): Hit? {
        if (!l.startsWith("H ")) return null
        // H <addr> <kind> <F|U> <value>; the value is the rest of the line
        val p = l.split(" ", limit = 5)
        if (p.size < 5) return null
        return Hit(p[1], p[2], p[3] == "F", p[4])
    }

    private fun applyHits(hits: List<Hit>) {
        pollPaused = false
        pageHits = hits
        val sel = selected
        selected = if (sel == null) null else hits.firstOrNull { it.addr == sel.addr }
        if (!editBatch && selected == null && editWrap.visibility == View.VISIBLE) hideEditBar()
        syncEditBar()
        renderRows()
        updatePager()
    }

    private fun refresh() {
        if (savedMode) { refreshSaved(); return }
        if (scannedType == null) return
        if (fuzzy) {
            pageHits = emptyList()
            showEmpty(fuzzyMessage())
            updatePager()
            return
        }
        run("LIST $pageOffset $pageSize") { r ->
            applyHits(r.mapNotNull { parseHitLine(it) })
            val last = r.last()
            if (last.startsWith("ERR")) status(last)
        }
    }

    // ---- saved list: addresses kept on this side, values read live with READ ----
    private fun refreshSaved() {
        if (saved.isEmpty()) { applyHits(emptyList()); return }
        val entries = saved.toList()
        runCatching {
            worker.execute {
                val hits = ArrayList<Hit>()
                var err: String? = null
                for (e in entries) {
                    val r = scanner.command("READ ${e.addr} ${e.kind}")
                    val h = r.firstNotNullOfOrNull { parseHitLine(it) }
                    if (h != null) hits.add(h) else {
                        hits.add(Hit(e.addr, e.kind, false, "?"))
                        if (err == null) err = r.lastOrNull()
                    }
                }
                ui.post {
                    if (panel != null && savedMode) {
                        applyHits(hits)
                        err?.let { status(it) }
                    }
                }
            }
        }
    }

    private fun toggleSaved() {
        hideEditBar()
        savedMode = !savedMode
        if (savedMode) refreshSaved()
        else if (scannedType == null) { pageHits = emptyList(); showEmpty("Enter a value and press Scan"); updatePager() }
        else refresh()
    }

    private fun toggleSaveSelected() {
        val h = selected ?: return
        if (savedMode) {
            saved.removeAll { it.addr == h.addr }
            hideEditBar()
            refreshSaved()
            status("Removed. ${saved.size} saved")
            return
        }
        if (h.kind !in numericKinds && h.kind != "xor") { status("Only number types can be saved"); return }
        if (saved.none { it.addr == h.addr }) saved.add(SavedEntry(h.addr, h.kind))
        status("Saved. ${saved.size} in the list")
    }

    private fun renderRows() {
        results.removeAllViews()
        if (pageHits.isEmpty()) {
            showEmpty(
                when {
                    savedMode -> "Saved list is empty. Tap a result, then Save"
                    fuzzy -> fuzzyMessage()
                    hitCount == 0 -> "No matches"
                    else -> "Nothing on this page"
                },
            )
            return
        }
        tvEmpty.visibility = View.GONE
        pageHits.forEachIndexed { i, h ->
            if (i > 0) results.addView(hairline(), params(MATCH, HAIRLINE_PX))
            results.addView(hitRow(h), params(MATCH, dp(36)))
        }
    }

    private fun hitRow(h: Hit): View {
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(12), 0, 0, 0)
            tag = h.addr
            background = flatRipple(if (h.addr == selected?.addr) COLOR_SURFACE else 0)
            isClickable = true
            setOnClickListener { releaseFocus(); openEditBar(liveHit(h)) }
        }
        row.addView(mono(h.addr, 12f, COLOR_MUTED).apply { isSingleLine = true }, params(0, WRAP, COL_ADDR))
        row.addView(
            mono(h.value, 13f, COLOR_TEXT).apply { isSingleLine = true; ellipsize = TextUtils.TruncateAt.END },
            params(0, WRAP, COL_VALUE),
        )
        row.addView(mono(kindCode(h.kind), 11f, kindTone(h.kind), bold = true).apply { isSingleLine = true }, params(0, WRAP, COL_TYPE))
        row.addView(
            iconBtn(if (h.frozen) Ico.LOCK else Ico.UNLOCK, if (h.frozen) COLOR_LIVE else COLOR_MUTED, 16) { toggleLock(liveHit(h)) },
            params(dp(LOCK_COL_DP), MATCH),
        )
        return row
    }

    // ---- live values ----
    /** The newest known state of [h]'s row (rows keep the Hit they were built with, which goes stale between polls). */
    private fun liveHit(h: Hit): Hit = pageHits.firstOrNull { it.addr == h.addr } ?: h

    private fun liveTick() {
        ui.postDelayed(livePoll, livePollMs)
        if (panel == null || minimized || pollInFlight || pollPaused || busyScans > 0 || fuzzy) return
        val snapshot = pageHits
        if (snapshot.isEmpty() || (!savedMode && scannedType == null)) return
        val offset = pageOffset
        val inSaved = savedMode
        pollInFlight = true
        val queued = runCatching {
            worker.execute {
                val fresh = ArrayList<Hit>()
                var err: String? = null
                if (inSaved) {
                    for (h in snapshot) {
                        val r = scanner.command("READ ${h.addr} ${h.kind}")
                        val nh = r.firstNotNullOfOrNull { parseHitLine(it) }
                        if (nh != null) fresh.add(nh) else { fresh.add(Hit(h.addr, h.kind, false, "?")); if (err == null) err = r.lastOrNull() }
                    }
                } else {
                    val r = scanner.command("LIST $offset $pageSize")
                    r.mapNotNullTo(fresh) { parseHitLine(it) }
                    val last = r.lastOrNull()
                    if (last != null && last.startsWith("ERR")) err = last
                }
                val e = err
                ui.post {
                    pollInFlight = false
                    if (panel != null && pageHits === snapshot && pageOffset == offset && savedMode == inSaved) applyLive(fresh, e)
                }
            }
        }
        if (queued.isFailure) pollInFlight = false
    }

    /** Updates the value texts in place (no rebuild, so taps, the edit bar and its text are untouched). */
    private fun applyLive(fresh: List<Hit>, err: String?) {
        if (err != null && (err.contains("not attached") || err.contains("(detached)"))) {
            pollPaused = true
            status(err)
            return
        }
        // Rows are matched by address and order; anything else means the list changed under the poll, so drop it.
        if (fresh.size != pageHits.size || fresh.indices.any { fresh[it].addr != pageHits[it].addr }) return
        pageHits = fresh
        selected = selected?.let { s -> fresh.firstOrNull { it.addr == s.addr } }
        val byAddr = fresh.associateBy { it.addr }
        for (i in 0 until results.childCount) {
            val row = results.getChildAt(i) as? LinearLayout ?: continue
            val h = byAddr[row.tag as? String ?: continue] ?: continue
            val tv = row.getChildAt(1) as? TextView ?: continue
            if (tv.text.toString() != h.value) tv.text = h.value
        }
    }

    private fun highlightRows() {
        val sel = selected?.addr
        for (i in 0 until results.childCount) {
            val v = results.getChildAt(i)
            val a = v.tag as? String ?: continue
            v.background = flatRipple(if (a == sel) COLOR_SURFACE else 0)
        }
    }

    private fun toggleLock(h: Hit) {
        if (h.frozen) {
            run("UNFREEZE ${h.addr}") { w -> status(w.last()); refresh() }
            return
        }
        // Freeze at what is typed in this row's edit bar, otherwise at the value shown (numeric kinds only).
        val typed = if (selected?.addr == h.addr) etSet.text.toString() else ""
        val raw = when {
            typed.isNotBlank() -> typed
            h.kind in numericKinds -> h.value
            else -> ""
        }
        val a = encodeArg(h.kind, raw, allowWildcards = false)
        if (a == null) { status("Tap the row and enter a value to freeze type ${kindCode(h.kind)}"); return }
        run("FREEZE ${h.addr} ${h.kind} $a") { w -> status(w.last()); refresh() }
    }

    // ---- inline edit bar: single row, or every row of the current page in batch mode ----
    private fun openEditBar(h: Hit) {
        editBatch = false
        selected = h
        etSet.hint = "New value"
        etSet.setText(if (h.kind in numericKinds) h.value else "")
        etSet.setSelection(etSet.text.length)
        btnFreeze.visibility = View.VISIBLE
        btnSave.visibility = View.VISIBLE
        syncEditBar()
        editWrap.visibility = View.VISIBLE
        highlightRows()
        focusField(etSet)
    }

    private fun openBatchEdit() {
        if (editBatch) { hideEditBar(); return }
        if (pageHits.isEmpty()) { status("No rows on this page"); return }
        editBatch = true
        selected = null
        etSet.hint = "Value for all ${pageHits.size}"
        etSet.setText("")
        btnFreeze.visibility = View.GONE
        btnSave.visibility = View.GONE
        editWrap.visibility = View.VISIBLE
        highlightRows()
        focusField(etSet)
    }

    private fun hideEditBar() {
        if (!::editWrap.isInitialized) return
        selected = null
        editBatch = false
        editWrap.visibility = View.GONE
        etSet.setText("")
        highlightRows()
        releaseFocus()
    }

    private fun syncEditBar() {
        val s = selected ?: return
        btnFreeze.text = if (s.frozen) "Unfreeze" else "Freeze"
        btnSave.text = if (savedMode) "Remove" else "Save"
    }

    private fun applySet() {
        val raw = etSet.text.toString()
        if (editBatch) { batchWrite(raw); return }
        val h = selected ?: return
        val a = encodeArg(h.kind, raw, allowWildcards = false)
        if (a == null) { status("The value does not fit type ${kindCode(h.kind)}"); return }
        run("WRITE ${h.addr} ${h.kind} $a") { w -> status(w.last()); refresh() }
    }

    private fun applyFreeze() {
        val h = selected ?: return
        if (h.frozen) {
            run("UNFREEZE ${h.addr}") { w -> status(w.last()); refresh() }
            return
        }
        val a = encodeArg(h.kind, etSet.text.toString(), allowWildcards = false)
        if (a == null) { status("The value does not fit type ${kindCode(h.kind)}"); return }
        run("FREEZE ${h.addr} ${h.kind} $a") { w -> status(w.last()); refresh() }
    }

    /** Writes [raw] to every row of the current page, each encoded for that row's own kind. */
    private fun batchWrite(raw: String) {
        val cmds = ArrayList<String>()
        var skipped = 0
        for (h in pageHits) {
            val a = encodeArg(h.kind, raw, allowWildcards = false)
            if (a == null) skipped++ else cmds.add("WRITE ${h.addr} ${h.kind} $a")
        }
        if (cmds.isEmpty()) { status("The value does not fit any type on this page"); return }
        status("Writing ${cmds.size}…")
        runCatching {
            worker.execute {
                var ok = 0
                var firstErr: String? = null
                for (c in cmds) {
                    val last = runCatching { scanner.command(c).lastOrNull() }.getOrNull() ?: "ERR no reply"
                    if (last.startsWith("ERR")) { if (firstErr == null) firstErr = last } else ok++
                }
                ui.post {
                    if (panel != null) {
                        status("Wrote $ok/${cmds.size}" + (if (skipped > 0) ", $skipped skipped (type)" else "") + (firstErr?.let { " · $it" } ?: ""))
                        refresh()
                    }
                }
            }
        }
    }

    // ---- popups: a flat sheet inside the panel window, so no extra overlay window is needed ----
    private fun showPopup(anchor: View, content: View, widthDp: Int, openUp: Boolean = false, alignEnd: Boolean = false) {
        val p = panel ?: return
        val rootW = p.width
        val rootH = p.height
        val loc = IntArray(2)
        anchor.getLocationInWindow(loc)
        val w = minOf(dp(widthDp), rootW - dp(16))
        var x = if (alignEnd) loc[0] + anchor.width - w else loc[0]
        x = x.coerceIn(dp(8), maxOf(dp(8), rootW - w - dp(8)))
        val maxH = if (openUp) loc[1] - dp(8) else rootH - (loc[1] + anchor.height) - dp(8)
        val scroll = MaxHeightScroll(this, maxOf(maxH, dp(80))).apply {
            isVerticalScrollBarEnabled = false
            addView(content)
        }
        val sheet = FrameLayout(this).apply {
            background = outlined(COLOR_SURFACE, COLOR_HAIR, 4)
            isClickable = true
            addView(scroll)
        }
        val sheetParams = FrameLayout.LayoutParams(w, WRAP).apply {
            if (openUp) {
                gravity = Gravity.BOTTOM or Gravity.START
                bottomMargin = rootH - loc[1]
            } else {
                gravity = Gravity.TOP or Gravity.START
                topMargin = loc[1] + anchor.height
            }
            leftMargin = x
        }
        popupLayer.removeAllViews()
        popupLayer.addView(sheet, sheetParams)
        popupLayer.visibility = View.VISIBLE
    }

    private fun dismissPopup() {
        if (!::popupLayer.isInitialized) return
        if (pickerOpen) {
            pickerOpen = false
            pickListView = null
            pickNote = null
            releaseFocus()  // the picker's search field made the window focusable
        }
        popupLayer.visibility = View.GONE
        popupLayer.removeAllViews()
    }

    private fun sectionLabel(s: String) = label(s.uppercase(), 10f, COLOR_MUTED, medium = true).apply {
        letterSpacing = 0.14f
        setPadding(dp(14), dp(10), dp(14), dp(4))
    }

    private fun menuRow(code: String?, codeColor: Int, title: String, sub: String?, current: Boolean, onPick: () -> Unit) =
        LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            minimumHeight = dp(40)
            background = flatRipple(0)
            isClickable = true
            setOnClickListener { onPick() }
            addView(View(this@OverlayService).apply { setBackgroundColor(if (current) COLOR_ACCENT else 0) }, params(dp(2), MATCH))
            if (code != null) {
                addView(mono(code, 12f, codeColor, bold = true), params(dp(44), WRAP).apply { leftMargin = dp(12) })
            }
            val texts = LinearLayout(this@OverlayService).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(0, dp(7), dp(12), dp(7))
                addView(label(title, 13f, COLOR_TEXT, medium = true))
                if (sub != null) addView(label(sub, 10f, COLOR_MUTED), params(WRAP, WRAP).apply { topMargin = dp(1) })
            }
            addView(texts, params(0, WRAP, 1f).apply { if (code == null) leftMargin = dp(14) })
        }

    private fun showTypePopup(anchor: View) {
        val list = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        var lastGroup = ""
        scanTypes.forEachIndexed { i, t ->
            val group = groupOf(t.key)
            if (group != lastGroup) {
                lastGroup = group
                list.addView(sectionLabel(group))
            }
            list.addView(menuRow(t.code, muteColor(t.color), t.label, t.range, i == typeIdx) { selectType(i); dismissPopup() })
        }
        showPopup(anchor, list, 300)
    }

    private fun showModePopup(anchor: View) {
        val list = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        modeKeys.indices.forEach { i ->
            list.addView(menuRow(modeTokens[i], COLOR_TEXT, modeNames[i], null, i == modeIdx) {
                modeIdx = i
                tvMode.text = modeTokens[i]
                dismissPopup()
            })
        }
        showPopup(anchor, list, 220)
    }

    private fun showMoreMenu(anchor: View) {
        val list = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        list.addView(menuRow(null, 0, "Memory ranges…", null, false) { dismissPopup(); showRangesPopup(anchor) })
        list.addView(menuRow(null, 0, if (savedMode) "Back to results" else "Saved list (${saved.size})", null, false) {
            dismissPopup()
            toggleSaved()
        })
        list.addView(menuRow(null, 0, "Refresh results", null, false) { dismissPopup(); refresh() })
        list.addView(menuRow(null, 0, "First page", null, false) { dismissPopup(); pageOffset = 0; refresh() })
        list.addView(menuRow(null, 0, "Last page", null, false) {
            dismissPopup()
            if (hitCount > 0) pageOffset = ((hitCount - 1) / pageSize) * pageSize
            refresh()
        })
        list.addView(menuRow(null, 0, "Speed hack / time jump…", null, false) { dismissPopup(); showSpeedPopup(anchor) })
        showPopup(anchor, list, 190, openUp = true, alignEnd = true)
    }

    // ---- process picker: lists running processes from the scanner's PROCS command; a tap attaches to that exact pid ----
    private fun appLabel(procName: String): String? = runCatching {
        val pm = packageManager
        pm.getApplicationInfo(procName.substringBefore(':'), 0).loadLabel(pm).toString()
    }.getOrNull()

    private fun parseProcs(r: List<String>): List<ProcInfo> {
        val me = android.os.Process.myPid()
        val out = ArrayList<ProcInfo>()
        for (l in r) {
            if (!l.startsWith("S ")) continue
            val p = l.split(' ', limit = 5)
            if (p.size < 5) continue
            val pid = p[1].toIntOrNull() ?: continue
            val uid = p[2].toIntOrNull() ?: continue
            val rss = p[3].toLongOrNull() ?: continue
            val name = p[4]
            if (pid == me || name.isEmpty()) continue
            val isApp = uid % 100000 in 10000..19999
            out.add(ProcInfo(pid, uid, rss, name, if (isApp) appLabel(name) else null))
        }
        return out
    }

    private fun appIcon(procName: String): Drawable? {
        val base = procName.substringBefore(':')
        if (!iconCache.containsKey(base)) iconCache[base] = runCatching { packageManager.getApplicationIcon(base) }.getOrNull()
        val d = iconCache[base] ?: return null
        return d.constantState?.newDrawable(resources) ?: d  // one instance per row: processes of the same app can share a package
    }

    private fun openProcessPicker() {
        val p = panel ?: return
        releaseFocus()
        dismissPopup()
        pickerOpen = true
        procQuery = ""
        iconCache.clear()

        val loc = IntArray(2)
        chip.getLocationInWindow(loc)
        val top = loc[1] + chip.height
        val headerH = dp(44)
        val noteH = dp(24)
        val listMaxH = maxOf(p.height - top - dp(8) - headerH - noteH - 2 * HAIRLINE_PX, dp(80))

        val etPick = edit("Search apps, packages or pid", 13f) { }.apply {
            addTextChangedListener(object : TextWatcher {
                override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
                override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}
                override fun afterTextChanged(s: Editable?) { procQuery = s?.toString().orEmpty(); renderProcessList() }
            })
        }
        lateinit var btnApps: TextView
        btnApps = flatBtn(if (procAppsOnly) "Apps" else "All") {
            procAppsOnly = !procAppsOnly
            btnApps.text = if (procAppsOnly) "Apps" else "All"
            renderProcessList()
        }
        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            addView(etPick, params(0, MATCH, 1f))
            addView(btnApps, params(WRAP, dp(28)).apply { rightMargin = dp(4) })
            addView(flatBtn("Reload") { loadProcesses() }, params(WRAP, dp(28)).apply { rightMargin = dp(4) })
            addView(iconBtn(Ico.CLOSE, COLOR_MUTED, 14) { dismissPopup() }, params(dp(36), MATCH))
        }
        val note = label("", 10f, COLOR_MUTED).apply {
            gravity = Gravity.CENTER_VERTICAL
            isSingleLine = true
            ellipsize = TextUtils.TruncateAt.END
            setPadding(dp(14), 0, dp(14), 0)
        }
        val list = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        val scroll = MaxHeightScroll(this, listMaxH).apply {
            isVerticalScrollBarEnabled = false
            addView(list)
        }
        val sheet = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = outlined(COLOR_SURFACE, COLOR_HAIR, 4)
            isClickable = true
            addView(header, params(MATCH, headerH))
            addView(hairline(), params(MATCH, HAIRLINE_PX))
            addView(note, params(MATCH, noteH))
            addView(hairline(), params(MATCH, HAIRLINE_PX))
            addView(scroll, params(MATCH, WRAP))
        }
        pickListView = list
        pickNote = note
        popupLayer.removeAllViews()
        popupLayer.addView(sheet, FrameLayout.LayoutParams(p.width - dp(16), WRAP).apply {
            gravity = Gravity.TOP or Gravity.START
            topMargin = top
            leftMargin = dp(8)
        })
        popupLayer.visibility = View.VISIBLE
        loadProcesses()
    }

    private fun loadProcesses() {
        pickNote?.text = "Loading processes…"
        runCatching {
            worker.execute {
                val r = scanner.command("PROCS")
                val parsed = parseProcs(r)  // resolves app labels, so it stays off the UI thread
                ui.post {
                    if (panel != null && pickerOpen) {
                        val last = r.last()
                        if (last.startsWith("OK")) { procs = parsed; renderProcessList() }
                        if (!last.startsWith("OK")) { pickNote?.text = last }
                    }
                }
            }
        }
    }

    /** [q] is lowercase. Every word must appear in the process name, app label or pid; a squashed form also matches "animalrestaurant" for "animal restaurant". */
    private fun procMatches(p: ProcInfo, q: String): Boolean {
        if (q.isEmpty()) return true
        val hay = "${p.name} ${p.label.orEmpty()} ${p.pid}".lowercase()
        if (q.split(' ').filter { it.isNotEmpty() }.all { hay.contains(it) }) return true
        return hay.filter { it.isLetterOrDigit() }.contains(q.filter { it.isLetterOrDigit() })
    }

    private fun renderProcessList() {
        val list = pickListView ?: return
        val q = procQuery.trim().lowercase()
        val shown = procs
            .filter { !procAppsOnly || it.isApp }
            .filter { procMatches(it, q) }
            .sortedWith(compareByDescending<ProcInfo> { it.isApp }.thenBy { (it.label ?: it.name).lowercase() }.thenBy { it.pid })
        val cap = 200
        list.removeAllViews()
        list.addView(menuRow(null, 0, "Enter package name…", null, false) { dismissPopup(); openTargetEditor() })
        shown.take(cap).forEach { list.addView(procRow(it)) }
        // without package visibility the package manager hides most installed apps, so names and icons stay blank
        val noVisibility = checkSelfPermission("android.permission.QUERY_ALL_PACKAGES") != android.content.pm.PackageManager.PERMISSION_GRANTED
        val hint = if (noVisibility) " · QUERY_ALL_PACKAGES missing: icons limited" else ""
        pickNote?.text = when {
            procs.isEmpty() -> "No processes returned"
            shown.isEmpty() -> if (procAppsOnly) "No matching apps. Try All" else "No matching processes"
            shown.size > cap -> "${shown.size} of ${procs.size} processes · showing first $cap, refine the search$hint"
            else -> "${shown.size} of ${procs.size} processes$hint"
        }
    }

    private fun procRow(p: ProcInfo): View {
        val current = p.pid.toString() == currentPid
        val icon = if (p.isApp) appIcon(p.name) else null
        val size = formatBytes(p.rssKb * 1024)
        val sub = if (p.label != null) "${p.name}  ·  pid ${p.pid}  ·  $size" else "pid ${p.pid}  ·  $size"
        return LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            minimumHeight = dp(48)
            background = flatRipple(0)
            isClickable = true
            setOnClickListener { pickProcess(p) }
            addView(View(this@OverlayService).apply { setBackgroundColor(if (current) COLOR_ACCENT else 0) }, params(dp(2), MATCH))
            addView(ImageView(this@OverlayService).apply {
                scaleType = ImageView.ScaleType.FIT_CENTER
                if (icon != null) setImageDrawable(icon)
            }, params(dp(28), dp(28)).apply { leftMargin = dp(12); rightMargin = dp(10) })
            val texts = LinearLayout(this@OverlayService).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(0, dp(7), dp(12), dp(7))
                addView(label(p.label ?: p.name, 13f, COLOR_TEXT, medium = true).apply { isSingleLine = true; ellipsize = TextUtils.TruncateAt.END })
                addView(mono(sub, 10f, COLOR_MUTED).apply { isSingleLine = true; ellipsize = TextUtils.TruncateAt.END }, params(WRAP, WRAP).apply { topMargin = dp(1) })
            }
            addView(texts, params(0, WRAP, 1f))
        }
    }

    // ---- speed hack and time jump (arm64): scanner SPEED, JUMP and TIMERS commands ----
    private val timerNames = linkedMapOf(
        "mono" to "Monotonic", "raw" to "Monotonic raw", "coarse" to "Monotonic coarse",
        "boot" to "Boot time", "real" to "Wall clock", "gtod" to "gettimeofday",
    )
    private val selectedTimers = mutableSetOf("mono", "raw", "coarse", "boot")
    private var timerCalls = emptyMap<String, Long>()

    private fun timerCommand(cmd: String) {
        releaseFocus()
        dismissPopup()
        if (selectedTimers.isEmpty()) { status("Select at least one timer"); return }
        status("Working…")
        run("$cmd ${selectedTimers.joinToString(",")}") { r -> status(r.last()) }
    }

    private fun showSpeedPopup(anchor: View) {
        val list = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        list.addView(sectionLabel("Timers"))
        timerNames.forEach { (key, title) ->
            val calls = timerCalls[key]
            val sub = if (calls == null) null else if (calls > 0) "active" else "not used"
            list.addView(menuRow(if (key in selectedTimers) "✓" else " ", COLOR_TEXT, title, sub, (calls ?: 0) > 0) {
                if (!selectedTimers.remove(key)) selectedTimers.add(key)
                showSpeedPopup(anchor)
            })
        }
        list.addView(menuRow(null, 0, "Check which are active", null, false) {
            status("Checking timers…")
            run("TIMERS") { r ->
                timerCalls = r.filter { it.startsWith("T ") }.map { it.split(" ") }.associate { it[1] to it[2].toLong() }
                status(r.last())
                if (r.last().startsWith("OK")) showSpeedPopup(anchor)
            }
        })
        list.addView(sectionLabel("Speed"))
        listOf("0.5", "1", "1.5", "2", "3", "5", "10").forEach { v ->
            list.addView(menuRow(null, 0, if (v == "1") "1x (normal)" else "${v}x", null, false) { timerCommand("SPEED $v") })
        }
        list.addView(sectionLabel("Time jump (seconds)"))
        lateinit var seconds: EditText
        val jump = {
            val v = seconds.text.toString().trim().toDoubleOrNull()
            if (v != null && v > 0 && v <= 1e7) timerCommand("JUMP $v") else status("Enter seconds, for example 60 or 0.5")
        }
        seconds = edit("e.g. 3600", onGo = jump)
        seconds.setOnClickListener { focusField(seconds) }
        list.addView(seconds, params(MATCH, dp(36)).apply { leftMargin = dp(14); rightMargin = dp(14) })
        list.addView(menuRow(null, 0, "Jump", null, false) { jump() })
        showPopup(anchor, list, 220, openUp = true, alignEnd = true)
    }

    private fun pickProcess(p: ProcInfo) {
        pickNote?.text = "Attaching to ${p.name}…"
        attachPid(p.name, p.pid.toString()) { ok, reply ->
            if (ok) { dismissPopup() }
            if (!ok) { pickNote?.text = reply }  // on failure the list stays open; Reload refreshes it
        }
    }

    // ---- memory ranges: which mappings the next scan reads (scanner RANGES / REGIONS commands) ----
    private fun updateRegionText() {
        tvRegion.text = if (selectedRanges == defaultRanges) "default ranges" else "${selectedRanges.size} ranges"
    }

    private fun applyRanges(arg: String, then: () -> Unit) {
        run("RANGES $arg") { r ->
            val last = r.last()
            if (!last.startsWith("OK")) { status(last); return@run }
            selectedRanges = last.removePrefix("OK").trim().split(",").filter { it.isNotEmpty() }.toSet()
            updateRegionText()
            then()
        }
    }

    private fun showRangesPopup(anchor: View) {
        run("REGIONS") { r ->
            val info = HashMap<String, String>()
            for (l in r) {
                if (!l.startsWith("G ")) continue
                val p = l.split(" ")
                if (p.size < 5) continue
                val n = p[2].toLongOrNull() ?: continue
                val bytes = p[3].toLongOrNull() ?: continue
                info[p[1]] = if (n == 0L) "none in this process" else "$n regions, ${formatBytes(bytes)}"
            }
            rangeInfo = info  // empty when no process is attached: the rows then show their description instead
            renderRangesPopup(anchor)
        }
    }

    private fun renderRangesPopup(anchor: View) {
        val list = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        list.addView(menuRow(null, 0, "Default ranges", null, false) { applyRanges("default") { renderRangesPopup(anchor) } })
        list.addView(menuRow(null, 0, "All ranges", null, false) { applyRanges("all") { renderRangesPopup(anchor) } })
        rangeClasses.forEach { c ->
            val on = c.tok in selectedRanges
            list.addView(menuRow(c.tok, if (on) COLOR_TEXT else COLOR_MUTED, c.label, rangeInfo[c.tok] ?: c.hint, on) {
                val next = if (on) selectedRanges - c.tok else selectedRanges + c.tok
                if (next.isEmpty()) status("Keep at least one range")
                else applyRanges(rangeClasses.map { it.tok }.filter { it in next }.joinToString(",")) { renderRangesPopup(anchor) }
            })
        }
        showPopup(anchor, list, 300, openUp = true, alignEnd = true)
    }

    // ---- minimize: the window shrinks to a small draggable tile so the game is usable again ----
    private fun setMinimized(m: Boolean) {
        minimized = m
        dismissPopup()
        releaseFocus()
        if (m) {
            full.visibility = View.GONE
            mini.visibility = View.VISIBLE
            lp.width = WindowManager.LayoutParams.WRAP_CONTENT
            lp.height = WindowManager.LayoutParams.WRAP_CONTENT
            lp.x = miniX
            lp.y = miniY
        } else {
            mini.visibility = View.GONE
            full.visibility = View.VISIBLE
            lp.width = WindowManager.LayoutParams.MATCH_PARENT
            lp.height = WindowManager.LayoutParams.MATCH_PARENT
            lp.x = 0
            lp.y = 0
        }
        wm.updateViewLayout(panel, lp)
    }

    @Suppress("DEPRECATION")
    private fun applyInsets(ins: WindowInsets) {
        val r = if (Build.VERSION.SDK_INT >= 30) {
            val i = ins.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout())
            intArrayOf(i.left, i.top, i.right, i.bottom)
        } else {
            intArrayOf(ins.systemWindowInsetLeft, ins.systemWindowInsetTop, ins.systemWindowInsetRight, ins.systemWindowInsetBottom)
        }
        full.setPadding(r[0], r[1], r[2], r[3])
    }

    // ---- layout: four zones, edge to edge ----
    private fun buildTopBar(): View {
        dotTarget = View(this)
        ivTargetIcon = ImageView(this).apply { scaleType = ImageView.ScaleType.FIT_CENTER; visibility = View.GONE }
        tvTarget = mono("", 12f).apply { isSingleLine = true; ellipsize = TextUtils.TruncateAt.START }
        chip = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(12), 0, dp(8), 0)
            background = flatRipple(0)
            isClickable = true
            setOnClickListener { releaseFocus(); openProcessPicker() }
            addView(dotTarget, params(dp(7), dp(7)).apply { rightMargin = dp(8) })
            addView(ivTargetIcon, params(dp(18), dp(18)).apply { rightMargin = dp(8) })
            addView(tvTarget, params(0, WRAP, 1f))
            addView(IconView(this@OverlayService, Ico.CHEVRON_DOWN, COLOR_MUTED, 1.6f), params(dp(12), dp(12)).apply { leftMargin = dp(6) })
        }
        etPkg = edit("package.name", 13f) { attachPackage() }
        pkgRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            visibility = View.GONE
            addView(etPkg, params(0, MATCH, 1f))
            addView(flatBtn("Attach") { attachPackage() }, params(WRAP, dp(28)).apply { rightMargin = dp(4) })
            addView(iconBtn(Ico.CLOSE, COLOR_MUTED, 14) { closeTargetEditor() }, params(dp(36), MATCH))
        }
        return LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setBackgroundColor(COLOR_SURFACE)
            addView(chip, params(0, MATCH, 1f))
            addView(pkgRow, params(0, MATCH, 1f))
            addView(iconBtn(Ico.MINIMIZE, COLOR_TEXT, 18) { setMinimized(true) }, params(dp(40), MATCH))
            addView(iconBtn(Ico.CLOSE, COLOR_TEXT, 18) { stopSelf() }, params(dp(40), MATCH))
        }
    }

    private fun buildStrip(): View {
        etValue = edit("Enter value...", 13f) { runScan() }
        tvType = mono("i32", 12f, COLOR_TEXT, bold = true)
        tvMode = mono(modeTokens[modeIdx], 12f, COLOR_TEXT, bold = true)
        val typeToggle = toggle(tvType) { showTypePopup(it) }
        val modeToggle = toggle(tvMode) { showModePopup(it) }
        val scanBtn = solidBtn("Scan") { runScan() }
        val nextBtn = iconBtn(Ico.FUNNEL, COLOR_TEXT, 18) { runNext() }
        return LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setBackgroundColor(COLOR_SURFACE)
            addView(etValue, params(0, MATCH, 1f))
            addView(vHair(), params(HAIRLINE_PX, dp(22)))
            addView(typeToggle, params(WRAP, MATCH))
            addView(vHair(), params(HAIRLINE_PX, dp(22)))
            addView(modeToggle, params(WRAP, MATCH))
            addView(vHair(), params(HAIRLINE_PX, dp(22)))
            addView(scanBtn, params(WRAP, dp(32)).apply { setMargins(dp(8), 0, dp(4), 0) })
            addView(nextBtn, params(dp(40), MATCH))
        }
    }

    private fun colHead(s: String, g: Int) = label(s.uppercase(), 10f, COLOR_MUTED, medium = true).apply {
        letterSpacing = 0.14f
        gravity = g
        isSingleLine = true
    }

    private fun buildTableHeader(): View = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        setBackgroundColor(COLOR_SURFACE)
        setPadding(dp(12), 0, 0, 0)
        addView(colHead("Address", Gravity.START), params(0, WRAP, COL_ADDR))
        addView(colHead("Value", Gravity.START), params(0, WRAP, COL_VALUE))
        addView(colHead("Type", Gravity.START), params(0, WRAP, COL_TYPE))
        addView(colHead("Lock", Gravity.CENTER), params(dp(LOCK_COL_DP), WRAP))
    }

    private fun buildTableFrame(): View {
        results = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        val scroll = ScrollView(this).apply {
            isVerticalScrollBarEnabled = false
            overScrollMode = View.OVER_SCROLL_NEVER
            addView(results)
        }
        tvEmpty = mono("", 12f, COLOR_MUTED).apply {
            gravity = Gravity.CENTER
            setPadding(dp(24), 0, dp(24), 0)
        }
        tvStatus = label("", 11f, COLOR_MUTED).apply { setPadding(dp(12), dp(8), dp(12), dp(8)) }
        statusBar = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            visibility = View.GONE
            setBackgroundColor(COLOR_SURFACE)
            addView(hairline(), params(MATCH, HAIRLINE_PX))
            addView(tvStatus, params(MATCH, WRAP))
        }
        return FrameLayout(this).apply {
            addView(scroll, FrameLayout.LayoutParams(MATCH, MATCH))
            addView(tvEmpty, FrameLayout.LayoutParams(WRAP, WRAP, Gravity.CENTER))
            addView(statusBar, FrameLayout.LayoutParams(MATCH, WRAP, Gravity.BOTTOM))
        }
    }

    private fun buildEditBar(): View {
        etSet = edit("New value", 13f) { applySet() }
        btnFreeze = flatBtn("Freeze") { applyFreeze() }
        btnSave = flatBtn("Save") { toggleSaveSelected() }
        val bar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setBackgroundColor(COLOR_SURFACE)
            addView(etSet, params(0, MATCH, 1f))
            addView(flatBtn("Set") { applySet() }, params(WRAP, dp(28)).apply { rightMargin = dp(6) })
            addView(btnSave, params(WRAP, dp(28)).apply { rightMargin = dp(6) })
            addView(btnFreeze, params(WRAP, dp(28)).apply { rightMargin = dp(2) })
            addView(iconBtn(Ico.CLOSE, COLOR_MUTED, 14) { hideEditBar() }, params(dp(36), MATCH))
        }
        editWrap = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            visibility = View.GONE
            addView(hairline(), params(MATCH, HAIRLINE_PX))
            addView(bar, params(MATCH, dp(40)))
        }
        return editWrap
    }

    private fun buildFooter(): View {
        tvPage = mono("0 / 0", 11f, COLOR_MUTED).apply { isSingleLine = true }
        // Range indicator: shows the ranges selected in the scanner ("default ranges" until changed).
        tvRegion = mono("default ranges", 11f, COLOR_MUTED).apply { isSingleLine = true }
        return LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setBackgroundColor(COLOR_SURFACE)
            addView(tvPage, params(WRAP, WRAP).apply { leftMargin = dp(12) })
            addView(
                iconBtn(Ico.CHEVRON_LEFT, COLOR_TEXT, 16) { pageOffset = maxOf(0, pageOffset - pageSize); refresh() },
                params(dp(32), MATCH).apply { leftMargin = dp(4) },
            )
            addView(iconBtn(Ico.CHEVRON_RIGHT, COLOR_TEXT, 16) { pageForward() }, params(dp(32), MATCH))
            addView(tvRegion, params(0, WRAP, 1f).apply { leftMargin = dp(8) })
            addView(iconBtn(Ico.PENCIL, COLOR_TEXT, 18) { openBatchEdit() }, params(dp(36), MATCH))
            addView(iconBtn(Ico.UNLOCK_ALL, COLOR_TEXT, 18) {
                run("UNFREEZEALL") { status(it.last()); refresh() }
            }, params(dp(36), MATCH))
            addView(iconBtn(Ico.FUZZY, COLOR_TEXT, 18) { runFuzzy() }, params(dp(36), MATCH))
            addView(iconBtn(Ico.MORE, COLOR_TEXT, 18) { showMoreMenu(it) }, params(dp(36), MATCH))
        }
    }

    private fun buildMini(): View {
        dotMini = View(this)
        var downX = 0f
        var downY = 0f
        var startX = 0
        var startY = 0
        var moved = false
        mini = FrameLayout(this).apply {
            visibility = View.GONE
            background = outlined(COLOR_SURFACE, COLOR_HAIR, 4)
            addView(mono("ME", 12f, COLOR_TEXT, bold = true), FrameLayout.LayoutParams(WRAP, WRAP, Gravity.CENTER))
            addView(
                dotMini,
                FrameLayout.LayoutParams(dp(6), dp(6), Gravity.TOP or Gravity.END).apply { setMargins(0, dp(5), dp(5), 0) },
            )
            setOnTouchListener { _, ev ->
                when (ev.action) {
                    MotionEvent.ACTION_DOWN -> { startX = lp.x; startY = lp.y; downX = ev.rawX; downY = ev.rawY; moved = false }
                    MotionEvent.ACTION_MOVE -> {
                        val dx = ev.rawX - downX
                        val dy = ev.rawY - downY
                        if (!moved && (abs(dx) > dp(6) || abs(dy) > dp(6))) moved = true
                        if (moved) {
                            lp.x = startX + dx.toInt()
                            lp.y = startY + dy.toInt()
                            miniX = lp.x
                            miniY = lp.y
                            wm.updateViewLayout(panel, lp)
                        }
                    }
                    MotionEvent.ACTION_UP -> if (!moved) setMinimized(false)
                }
                true
            }
        }
        return mini
    }

    private fun buildPanel() {
        val topBar = buildTopBar()
        val strip = buildStrip()
        val header = buildTableHeader()
        val frame = buildTableFrame()
        val editBar = buildEditBar()
        val footer = buildFooter()
        full = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(COLOR_BACKDROP)
            addView(topBar, params(MATCH, dp(40)))
            addView(hairline(), params(MATCH, HAIRLINE_PX))
            addView(strip, params(MATCH, dp(48)))
            addView(buildProgress(), params(MATCH, dp(2)))
            addView(header, params(MATCH, dp(28)))
            addView(hairline(), params(MATCH, HAIRLINE_PX))
            addView(frame, params(MATCH, 0, 1f))
            addView(editBar, params(MATCH, WRAP))
            addView(hairline(), params(MATCH, HAIRLINE_PX))
            addView(footer, params(MATCH, dp(38)))
        }
        popupLayer = FrameLayout(this).apply {
            visibility = View.GONE
            isClickable = true
            setOnClickListener { dismissPopup() }
        }
        val root = FrameLayout(this)
        root.addView(full, FrameLayout.LayoutParams(MATCH, MATCH))
        root.addView(popupLayer, FrameLayout.LayoutParams(MATCH, MATCH))
        root.addView(buildMini(), FrameLayout.LayoutParams(dp(44), dp(44)))
        root.setOnApplyWindowInsetsListener { _, ins -> applyInsets(ins); ins }
        panel = root

        selectType(typeIdx)
        setTarget(null)
        showEmpty("Select a process to begin scanning")
        updatePager()

        lp = WindowManager.LayoutParams(
            WindowManager.LayoutParams.MATCH_PARENT, WindowManager.LayoutParams.MATCH_PARENT,
            WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY,
            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
            PixelFormat.TRANSLUCENT,
        ).apply {
            gravity = Gravity.TOP or Gravity.START
            x = 0; y = 0
            softInputMode = WindowManager.LayoutParams.SOFT_INPUT_ADJUST_PAN
            if (Build.VERSION.SDK_INT >= 28) {
                layoutInDisplayCutoutMode = WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_SHORT_EDGES
            }
        }
        wm.addView(root, lp)
        status("Starting scanner…")
    }
}

package dev.ixxx.memedit

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.content.res.ColorStateList
import android.graphics.PixelFormat
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.RippleDrawable
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.view.Gravity
import android.view.MotionEvent
import android.view.View
import android.view.WindowManager
import android.view.inputmethod.InputMethodManager
import android.widget.Button
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import java.util.concurrent.Executors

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

// Panel palette: an indigo ink with no accent colour of its own, so colour is left to mean one thing, the value type.
private val COLOR_INK = 0xF21B1A2F.toInt()
private val COLOR_WELL = 0xFF121122.toInt()
private val COLOR_RAISED = 0xFF2A2848.toInt()
private val COLOR_LINE = 0xFF3A3860.toInt()
private val COLOR_TEXT = 0xFFECEAFB.toInt()
private val COLOR_MUTED = 0xFF8C89B4.toInt()
private val COLOR_ERR = 0xFFFF7A8A.toInt()

private val FONT_MEDIUM: Typeface = Typeface.create("sans-serif-medium", Typeface.NORMAL)

private const val MATCH = -1  // ViewGroup.LayoutParams.MATCH_PARENT
private const val WRAP = -2   // ViewGroup.LayoutParams.WRAP_CONTENT

private enum class BtnStyle { PRIMARY, SECONDARY, ACTIVE }

/** Types that get a one-tap cell in the strip; every other type is reached through the picker. */
private val stripKeys = listOf("auto", "i32", "f32", "f64", "i16", "i8", "i64", "xor")

private fun kindColor(key: String) = scanTypes.firstOrNull { it.key == key }?.color ?: COLOR_MUTED
private fun kindCode(key: String) = scanTypes.firstOrNull { it.key == key }?.code ?: key

private val sequenceKeys = setOf("utf8", "utf16", "hex", "arm32", "thumb", "arm64", "textall")
private val hexBytePattern = Regex("([0-9A-Fa-f]{2}|\\?\\?)+")
private const val MAX_SEQUENCE_BYTES = 256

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

class OverlayService : Service() {
    private lateinit var wm: WindowManager
    private lateinit var lp: WindowManager.LayoutParams
    private lateinit var scanner: RootScanner
    private var panel: View? = null
    private val ui = Handler(Looper.getMainLooper())
    private val worker = Executors.newSingleThreadExecutor()

    private lateinit var etPkg: EditText
    private lateinit var etValue: EditText
    private lateinit var etSet: EditText
    private lateinit var tvStatus: TextView
    private lateinit var tvPage: TextView
    private lateinit var results: LinearLayout
    private lateinit var tvTarget: TextView
    private lateinit var dotTarget: View
    private lateinit var moreTile: TextView
    private val typeTiles = ArrayList<TextView>()

    private val modes = listOf("eq", "changed", "unchanged", "inc", "dec")
    private var typeIdx = scanTypes.indexOfFirst { it.key == "i32" }
    private var typeDialog: View? = null
    private var modeIdx = 0
    private var scannedType: String? = null
    private var hitCount = 0
    private var pageOffset = 0
    private val pageSize = 40

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        startAsForeground()
        wm = getSystemService(Context.WINDOW_SERVICE) as WindowManager
        scanner = RootScanner(applicationInfo.nativeLibraryDir + "/libscanner.so")
        buildPanel()
        worker.execute {
            val r = scanner.start()
            ui.post { status(if (r == "OK pong uid=0") "Root scanner ready" else "Scanner: $r") }
        }
    }

    override fun onDestroy() {
        closeTypePicker()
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

    // ---- view helpers ----
    private fun rounded(color: Int, radiusDp: Int) = GradientDrawable().apply {
        setColor(color)
        cornerRadius = dp(radiusDp).toFloat()
    }

    private fun outlined(fill: Int, stroke: Int, radiusDp: Int) = rounded(fill, radiusDp).apply { setStroke(dp(1), stroke) }

    private fun tint(color: Int, alpha: Int) = (color and 0x00FFFFFF) or (alpha shl 24)

    private fun params(w: Int, h: Int, weight: Float = 0f) = LinearLayout.LayoutParams(w, h, weight)

    private fun topGap(dpv: Int = 8) = params(MATCH, WRAP).apply { topMargin = dp(dpv) }

    /** Interface text: the system sans. */
    private fun label(s: CharSequence, sizeSp: Float = 12f, color: Int = COLOR_TEXT, medium: Boolean = false) = TextView(this).apply {
        text = s
        textSize = sizeSp
        setTextColor(color)
        if (medium) typeface = FONT_MEDIUM
    }

    /** Memory data (addresses, values): monospace. */
    private fun mono(s: CharSequence, sizeSp: Float = 12f, color: Int = COLOR_TEXT) = TextView(this).apply {
        text = s
        textSize = sizeSp
        setTextColor(color)
        typeface = Typeface.MONOSPACE
    }

    private fun btn(text: CharSequence, style: BtnStyle = BtnStyle.SECONDARY, radiusDp: Int = 20, onClick: (Button) -> Unit) =
        Button(this).apply {
            this.text = text
            isAllCaps = false
            textSize = 13f
            typeface = FONT_MEDIUM
            minHeight = 0
            minimumHeight = 0
            minWidth = 0
            minimumWidth = 0
            val (fill, stroke, ink) = when (style) {
                BtnStyle.PRIMARY -> Triple(COLOR_TEXT, COLOR_TEXT, COLOR_WELL)
                BtnStyle.SECONDARY -> Triple(COLOR_RAISED, COLOR_LINE, COLOR_TEXT)
                BtnStyle.ACTIVE -> Triple(tint(COLOR_TEXT, 0x22), COLOR_TEXT, COLOR_TEXT)
            }
            setTextColor(ink)
            background = RippleDrawable(ColorStateList.valueOf(0x33FFFFFF), outlined(fill, stroke, radiusDp), rounded(COLOR_TEXT, radiusDp))
            setPadding(dp(14), dp(10), dp(14), dp(10))
            setOnClickListener { releaseFocus(); onClick(this) }
        }

    private fun smallBtn(text: CharSequence, style: BtnStyle = BtnStyle.SECONDARY, onClick: (Button) -> Unit) =
        btn(text, style, 12, onClick).apply {
            textSize = 11f
            setPadding(dp(10), dp(6), dp(10), dp(6))
        }

    /** Round button for the header and the pager; the caller sizes it (34dp circle: radius 17, 30dp: radius 15). */
    private fun iconBtn(glyph: String, radiusDp: Int = 17, onClick: () -> Unit) =
        btn(glyph, BtnStyle.SECONDARY, radiusDp) { onClick() }.apply {
            textSize = 14f
            setPadding(0, 0, 0, 0)
        }

    private fun edit(hint: String, monoFont: Boolean = false) = EditText(this).apply {
        this.hint = hint
        setHintTextColor(COLOR_MUTED)
        setTextColor(COLOR_TEXT)
        textSize = 14f
        if (monoFont) typeface = Typeface.MONOSPACE
        isSingleLine = true
        background = outlined(COLOR_WELL, COLOR_LINE, 12)
        setPadding(dp(14), dp(10), dp(14), dp(10))
        setOnTouchListener { _, ev ->
            if (ev.action == MotionEvent.ACTION_DOWN) acquireFocus()
            false
        }
    }

    private fun fieldRow(field: View, action: View) = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        addView(field, params(0, WRAP, 1f))
        addView(action, params(WRAP, WRAP).apply { leftMargin = dp(8) })
    }

    private fun hrow(vararg views: View) = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        views.forEachIndexed { i, v -> addView(v, params(0, WRAP, 1f).apply { if (i > 0) leftMargin = dp(8) }) }
    }

    // ---- type cells: the type's short code on its colour, filled when selected ----
    private fun paintCell(cell: TextView, code: String, color: Int, filled: Boolean) {
        cell.text = code
        cell.setTextColor(if (filled) COLOR_WELL else color)
        cell.background = if (filled) rounded(color, 7) else outlined(tint(color, 0x24), tint(color, 0x55), 7)
    }

    private fun cell(code: String, color: Int, filled: Boolean, textSp: Float = 11f) = TextView(this).apply {
        gravity = Gravity.CENTER
        textSize = textSp
        typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
        paintCell(this, code, color, filled)
    }

    private fun selectType(i: Int) {
        typeIdx = i
        val t = scanTypes[i]
        stripKeys.forEachIndexed { n, key ->
            val st = scanTypes.first { it.key == key }
            paintCell(typeTiles[n], st.code, st.color, st.key == t.key)
        }
        if (t.key in stripKeys) {
            moreTile.text = "···"
            moreTile.setTextColor(COLOR_MUTED)
            moreTile.background = outlined(COLOR_RAISED, COLOR_LINE, 7)
        } else {
            paintCell(moreTile, t.code, t.color, true)
        }
        etValue.hint = t.hint
        etValue.setTextColor(t.color)  // what you type takes the colour of the type it will be searched as
    }

    private fun logoMark(): View {
        fun dot(color: Int) = View(this).apply { background = rounded(color, 2) }
        fun dotRow(a: Int, b: Int) = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            addView(dot(a), params(dp(8), dp(8)).apply { rightMargin = dp(3) })
            addView(dot(b), params(dp(8), dp(8)))
        }
        return LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            addView(dotRow(kindColor("i32"), kindColor("f32")), params(WRAP, WRAP).apply { bottomMargin = dp(3) })
            addView(dotRow(kindColor("f64"), kindColor("i16")), params(WRAP, WRAP))
        }
    }

    private fun setTarget(name: String?) {
        tvTarget.text = name ?: "not attached"
        tvTarget.setTextColor(if (name != null) COLOR_TEXT else COLOR_MUTED)
        dotTarget.background = GradientDrawable().apply {
            shape = GradientDrawable.OVAL
            if (name != null) setColor(COLOR_TEXT) else { setColor(0); setStroke(dp(1), COLOR_MUTED) }
        }
    }

    private fun segmented(labels: List<String>, initial: Int, onSelect: (Int) -> Unit): LinearLayout {
        val track = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            background = rounded(COLOR_WELL, 12)
            setPadding(dp(3), dp(3), dp(3), dp(3))
        }
        val cells = ArrayList<TextView>()
        fun paint(sel: Int) {
            cells.forEachIndexed { i, c ->
                c.setTextColor(if (i == sel) COLOR_TEXT else COLOR_MUTED)
                c.background = if (i == sel) outlined(COLOR_RAISED, COLOR_LINE, 9) else null
            }
        }
        labels.forEachIndexed { i, l ->
            val c = label(l, 12f, COLOR_MUTED, medium = true).apply {
                gravity = Gravity.CENTER
                setPadding(dp(2), dp(8), dp(2), dp(8))
                setOnClickListener { releaseFocus(); paint(i); onSelect(i) }
            }
            cells.add(c)
            track.addView(c, params(0, WRAP, 1f))
        }
        paint(initial)
        return track
    }

    private fun status(s: String) {
        tvStatus.text = s
        tvStatus.setTextColor(if (s.contains("ERR")) COLOR_ERR else COLOR_MUTED)
        if (s.contains("(detached)")) setTarget(null)  // the scanner dropped the target because it exited
    }

    private fun showEmpty(msg: String) {
        results.removeAllViews()
        results.addView(
            label(msg, 12f, COLOR_MUTED).apply {
                gravity = Gravity.CENTER
                setPadding(dp(12), dp(36), dp(12), dp(36))
            },
            params(MATCH, WRAP),
        )
    }

    private fun run(cmd: String, done: (List<String>) -> Unit) {
        runCatching { worker.execute { val r = scanner.command(cmd); ui.post { if (panel != null) done(r) } } }
    }

    private fun buildPanel() {
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = outlined(COLOR_INK, COLOR_LINE, 22)
            setPadding(dp(14), dp(12), dp(14), dp(14))
        }
        val body = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }

        // header: the cell mark and name are the drag handle; the line under the name shows the attached game
        dotTarget = View(this)
        tvTarget = label("", 11f, COLOR_MUTED)
        val targetLine = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            addView(dotTarget, params(dp(7), dp(7)).apply { rightMargin = dp(6) })
            addView(tvTarget)
        }
        val titleCol = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            addView(label("MemEdit", 17f, COLOR_TEXT, medium = true))
            addView(targetLine, params(WRAP, WRAP).apply { topMargin = dp(1) })
        }
        val handle = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(2), dp(4), dp(4), dp(4))
            addView(logoMark(), params(WRAP, WRAP).apply { rightMargin = dp(12) })
            addView(titleCol)
        }
        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            addView(handle, params(0, WRAP, 1f))
            addView(iconBtn("–") { body.visibility = if (body.visibility == View.VISIBLE) View.GONE else View.VISIBLE },
                params(dp(34), dp(34)).apply { rightMargin = dp(6) })
            addView(iconBtn("×") { stopSelf() }, params(dp(34), dp(34)))
        }
        var startX = 0; var startY = 0; var touchX = 0f; var touchY = 0f
        handle.setOnTouchListener { _, ev ->
            when (ev.action) {
                MotionEvent.ACTION_DOWN -> { startX = lp.x; startY = lp.y; touchX = ev.rawX; touchY = ev.rawY }
                MotionEvent.ACTION_MOVE -> {
                    lp.x = startX + (ev.rawX - touchX).toInt()
                    lp.y = startY + (ev.rawY - touchY).toInt()
                    wm.updateViewLayout(root, lp)
                }
            }
            true
        }
        root.addView(header)
        setTarget(null)

        // target
        etPkg = edit("package name, e.g. com.company.game")
        val bAttach = btn("Attach") {
            val pkg = etPkg.text.toString().trim()
            if (!Regex("[A-Za-z0-9._]+").matches(pkg)) { status("Enter a valid package name"); return@btn }
            status("Looking for $pkg…")
            run("FIND $pkg") { r ->
                val last = r.last()
                if (!last.startsWith("OK")) { status(last); return@run }
                val pid = last.split(" ")[1]
                run("ATTACH $pid") { a ->
                    scannedType = null; hitCount = 0; pageOffset = 0
                    tvPage.text = "0-0 / 0"
                    val ok = a.last().startsWith("OK")
                    setTarget(if (ok) "$pkg  pid $pid" else null)
                    showEmpty(if (ok) "Attached. Run a New scan." else "Not attached.")
                    status(a.last())
                }
            }
        }
        body.addView(fieldRow(etPkg, bAttach), topGap(10))

        // type strip: one tap per common type, the last cell opens the full picker
        val strip = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        typeTiles.clear()
        stripKeys.forEach { key ->
            val st = scanTypes.first { it.key == key }
            val tile = cell(st.code, st.color, false).apply {
                setOnClickListener { releaseFocus(); selectType(scanTypes.indexOfFirst { it.key == key }) }
            }
            typeTiles.add(tile)
            strip.addView(tile, params(0, dp(38), 1f).apply { setMargins(dp(2), 0, dp(2), 0) })
        }
        moreTile = cell("···", COLOR_MUTED, false).apply { setOnClickListener { releaseFocus(); showTypePicker() } }
        strip.addView(moreTile, params(0, dp(38), 1f).apply { setMargins(dp(2), 0, dp(2), 0) })
        body.addView(strip, topGap(12))

        // scan
        etValue = edit("", monoFont = true)
        body.addView(etValue, topGap())
        body.addView(segmented(listOf("equals", "changed", "same", "up", "down"), modeIdx) { modeIdx = it }, topGap())
        val bNew = btn("New scan", BtnStyle.PRIMARY) {
            val t = scanTypes[typeIdx].key
            val cmd = scanCommand(t, etValue.text.toString())
            if (cmd == null) { status(inputProblem(t)); return@btn }
            status("Scanning…")
            run(cmd) { r ->
                val last = r.last()
                if (!last.startsWith("OK")) { status(last); return@run }
                scannedType = t; pageOffset = 0
                hitCount = last.split(" ")[1].toIntOrNull() ?: 0
                status("Hits: $hitCount" + if (last.endsWith("truncated")) " (truncated, narrow with a Next scan)" else "")
                refresh()
            }
        }
        val bNext = btn("Next scan") {
            val t = scannedType
            if (t == null) { status("Run a New scan first"); return@btn }
            val m = modes[modeIdx]
            // Byte sequences re-check the original pattern on eq, so they need no value.
            val cmd = when {
                m != "eq" -> "NEXT $m"
                t in sequenceKeys -> "NEXT eq"
                else -> encodeArg(t, etValue.text.toString(), allowWildcards = false)?.let { "NEXT eq $it" }
            }
            if (cmd == null) { status("Enter a value for eq"); return@btn }
            status("Filtering…")
            run(cmd) { r ->
                val last = r.last()
                if (!last.startsWith("OK")) { status(last); return@run }
                hitCount = last.split(" ")[1].toIntOrNull() ?: 0
                pageOffset = 0
                status("Hits: $hitCount")
                refresh()
            }
        }
        body.addView(hrow(bNew, bNext), topGap())
        tvStatus = label("", 12f, COLOR_MUTED).apply { setPadding(dp(4), 0, dp(4), 0) }
        body.addView(tvStatus, topGap(10))

        // results, with the pager on the line above
        tvPage = mono("0-0 / 0", 11f, COLOR_MUTED)
        val pager = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(4), 0, 0, 0)
            addView(tvPage, params(0, WRAP, 1f))
            addView(iconBtn("‹", 15) { pageOffset = maxOf(0, pageOffset - pageSize); refresh() },
                params(dp(30), dp(30)).apply { leftMargin = dp(6) })
            addView(iconBtn("›", 15) { if (pageOffset + pageSize < hitCount) pageOffset += pageSize; refresh() },
                params(dp(30), dp(30)).apply { leftMargin = dp(6) })
            addView(iconBtn("↻", 15) { refresh() }, params(dp(30), dp(30)).apply { leftMargin = dp(6) })
        }
        body.addView(pager, topGap(6))
        results = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        showEmpty("Attach to a game, then run a New scan.")
        body.addView(
            ScrollView(this).apply {
                background = outlined(COLOR_WELL, COLOR_LINE, 16)
                addView(results)
            },
            params(MATCH, dp(210)).apply { topMargin = dp(6) },
        )

        // write
        etSet = edit("value for Set / Freeze", monoFont = true)
        body.addView(fieldRow(etSet, btn("Unfreeze all") {
            run("UNFREEZEALL") { status(it.last()); refresh() }
        }), topGap(10))

        root.addView(body, params(MATCH, WRAP).apply { topMargin = dp(6) })
        panel = root
        selectType(typeIdx)

        lp = WindowManager.LayoutParams(
            dp(340), WindowManager.LayoutParams.WRAP_CONTENT,
            WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY,
            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE,
            PixelFormat.TRANSLUCENT,
        ).apply {
            gravity = Gravity.TOP or Gravity.START
            x = dp(8); y = dp(60)
            softInputMode = WindowManager.LayoutParams.SOFT_INPUT_ADJUST_PAN
        }
        wm.addView(root, lp)
        status("Starting scanner…")
    }

    private fun refresh() {
        if (scannedType == null) return
        run("LIST $pageOffset $pageSize") { r ->
            results.removeAllViews()
            var rows = 0
            for (l in r) {
                if (!l.startsWith("H ")) continue
                // H <addr> <kind> <F|U> <value>; the value is the rest of the line
                val p = l.split(" ", limit = 5)
                if (p.size < 5) continue
                val addr = p[1]; val kind = p[2]; val frozen = p[3] == "F"; val value = p[4]
                val color = kindColor(kind)
                if (rows > 0) {
                    // divider inset past the cell, so the cells read as one column
                    results.addView(
                        View(this).apply { setBackgroundColor(COLOR_LINE) },
                        params(MATCH, dp(1)).apply { leftMargin = dp(58) },
                    )
                }
                rows++
                val tile = cell(kindCode(kind), color, false, 11f).apply {
                    if (frozen) background = outlined(tint(color, 0x24), COLOR_TEXT, 7)
                }
                val meta = LinearLayout(this).apply {
                    orientation = LinearLayout.HORIZONTAL
                    addView(mono(addr, 10f, COLOR_MUTED))
                    if (frozen) addView(label("frozen", 10f, COLOR_TEXT, medium = true), params(WRAP, WRAP).apply { leftMargin = dp(8) })
                }
                val texts = LinearLayout(this).apply {
                    orientation = LinearLayout.VERTICAL
                    addView(mono(value, 15f, color))
                    addView(meta, params(WRAP, WRAP).apply { topMargin = dp(1) })
                }
                val line = LinearLayout(this).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                    setPadding(dp(10), dp(8), dp(8), dp(8))
                }
                line.addView(tile, params(dp(38), dp(38)).apply { rightMargin = dp(10) })
                line.addView(texts, params(0, WRAP, 1f))
                // Set and Freeze encode the Set field for this hit's own kind (matters for Auto and the two-encoding text scan).
                fun setArg(): String? {
                    val a = encodeArg(kind, etSet.text.toString(), allowWildcards = false)
                    if (a == null) status("The Set value does not fit type $kind")
                    return a
                }
                line.addView(smallBtn("Set") {
                    val a = setArg() ?: return@smallBtn
                    run("WRITE $addr $kind $a") { w -> status(w.last()); refresh() }
                }, params(WRAP, WRAP).apply { leftMargin = dp(6) })
                line.addView(smallBtn(if (frozen) "Unfreeze" else "Freeze", if (frozen) BtnStyle.ACTIVE else BtnStyle.SECONDARY) {
                    if (frozen) {
                        run("UNFREEZE $addr") { w -> status(w.last()); refresh() }
                    } else {
                        val a = setArg() ?: return@smallBtn
                        run("FREEZE $addr $kind $a") { w -> status(w.last()); refresh() }
                    }
                }, params(WRAP, WRAP).apply { leftMargin = dp(6) })
                results.addView(line)
            }
            if (rows == 0) showEmpty(if (hitCount == 0) "No matches." else "Nothing on this page.")
            val end = minOf(pageOffset + pageSize, hitCount)
            tvPage.text = "${if (hitCount == 0) 0 else pageOffset + 1}-$end / $hitCount"
            val last = r.last()
            if (last.startsWith("ERR")) status(last)
        }
    }

    // ---- full type picker: grouped list over a dimmed full-screen overlay; each row carries its type cell ----
    private fun groupOf(key: String) = when (key) {
        "utf8", "utf16", "hex", "textall" -> "Text and bytes"
        "arm32", "thumb", "arm64" -> "Instructions"
        else -> "Numbers"
    }

    private fun showTypePicker() {
        if (typeDialog != null) return
        val list = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        var lastGroup = ""
        scanTypes.forEachIndexed { i, t ->
            val group = groupOf(t.key)
            if (group != lastGroup) {
                lastGroup = group
                list.addView(
                    label(group, 11f, COLOR_MUTED, medium = true),
                    params(MATCH, WRAP).apply { setMargins(dp(6), dp(if (i == 0) 0 else 12), dp(6), dp(4)) },
                )
            }
            val selected = i == typeIdx
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setPadding(dp(8), dp(7), dp(10), dp(7))
                background = if (selected) outlined(tint(t.color, 0x1A), tint(t.color, 0x66), 14) else null
                setOnClickListener { selectType(i); closeTypePicker() }
            }
            row.addView(cell(t.code, t.color, selected), params(dp(42), dp(34)).apply { rightMargin = dp(12) })
            val texts = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                addView(label(t.label, 14f, t.color, medium = true))
                addView(label(t.range, 11f, COLOR_MUTED))
            }
            row.addView(texts, params(0, WRAP, 1f))
            list.addView(row, params(MATCH, WRAP).apply { setMargins(0, dp(2), 0, dp(2)) })
        }
        val card = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = outlined(COLOR_INK, COLOR_LINE, 24)
            setPadding(dp(14), dp(14), dp(14), dp(14))
            isClickable = true  // taps on the card must not reach the dimmed background
        }
        card.addView(label("Value type", 16f, COLOR_TEXT, medium = true), params(WRAP, WRAP).apply { setMargins(dp(4), 0, 0, dp(10)) })
        card.addView(ScrollView(this).apply { addView(list) }, params(MATCH, 0, 1f))
        card.addView(btn("Cancel") { closeTypePicker() }, topGap(10))
        val dim = FrameLayout(this).apply {
            setBackgroundColor(0xB3000000.toInt())
            setOnClickListener { closeTypePicker() }
        }
        val cardHeight = (resources.displayMetrics.heightPixels * 0.82f).toInt()
        dim.addView(card, FrameLayout.LayoutParams(dp(310), cardHeight, Gravity.CENTER))
        val dlp = WindowManager.LayoutParams(
            WindowManager.LayoutParams.MATCH_PARENT, WindowManager.LayoutParams.MATCH_PARENT,
            WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY,
            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
            PixelFormat.TRANSLUCENT,
        )
        wm.addView(dim, dlp)
        typeDialog = dim
    }

    private fun closeTypePicker() {
        typeDialog?.let { runCatching { wm.removeView(it) } }
        typeDialog = null
    }
}

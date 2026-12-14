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
import android.text.SpannableStringBuilder
import android.text.Spanned
import android.text.style.ForegroundColorSpan
import android.text.style.StyleSpan
import android.text.style.TypefaceSpan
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
private class ScanType(val key: String, val label: String, val range: String, val hint: String, val color: Int)

private const val HINT_NUMBER = "number to search"
private const val HINT_TEXT = "text to search"
private const val HINT_HEX = "hex bytes, ?? = any byte, e.g. 48 65 ?? 6C"
private const val HINT_INSN = "instruction bytes in memory order, hex"

private val scanTypes = listOf(
    ScanType("auto", "Auto", "every number type that fits the value (slow)", HINT_NUMBER, 0xFFCFD8DC.toInt()),
    ScanType("i32", "Dword", "-2,147,483,648 to 4,294,967,295", HINT_NUMBER, 0xFF4FC3F7.toInt()),
    ScanType("f32", "Float", "32-bit float", HINT_NUMBER, 0xFFFF8A65.toInt()),
    ScanType("f64", "Double", "64-bit float", HINT_NUMBER, 0xFFFFD54F.toInt()),
    ScanType("i16", "Word", "-32,768 to 65,535", HINT_NUMBER, 0xFF81C784.toInt()),
    ScanType("i8", "Byte", "-128 to 255", HINT_NUMBER, 0xFFF48FB1.toInt()),
    ScanType("i64", "Qword", "64-bit integer", HINT_NUMBER, 0xFF82A8FF.toInt()),
    ScanType("xor", "Xor", "two adjacent dwords, value = first xor second", HINT_NUMBER, 0xFFB39DDB.toInt()),
    ScanType("utf8", "Text UTF-8", "text as UTF-8 bytes", HINT_TEXT, 0xFFFFB74D.toInt()),
    ScanType("utf16", "Text UTF-16LE", "text as UTF-16LE bytes", HINT_TEXT, 0xFFDCE775.toInt()),
    ScanType("hex", "HEX", "raw bytes, ?? matches any byte", HINT_HEX, 0xFFE0E0E0.toInt()),
    ScanType("textall", "Text UTF-8 + UTF-16LE", "the text in both encodings in one scan", HINT_TEXT, 0xFFBCAAA4.toInt()),
    ScanType("arm32", "ARM (x32)", "4-byte instruction encoding, hex", HINT_INSN, 0xFF4DD0E1.toInt()),
    ScanType("thumb", "Thumb", "2 or 4-byte instruction encoding, hex", HINT_INSN, 0xFF26A69A.toInt()),
    ScanType("arm64", "ARM (x64)", "4-byte instruction encoding, hex", HINT_INSN, 0xFF80DEEA.toInt()),
)

// Panel palette. Value types are colour coded: numbers use distinct hues, text is warm, instructions are teal.
private val COLOR_BTN = 0xFF3C3C3C.toInt()
private val COLOR_ACCENT = 0xFF2F6DA3.toInt()
private val COLOR_CLOSE = 0xFF8A3B3B.toInt()
private val COLOR_FIELD = 0xFF151515.toInt()
private val COLOR_DIVIDER = 0xFF262626.toInt()
private val COLOR_MUTED = 0xFF9A9A9A.toInt()
private val COLOR_ERR = 0xFFFF8A80.toInt()
private val COLOR_OK = 0xFF81C784.toInt()
private val COLOR_FROZEN = 0xFF80D8FF.toInt()
private val COLOR_FROZEN_BTN = 0xFF2C5A73.toInt()
private val COLOR_WHITE = 0xFFFFFFFF.toInt()

private fun kindColor(key: String) = scanTypes.firstOrNull { it.key == key }?.color ?: COLOR_MUTED
private fun kindLabel(key: String) = scanTypes.firstOrNull { it.key == key }?.label ?: key

/** Appends [text] in [color]; returns the builder so calls chain. */
private fun SpannableStringBuilder.part(text: String, color: Int, bold: Boolean = false, mono: Boolean = false): SpannableStringBuilder {
    if (text.isEmpty()) return this
    val start = length
    append(text)
    setSpan(ForegroundColorSpan(color), start, length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
    if (bold) setSpan(StyleSpan(Typeface.BOLD), start, length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
    if (mono) setSpan(TypefaceSpan("monospace"), start, length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
    return this
}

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

    private fun btn(text: CharSequence, fill: Int = COLOR_BTN, onClick: (Button) -> Unit) = Button(this).apply {
        this.text = text
        isAllCaps = false
        textSize = 12f
        minHeight = 0
        minimumHeight = 0
        minWidth = 0
        minimumWidth = 0
        setTextColor(COLOR_WHITE)
        background = RippleDrawable(ColorStateList.valueOf(0x44FFFFFF), rounded(fill, 6), rounded(COLOR_WHITE, 6))
        setPadding(dp(10), dp(8), dp(10), dp(8))
        setOnClickListener { releaseFocus(); onClick(this) }
    }

    private fun edit(hint: String) = EditText(this).apply {
        this.hint = hint
        setHintTextColor(0xFF777777.toInt())
        setTextColor(COLOR_WHITE)
        textSize = 13f
        isSingleLine = true
        background = rounded(COLOR_FIELD, 6)
        setPadding(dp(10), dp(8), dp(10), dp(8))
        setOnTouchListener { _, ev ->
            if (ev.action == MotionEvent.ACTION_DOWN) acquireFocus()
            false
        }
    }

    private fun text(s: String) = TextView(this).apply {
        text = s
        textSize = 12f
        setTextColor(0xFFDDDDDD.toInt())
    }

    private fun gap() = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT)
        .apply { setMargins(dp(2), dp(3), dp(2), dp(3)) }

    private fun smallGap() = LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT)
        .apply { setMargins(dp(3), 0, 0, 0) }

    private fun row(vararg views: View) = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        views.forEach { v ->
            addView(v, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply { setMargins(dp(2), dp(2), dp(2), dp(2)) })
        }
    }

    private fun status(s: String) {
        tvStatus.text = s
        tvStatus.setTextColor(
            when {
                s.contains("ERR") -> COLOR_ERR
                s == "Root scanner ready" -> COLOR_OK
                else -> COLOR_MUTED
            }
        )
    }

    private fun showEmpty(msg: String) {
        results.removeAllViews()
        results.addView(
            text(msg).apply {
                setTextColor(COLOR_MUTED)
                gravity = Gravity.CENTER
                setPadding(dp(8), dp(28), dp(8), dp(28))
            },
            LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT),
        )
    }

    private fun typeButtonText(): CharSequence {
        val t = scanTypes[typeIdx]
        return SpannableStringBuilder().part("type  ", COLOR_MUTED).part("● ", t.color).part(t.label, t.color, bold = true)
    }

    private fun run(cmd: String, done: (List<String>) -> Unit) {
        runCatching { worker.execute { val r = scanner.command(cmd); ui.post { if (panel != null) done(r) } } }
    }

    private fun buildPanel() {
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = rounded(0xF2202020.toInt(), 12).apply { setStroke(dp(1), 0xFF3A3A3A.toInt()) }
            setPadding(dp(8), dp(8), dp(8), dp(8))
        }
        val body = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }

        // header: drag handle, collapse, close
        val title = text("").apply {
            textSize = 13f
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(4), dp(8), dp(4), dp(8))
            this.text = SpannableStringBuilder().part("MemEdit", COLOR_WHITE, bold = true).part("   drag to move", COLOR_MUTED)
        }
        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            addView(title, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
            addView(btn("–") { body.visibility = if (body.visibility == View.VISIBLE) View.GONE else View.VISIBLE }, smallGap())
            addView(btn("X", fill = COLOR_CLOSE) { stopSelf() }, smallGap())
        }
        var startX = 0; var startY = 0; var touchX = 0f; var touchY = 0f
        title.setOnTouchListener { _, ev ->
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

        // attach
        etPkg = edit("package name, e.g. com.company.game")
        body.addView(etPkg, gap())
        body.addView(btn("Attach") {
            val pkg = etPkg.text.toString().trim()
            if (!Regex("[A-Za-z0-9._]+").matches(pkg)) { status("Enter a valid package name"); return@btn }
            status("Looking for $pkg…")
            run("FIND $pkg") { r ->
                val last = r.last()
                if (!last.startsWith("OK")) { status(last); return@run }
                run("ATTACH ${last.split(" ")[1]}") { a ->
                    scannedType = null; hitCount = 0; pageOffset = 0
                    tvPage.text = "0-0 / 0"
                    showEmpty(if (a.last().startsWith("OK")) "Attached. Run a New scan." else "Not attached.")
                    status(a.last())
                }
            }
        }, gap())

        // scan controls
        etValue = edit("value to search")
        body.addView(etValue, gap())
        val bType = btn(typeButtonText()) { b ->
            showTypePicker {
                b.text = typeButtonText()
                etValue.hint = scanTypes[typeIdx].hint
            }
        }
        etValue.hint = scanTypes[typeIdx].hint
        val bNew = btn("New scan", fill = COLOR_ACCENT) {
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
        body.addView(row(bType, bNew))

        val bMode = btn("mode: ${modes[0]}") { b -> modeIdx = (modeIdx + 1) % modes.size; b.text = "mode: ${modes[modeIdx]}" }
        val bNext = btn("Next scan", fill = COLOR_ACCENT) {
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
        body.addView(row(bMode, bNext))

        tvStatus = text("Starting scanner…").apply {
            setTextColor(COLOR_MUTED)
            setPadding(dp(4), dp(2), dp(4), dp(2))
        }
        body.addView(tvStatus, gap())

        // results
        results = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        showEmpty("Attach to a game, then run a New scan.")
        body.addView(
            ScrollView(this).apply {
                background = rounded(COLOR_FIELD, 8)
                addView(results)
            },
            LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(210)).apply { setMargins(dp(2), dp(3), dp(2), dp(3)) },
        )

        tvPage = text("0-0 / 0").apply { gravity = Gravity.CENTER }
        body.addView(row(
            btn("◀") { pageOffset = maxOf(0, pageOffset - pageSize); refresh() },
            tvPage,
            btn("▶") { if (pageOffset + pageSize < hitCount) pageOffset += pageSize; refresh() },
            btn("Refresh") { refresh() },
        ))

        etSet = edit("value for Set / Freeze")
        body.addView(etSet, gap())
        body.addView(btn("Unfreeze all") {
            run("UNFREEZEALL") { status(it.last()); refresh() }
        }, gap())

        root.addView(body, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(4) })
        panel = root

        lp = WindowManager.LayoutParams(
            dp(330), WindowManager.LayoutParams.WRAP_CONTENT,
            WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY,
            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE,
            PixelFormat.TRANSLUCENT,
        ).apply {
            gravity = Gravity.TOP or Gravity.START
            x = dp(8); y = dp(60)
            softInputMode = WindowManager.LayoutParams.SOFT_INPUT_ADJUST_PAN
        }
        wm.addView(root, lp)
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
                    results.addView(
                        View(this).apply { setBackgroundColor(COLOR_DIVIDER) },
                        LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(1)),
                    )
                }
                rows++
                // first line: address and type tag, second line: the value, both coloured by type
                val info = text("").apply {
                    textSize = 11f
                    this.text = SpannableStringBuilder()
                        .part(addr, COLOR_MUTED, mono = true)
                        .part("  ${kindLabel(kind)}", color, bold = true)
                        .part(if (frozen) "  frozen" else "", COLOR_FROZEN)
                }
                val valueView = text(value).apply {
                    textSize = 14f
                    setTextColor(color)
                    typeface = Typeface.MONOSPACE
                }
                val left = LinearLayout(this).apply {
                    orientation = LinearLayout.VERTICAL
                    addView(info)
                    addView(valueView)
                }
                val line = LinearLayout(this).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                    setPadding(dp(6), dp(5), dp(4), dp(5))
                }
                line.addView(left, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
                // Set and Freeze encode the Set field for this hit's own kind (matters for Auto and the two-encoding text scan).
                fun setArg(): String? {
                    val a = encodeArg(kind, etSet.text.toString(), allowWildcards = false)
                    if (a == null) status("The Set value does not fit type $kind")
                    return a
                }
                line.addView(btn("Set") {
                    val a = setArg() ?: return@btn
                    run("WRITE $addr $kind $a") { w -> status(w.last()); refresh() }
                }, smallGap())
                line.addView(btn(if (frozen) "Unfrz" else "Frz", fill = if (frozen) COLOR_FROZEN_BTN else COLOR_BTN) {
                    if (frozen) {
                        run("UNFREEZE $addr") { w -> status(w.last()); refresh() }
                    } else {
                        val a = setArg() ?: return@btn
                        run("FREEZE $addr $kind $a") { w -> status(w.last()); refresh() }
                    }
                }, smallGap())
                results.addView(line)
            }
            if (rows == 0) showEmpty(if (hitCount == 0) "No matches." else "Nothing on this page.")
            val end = minOf(pageOffset + pageSize, hitCount)
            tvPage.text = "${if (hitCount == 0) 0 else pageOffset + 1}-$end / $hitCount"
            val last = r.last()
            if (last.startsWith("ERR")) status(last)
        }
    }

    // ---- value type picker: a centered card over a dimmed full-screen overlay, rows coloured by type ----
    private fun showTypePicker(onPicked: () -> Unit) {
        if (typeDialog != null) return
        val list = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        scanTypes.forEachIndexed { i, t ->
            val selected = i == typeIdx
            val tint = (t.color and 0x00FFFFFF) or 0x33000000
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setPadding(dp(10), dp(9), dp(10), dp(9))
                background = if (selected) rounded(tint, 8) else null
                setOnClickListener { typeIdx = i; closeTypePicker(); onPicked() }
            }
            row.addView(
                text(if (selected) "●" else "○").apply { textSize = 18f; setTextColor(t.color) },
                LinearLayout.LayoutParams(dp(26), LinearLayout.LayoutParams.WRAP_CONTENT),
            )
            val labels = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
            labels.addView(text(t.label).apply {
                textSize = 15f
                setTextColor(t.color)
                if (selected) typeface = Typeface.DEFAULT_BOLD
            })
            labels.addView(text(t.range).apply { textSize = 11f; setTextColor(COLOR_MUTED) })
            row.addView(labels, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
            list.addView(
                row,
                LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT)
                    .apply { setMargins(0, dp(2), 0, dp(2)) },
            )
        }
        val card = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = rounded(0xFF262626.toInt(), 12).apply { setStroke(dp(1), 0xFF3A3A3A.toInt()) }
            setPadding(dp(10), dp(10), dp(10), dp(10))
            isClickable = true  // taps on the card must not reach the dimmed background
        }
        card.addView(text("").apply {
            textSize = 15f
            setPadding(dp(4), 0, dp(4), dp(8))
            this.text = SpannableStringBuilder().part("Value type", COLOR_WHITE, bold = true)
        })
        card.addView(ScrollView(this).apply { addView(list) }, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f))
        card.addView(btn("Cancel") { closeTypePicker() }, gap())
        val dim = FrameLayout(this).apply {
            setBackgroundColor(0x99000000.toInt())
            setOnClickListener { closeTypePicker() }
        }
        val cardHeight = (resources.displayMetrics.heightPixels * 0.8f).toInt()
        dim.addView(card, FrameLayout.LayoutParams(dp(300), cardHeight, Gravity.CENTER))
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

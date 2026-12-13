package dev.ixxx.memedit

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.graphics.PixelFormat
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
private class ScanType(val key: String, val label: String, val range: String, val hint: String)

private const val HINT_NUMBER = "number to search"
private const val HINT_TEXT = "text to search"
private const val HINT_HEX = "hex bytes, ?? = any byte, e.g. 48 65 ?? 6C"
private const val HINT_INSN = "instruction bytes in memory order, hex"

private val scanTypes = listOf(
    ScanType("auto", "Auto", "every number type that fits the value (slow)", HINT_NUMBER),
    ScanType("i32", "Dword", "-2,147,483,648 to 4,294,967,295", HINT_NUMBER),
    ScanType("f32", "Float", "32-bit float", HINT_NUMBER),
    ScanType("f64", "Double", "64-bit float", HINT_NUMBER),
    ScanType("i16", "Word", "-32,768 to 65,535", HINT_NUMBER),
    ScanType("i8", "Byte", "-128 to 255", HINT_NUMBER),
    ScanType("i64", "Qword", "64-bit integer", HINT_NUMBER),
    ScanType("xor", "Xor", "two adjacent dwords, value = first xor second", HINT_NUMBER),
    ScanType("utf8", "Text UTF-8", "text as UTF-8 bytes", HINT_TEXT),
    ScanType("utf16", "Text UTF-16LE", "text as UTF-16LE bytes", HINT_TEXT),
    ScanType("hex", "HEX", "raw bytes, ?? matches any byte", HINT_HEX),
    ScanType("textall", "Text UTF-8 + UTF-16LE", "the text in both encodings in one scan", HINT_TEXT),
    ScanType("arm32", "ARM (x32)", "4-byte instruction encoding, hex", HINT_INSN),
    ScanType("thumb", "Thumb", "2 or 4-byte instruction encoding, hex", HINT_INSN),
    ScanType("arm64", "ARM (x64)", "4-byte instruction encoding, hex", HINT_INSN),
)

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
    private fun btn(text: String, onClick: (Button) -> Unit) = Button(this).apply {
        this.text = text
        isAllCaps = false
        textSize = 12f
        minHeight = 0
        minimumHeight = 0
        minWidth = 0
        minimumWidth = 0
        setTextColor(0xFFFFFFFF.toInt())
        setBackgroundColor(0xFF444444.toInt())
        setPadding(dp(8), dp(6), dp(8), dp(6))
        setOnClickListener { releaseFocus(); onClick(this) }
    }

    private fun edit(hint: String) = EditText(this).apply {
        this.hint = hint
        setHintTextColor(0xFF888888.toInt())
        setTextColor(0xFFFFFFFF.toInt())
        textSize = 13f
        isSingleLine = true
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

    private fun row(vararg views: View) = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        views.forEach { addView(it, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)) }
    }

    private fun status(s: String) { tvStatus.text = s }

    private fun run(cmd: String, done: (List<String>) -> Unit) {
        runCatching { worker.execute { val r = scanner.command(cmd); ui.post { if (panel != null) done(r) } } }
    }

    private fun buildPanel() {
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(0xEE202020.toInt())
            setPadding(dp(6), dp(6), dp(6), dp(6))
        }
        val body = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }

        // header: drag handle, collapse, close
        val title = text("MemEdit  (drag here)").apply { textSize = 13f }
        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            addView(title, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
            addView(btn("–") { body.visibility = if (body.visibility == View.VISIBLE) View.GONE else View.VISIBLE })
            addView(btn("X") { stopSelf() })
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
        body.addView(etPkg)
        body.addView(btn("Attach") {
            val pkg = etPkg.text.toString().trim()
            if (!Regex("[A-Za-z0-9._]+").matches(pkg)) { status("Enter a valid package name"); return@btn }
            status("Looking for $pkg…")
            run("FIND $pkg") { r ->
                val last = r.last()
                if (!last.startsWith("OK")) { status(last); return@run }
                run("ATTACH ${last.split(" ")[1]}") { a ->
                    scannedType = null; hitCount = 0; pageOffset = 0; results.removeAllViews()
                    status(a.last())
                }
            }
        })

        // scan controls
        etValue = edit("value to search")
        body.addView(etValue)
        val bType = btn("type: ${scanTypes[typeIdx].label}") { b ->
            showTypePicker {
                b.text = "type: ${scanTypes[typeIdx].label}"
                etValue.hint = scanTypes[typeIdx].hint
            }
        }
        etValue.hint = scanTypes[typeIdx].hint
        val bNew = btn("New scan") {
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
        body.addView(row(bMode, bNext))

        tvStatus = text("Starting scanner…")
        body.addView(tvStatus)

        // results
        results = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        body.addView(ScrollView(this).apply { addView(results) }, LinearLayout.LayoutParams(-1, dp(200)))

        tvPage = text("")
        body.addView(row(
            btn("◀") { pageOffset = maxOf(0, pageOffset - pageSize); refresh() },
            tvPage,
            btn("▶") { if (pageOffset + pageSize < hitCount) pageOffset += pageSize; refresh() },
            btn("Refresh") { refresh() },
        ))

        etSet = edit("value for Set / Freeze")
        body.addView(etSet)
        body.addView(btn("Unfreeze all") {
            run("UNFREEZEALL") { status(it.last()); refresh() }
        })

        root.addView(body)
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
            for (l in r) {
                if (!l.startsWith("H ")) continue
                // H <addr> <kind> <F|U> <value>; the value is the rest of the line
                val p = l.split(" ", limit = 5)
                if (p.size < 5) continue
                val addr = p[1]; val kind = p[2]; val frozen = p[3] == "F"; val value = p[4]
                val line = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
                line.addView(text("$addr $kind = $value" + if (frozen) " [F]" else ""),
                    LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
                // Set and Freeze encode the Set field for this hit's own kind (matters for Auto and the two-encoding text scan).
                fun setArg(): String? {
                    val a = encodeArg(kind, etSet.text.toString(), allowWildcards = false)
                    if (a == null) status("The Set value does not fit type $kind")
                    return a
                }
                line.addView(btn("Set") {
                    val a = setArg() ?: return@btn
                    run("WRITE $addr $kind $a") { w -> status(w.last()); refresh() }
                })
                line.addView(btn(if (frozen) "Unfrz" else "Frz") {
                    if (frozen) {
                        run("UNFREEZE $addr") { w -> status(w.last()); refresh() }
                    } else {
                        val a = setArg() ?: return@btn
                        run("FREEZE $addr $kind $a") { w -> status(w.last()); refresh() }
                    }
                })
                results.addView(line)
            }
            val end = minOf(pageOffset + pageSize, hitCount)
            tvPage.text = "${if (hitCount == 0) 0 else pageOffset + 1}-$end / $hitCount"
            val last = r.last()
            if (last.startsWith("ERR")) status(last)
        }
    }

    // ---- value type picker: a centered list over a dimmed full-screen overlay ----
    private fun showTypePicker(onPicked: () -> Unit) {
        if (typeDialog != null) return
        val list = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        scanTypes.forEachIndexed { i, t ->
            val selected = i == typeIdx
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(dp(8), dp(8), dp(8), dp(8))
                if (selected) setBackgroundColor(0xFF3A3A3A.toInt())
                setOnClickListener { typeIdx = i; closeTypePicker(); onPicked() }
            }
            row.addView(text("${if (selected) "●" else "○"}  ${t.label}").apply {
                textSize = 14f
                setTextColor(if (selected) 0xFFFFFFFF.toInt() else 0xFFDDDDDD.toInt())
            })
            row.addView(text(t.range).apply {
                setTextColor(0xFF9A9A9A.toInt())
                setPadding(dp(22), 0, 0, 0)
            })
            list.addView(row)
        }
        val card = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(0xFF2A2A2A.toInt())
            setPadding(dp(8), dp(8), dp(8), dp(8))
            isClickable = true  // taps on the card must not reach the dimmed background
        }
        card.addView(text("Value type").apply { textSize = 14f })
        card.addView(ScrollView(this).apply { addView(list) }, LinearLayout.LayoutParams(-1, 0, 1f))
        card.addView(btn("Cancel") { closeTypePicker() })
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

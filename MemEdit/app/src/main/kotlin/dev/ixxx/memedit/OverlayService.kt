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
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import java.util.concurrent.Executors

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

    private val types = listOf("i32", "i64", "f32", "f64")
    private val modes = listOf("eq", "changed", "unchanged", "inc", "dec")
    private var typeIdx = 0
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
        val bType = btn("type: ${types[0]}") { b -> typeIdx = (typeIdx + 1) % types.size; b.text = "type: ${types[typeIdx]}" }
        val bNew = btn("New scan") {
            val t = types[typeIdx]
            val v = etValue.text.toString().trim()
            if (v.isEmpty()) { status("Enter a value"); return@btn }
            status("Scanning…")
            run("SCAN $t $v") { r ->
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
            if (scannedType == null) { status("Run a New scan first"); return@btn }
            val m = modes[modeIdx]
            val v = etValue.text.toString().trim()
            if (m == "eq" && v.isEmpty()) { status("Enter a value for eq"); return@btn }
            status("Filtering…")
            run(if (m == "eq") "NEXT eq $v" else "NEXT $m") { r ->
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
        val t = scannedType ?: return
        run("LIST $pageOffset $pageSize") { r ->
            results.removeAllViews()
            for (l in r) {
                if (!l.startsWith("H ")) continue
                val p = l.split(" ")
                if (p.size < 4) continue
                val addr = p[1]; val value = p[2]; val frozen = p[3] == "F"
                val line = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
                line.addView(text("$addr = $value" + if (frozen) " [F]" else ""),
                    LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
                line.addView(btn("Set") {
                    val v = etSet.text.toString().trim()
                    if (v.isEmpty()) { status("Enter a value in the Set field"); return@btn }
                    run("WRITE $addr $t $v") { w -> status(w.last()); refresh() }
                })
                line.addView(btn(if (frozen) "Unfrz" else "Frz") {
                    val v = etSet.text.toString().trim()
                    if (!frozen && v.isEmpty()) { status("Enter a value in the Set field"); return@btn }
                    run(if (frozen) "UNFREEZE $addr" else "FREEZE $addr $t $v") { w -> status(w.last()); refresh() }
                })
                results.addView(line)
            }
            val end = minOf(pageOffset + pageSize, hitCount)
            tvPage.text = "${if (hitCount == 0) 0 else pageOffset + 1}-$end / $hitCount"
            val last = r.last()
            if (last.startsWith("ERR")) status(last)
        }
    }
}

package dev.ixxx.memedit

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast

class MainActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val pad = (16 * resources.displayMetrics.density).toInt()
        val col = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(pad, pad, pad, pad)
        }
        col.addView(TextView(this).apply {
            text = "MemEdit: root memory editor for offline games.\n\n" +
                "1. Grant the overlay permission.\n2. Start the overlay.\n" +
                "3. Open your game, tap the panel, type its package name and press Attach."
            textSize = 15f
        })
        fun add(label: String, action: () -> Unit) = col.addView(Button(this).apply {
            text = label
            isAllCaps = false
            setOnClickListener { action() }
        })
        add("Grant overlay permission") {
            startActivity(Intent(Settings.ACTION_MANAGE_OVERLAY_PERMISSION, Uri.parse("package:$packageName")))
        }
        add("Start overlay") {
            if (!Settings.canDrawOverlays(this)) {
                Toast.makeText(this, "Grant the overlay permission first", Toast.LENGTH_LONG).show()
            } else {
                if (Build.VERSION.SDK_INT >= 33 &&
                    checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
                ) requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 1)
                startForegroundService(Intent(this, OverlayService::class.java))
            }
        }
        add("Stop overlay") { stopService(Intent(this, OverlayService::class.java)) }
        setContentView(col)
    }
}

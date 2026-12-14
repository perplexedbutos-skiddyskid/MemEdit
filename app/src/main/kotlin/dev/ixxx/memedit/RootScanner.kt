package dev.ixxx.memedit

import java.io.BufferedReader
import java.io.BufferedWriter
import java.io.IOException

/** Talks to the native scanner running under su. Each command returns lines ending with an "OK..." or "ERR..." line. */
class RootScanner(private val binPath: String) {
    @Volatile private var proc: Process? = null
    private var out: BufferedWriter? = null
    private var inp: BufferedReader? = null

    /** Starts the root process and returns the PING reply, or an ERR line. */
    @Synchronized
    fun start(): String {
        stop()
        return try {
            val p = ProcessBuilder("su", "-c", binPath).redirectErrorStream(true).start()
            proc = p
            out = p.outputStream.bufferedWriter()
            inp = p.inputStream.bufferedReader()
            command("PING").last()
        } catch (e: IOException) {
            "ERR su failed: ${e.message}"
        }
    }

    /**
     * Sends one command and returns its reply lines. Long scans stream "P <done> <total>" lines first; those are not part
     * of the returned list, they go to [onProgress] (called on the calling thread).
     */
    @Synchronized
    fun command(cmd: String, onProgress: ((Long, Long) -> Unit)? = null): List<String> {
        val w = out
        val r = inp
        if (w == null || r == null) return listOf("ERR scanner not started")
        require(!cmd.contains('\n') && !cmd.contains('\r'))
        return try {
            w.write(cmd)
            w.write("\n")
            w.flush()
            val lines = ArrayList<String>()
            while (true) {
                val line = r.readLine() ?: return lines + "ERR scanner process ended"
                if (line.startsWith("P ")) {
                    val p = line.split(' ')
                    val d = p.getOrNull(1)?.toLongOrNull()
                    val t = p.getOrNull(2)?.toLongOrNull()
                    if (d != null && t != null) onProgress?.invoke(d, t)
                    continue
                }
                lines.add(line)
                if (line.startsWith("OK") || line.startsWith("ERR")) return lines
            }
            @Suppress("UNREACHABLE_CODE")
            lines
        } catch (e: IOException) {
            listOf("ERR io: ${e.message}")
        }
    }

    /** Not synchronized on purpose: must be able to kill a scan that is still running. */
    fun stop() {
        try { out?.apply { write("QUIT\n"); flush() } } catch (_: IOException) {}
        proc?.destroyForcibly()
        proc = null
        out = null
        inp = null
    }
}

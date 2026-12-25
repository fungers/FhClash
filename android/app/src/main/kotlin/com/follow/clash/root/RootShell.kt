package com.follow.clash.root

import android.content.Context
import android.os.Process
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.concurrent.TimeUnit

object RootShell {
    const val WORK_DIR = "/data/adb/fhclash"
    const val BOOT_SCRIPT = "/data/adb/service.d/99-fhclash-root.sh"
    private const val DAEMON_LIB = "libfhclash_daemon.so"
    private const val DEFAULT_TIMEOUT_SEC = 10L

    data class CommandResult(
        val exitCode: Int,
        val stdout: String,
        val stderr: String,
    ) {
        val ok: Boolean get() = exitCode == 0
    }

    fun daemonPath(context: Context): String =
        File(context.applicationInfo.nativeLibraryDir, DAEMON_LIB).absolutePath

    fun execRoot(command: String, timeoutSec: Long = DEFAULT_TIMEOUT_SEC): CommandResult {
        val su = findSuBinary() ?: return CommandResult(127, "", "su not found")
        return try {
            val process = ProcessBuilder(su, "-c", command).start()
            val stdout = StringBuilder()
            val stderr = StringBuilder()
            val outThread = Thread { process.inputStream.bufferedReader().use { stdout.append(it.readText()) } }
            val errThread = Thread { process.errorStream.bufferedReader().use { stderr.append(it.readText()) } }
            outThread.start()
            errThread.start()
            val finished = process.waitFor(timeoutSec, TimeUnit.SECONDS)
            if (!finished) {
                process.destroyForcibly()
                return CommandResult(124, stdout.toString().trim(), "timeout")
            }
            outThread.join(1000)
            errThread.join(1000)
            CommandResult(process.exitValue(), stdout.toString().trim(), stderr.toString().trim())
        } catch (error: Exception) {
            CommandResult(1, "", error.message.orEmpty())
        }
    }

    fun hasRoot(): Boolean {
        val res = execRoot("id -u", timeoutSec = 5L)
        return res.ok && res.stdout.trim() == "0"
    }

    fun probe(context: Context): JSONObject {
        val bin = daemonPath(context)
        val res = execRoot("${shellQuote(bin)} probe", timeoutSec = 8L)
        return if (res.ok && res.stdout.startsWith("{")) {
            runCatching { JSONObject(res.stdout) }.getOrElse { defaultProbe() }
        } else {
            defaultProbe()
        }
    }

    fun status(context: Context): JSONObject {
        val bin = daemonPath(context)
        val res = execRoot("${shellQuote(bin)} status --work-dir ${shellQuote(WORK_DIR)}", timeoutSec = 8L)
        return if (res.ok && res.stdout.startsWith("{")) {
            runCatching { JSONObject(res.stdout) }.getOrElse { defaultStatus() }
        } else {
            defaultStatus()
        }
    }

    fun startDaemon(
        context: Context,
        mode: String,
        ipv6: Boolean,
        shareHotspot: Boolean,
        bypassPrivate: Boolean,
        appHome: String = "",
    ): Boolean {
        val bin = daemonPath(context)
        val appUid = Process.myUid()
        val args = buildList {
            add(shellQuote(bin))
            add("serve")
            add("--work-dir")
            add(shellQuote(WORK_DIR))
            add("--app-uid")
            add(appUid.toString())
            add("--mode")
            add(shellQuote(mode))
            if (ipv6) add("--ipv6")
            if (shareHotspot) add("--share-hotspot")
            if (!bypassPrivate) add("--no-bypass-private")
            if (appHome.isNotEmpty()) {
                add("--app-home")
                add(shellQuote(appHome))
            }
        }.joinToString(" ")
        val cmd = buildString {
            append("mkdir -p $WORK_DIR/run $WORK_DIR/logs $WORK_DIR/home && ")
            append("chmod 755 ${shellQuote(bin)} && ")
            append("nohup $args </dev/null >>$WORK_DIR/logs/daemon.log 2>&1 &")
        }
        if (!execRoot(cmd, timeoutSec = 10L).ok) return false
        repeat(25) {
            Thread.sleep(150)
            if (getRuntimeEndpoint() != null) return true
        }
        return status(context).optBoolean("running", false)
    }

    fun stopDaemon(context: Context): Boolean {
        val bin = daemonPath(context)
        return execRoot("${shellQuote(bin)} stop --work-dir ${shellQuote(WORK_DIR)}", timeoutSec = 12L).ok
    }

    fun cleanupRules(context: Context): Boolean {
        val bin = daemonPath(context)
        return execRoot("${shellQuote(bin)} cleanup", timeoutSec = 10L).ok
    }

    fun getRuntimeEndpoint(): JSONObject? {
        val res = execRoot("cat $WORK_DIR/run/runtime.json 2>/dev/null", timeoutSec = 5L)
        if (!res.ok || !res.stdout.startsWith("{")) return null
        return runCatching { JSONObject(res.stdout) }.getOrNull()
    }

    fun writeAccessControl(mode: String, uids: List<Int>): Boolean {
        val json = JSONObject().apply {
            put("mode", mode)
            put("uids", JSONArray(uids))
        }.toString()
        val encoded = shellQuote(json)
        val cmd = "mkdir -p $WORK_DIR/run && printf '%s' $encoded > $WORK_DIR/run/access_control.json"
        return execRoot(cmd, timeoutSec = 5L).ok
    }

    fun isBootAutoStartEnabled(): Boolean {
        val res = execRoot("[ -f $BOOT_SCRIPT ] && echo yes || echo no", timeoutSec = 5L)
        return res.ok && res.stdout.trim() == "yes"
    }

    fun setBootAutoStart(
        context: Context,
        enabled: Boolean,
        mode: String,
        ipv6: Boolean,
        shareHotspot: Boolean,
        bypassPrivate: Boolean,
        appHome: String = "",
    ): Boolean {
        if (!enabled) {
            return execRoot("rm -f $BOOT_SCRIPT", timeoutSec = 5L).ok
        }
        val bin = daemonPath(context)
        val appUid = Process.myUid()
        val flags = buildList {
            add("--work-dir")
            add(WORK_DIR)
            add("--app-uid")
            add(appUid.toString())
            add("--mode")
            add(mode)
            if (ipv6) add("--ipv6")
            if (shareHotspot) add("--share-hotspot")
            if (!bypassPrivate) add("--no-bypass-private")
            if (appHome.isNotEmpty()) {
                add("--app-home")
                add(shellQuote(appHome))
            }
        }.joinToString(" ")
        val script = """
            #!/system/bin/sh
            MODDIR=$WORK_DIR
            BIN=${shellQuote(bin)}
            [ -x "${'$'}BIN" ] || exit 0
            i=0
            while [ "${'$'}i" -lt 60 ]; do
              if ip -4 route show table main 2>/dev/null | grep -q '^default '; then
                break
              fi
              sleep 1
              i=${'$'}((i + 1))
            done
            mkdir -p "${'$'}MODDIR/run" "${'$'}MODDIR/logs" "${'$'}MODDIR/home"
            nohup "${'$'}BIN" serve $flags </dev/null >>"${'$'}MODDIR/logs/daemon.log" 2>&1 &
        """.trimIndent()
        val cmd = "mkdir -p /data/adb/service.d && printf '%s\\n' ${shellQuote(script)} > $BOOT_SCRIPT && chmod 755 $BOOT_SCRIPT"
        return execRoot(cmd, timeoutSec = 6L).ok
    }

    fun isRootModeActive(): Boolean {
        val runtime = getRuntimeEndpoint() ?: return false
        val pid = runtime.optInt("pid", 0)
        if (pid <= 0) return false
        return execRoot("kill -0 $pid 2>/dev/null", timeoutSec = 3L).ok
    }

    private fun findSuBinary(): String? {
        val candidates = listOf(
            "/system/bin/su",
            "/system/xbin/su",
            "/sbin/su",
            "/data/adb/ksu/bin/su",
            "/data/adb/ap/bin/su",
            "su",
        )
        return candidates.firstOrNull { path ->
            path == "su" || File(path).canExecute()
        }
    }

    private fun defaultProbe(): JSONObject = JSONObject().apply {
        put("isRoot", false)
        put("tproxySupported", false)
        put("tunSupported", false)
        put("iptablesAvailable", false)
        put("ip6tablesAvailable", false)
        put("recommendedMode", "tun")
    }

    private fun defaultStatus(): JSONObject = JSONObject().apply {
        put("running", false)
        put("tproxySupported", false)
        put("tunSupported", false)
    }

    private fun shellQuote(value: String): String =
        "'${value.replace("'", "'\"'\"'")}'"
}

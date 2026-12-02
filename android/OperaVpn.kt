package dev.dioxus.main

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.os.ParcelFileDescriptor

/**
 * Static entry points the Rust side calls over JNI (src/platform.rs, module `android`).
 *
 * The VpnService only creates the TUN interface and hands its file descriptor to Rust, where tun2proxy
 * forwards it to the SOCKS5 listener that Tor opens on 127.0.0.1. Nothing here sets a system proxy.
 */
object OperaVpn {
    @Volatile private var permission = 0          // 0 = pending, 1 = granted, -1 = denied
    @Volatile private var pfd: ParcelFileDescriptor? = null
    @Volatile private var lastError = ""

    @JvmStatic fun needsPermission(ctx: Context): Boolean = VpnService.prepare(ctx) != null

    @JvmStatic fun requestPermission(ctx: Context) {
        permission = 0
        val i = Intent(ctx, VpnPermissionActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        ctx.startActivity(i)
    }

    @JvmStatic fun permissionState(): Int = permission

    @JvmStatic fun start(ctx: Context) {
        lastError = ""
        close()
        ctx.startService(Intent(ctx, OperaVpnService::class.java))
    }

    @JvmStatic fun stop(ctx: Context) {
        close()
        ctx.stopService(Intent(ctx, OperaVpnService::class.java))
    }

    /** The TUN fd, or -1. It stays owned by this process-side ParcelFileDescriptor; Rust must not close it. */
    @JvmStatic fun fd(): Int = pfd?.fd ?: -1

    @JvmStatic fun error(): String = lastError

    /**
     * HTTPS GET for the bridge lists (no HTTP stack in the Rust build). socksPort > 0 sends it through Tor's
     * SOCKS5 listener. Returns "" on any failure. Must not run on the main thread (Rust calls it from a worker).
     */
    @JvmStatic fun httpGet(url: String, socksPort: Int, timeoutMs: Int): String {
        return try {
            val u = java.net.URL(url)
            val conn = if (socksPort > 0) {
                u.openConnection(java.net.Proxy(java.net.Proxy.Type.SOCKS, java.net.InetSocketAddress("127.0.0.1", socksPort)))
            } else {
                u.openConnection(java.net.Proxy.NO_PROXY)
            }
            conn.connectTimeout = timeoutMs
            conn.readTimeout = timeoutMs
            conn.getInputStream().bufferedReader().use { it.readText() }
        } catch (e: Exception) {
            ""
        }
    }

    internal fun setPermission(ok: Boolean) { permission = if (ok) 1 else -1 }
    internal fun setFd(p: ParcelFileDescriptor?) { pfd = p }
    internal fun setError(e: String) { lastError = e }
    internal fun close() {
        try { pfd?.close() } catch (_: Exception) {}
        pfd = null
    }
}

class OperaVpnService : VpnService() {
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        try {
            val b = Builder()
                .setSession("X VPN")
                .setMtu(1500)
                .addAddress("10.111.222.1", 24)
                .addRoute("0.0.0.0", 0)
                // IPv6 goes into the tunnel too and is refused there, instead of leaking around it.
                .addAddress("fd6e:7a11:1::1", 64)
                .addRoute("::", 0)
                // Any private address: tun2proxy's virtual DNS answers every UDP/53 packet it sees.
                .addDnsServer("10.111.222.2")
            // Tor and its pluggable transports are children of this app: leave the whole app out of the
            // VPN so their own connections to bridges/relays don't loop back into the tunnel.
            b.addDisallowedApplication(packageName)
            val p = b.establish()
            if (p == null) OperaVpn.setError("VPN permission was revoked") else OperaVpn.setFd(p)
        } catch (e: Exception) {
            OperaVpn.setError(e.toString())
        }
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        OperaVpn.close()
        stopSelf()
    }

    override fun onDestroy() {
        OperaVpn.close()
        super.onDestroy()
    }
}

/** Transparent activity that shows Android's "Connection request" dialog and reports the answer. */
class VpnPermissionActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val intent = VpnService.prepare(this)
        if (intent == null) {
            OperaVpn.setPermission(true)
            finish()
        } else {
            startActivityForResult(intent, 1)
        }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        OperaVpn.setPermission(resultCode == RESULT_OK)
        finish()
    }
}

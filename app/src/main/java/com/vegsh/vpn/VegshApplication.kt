package com.vegsh.vpn

import android.app.Application
import android.os.Looper
import android.os.Process
import kotlin.system.exitProcess

/**
 * The app keeps no log. Android's default handler prints an uncaught throwable
 * to the system log, so it is replaced before any other component runs: a faulty
 * background thread simply ends, and the process exits quietly when the fault
 * belongs to the main thread. Nothing is written to disk either.
 */
class VegshApplication : Application() {

    override fun onCreate() {
        super.onCreate()
        val mainThreadId = Looper.getMainLooper().thread.id
        Thread.setDefaultUncaughtExceptionHandler { thread, _ ->
            if (thread.id == mainThreadId) {
                Process.killProcess(Process.myPid())
                exitProcess(10)
            }
        }
    }
}

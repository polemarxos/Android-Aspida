package com.polemarxos.aspida

import android.app.Application
import android.net.ConnectivityManager
import com.polemarxos.aspida.engine.Apps
import com.polemarxos.aspida.engine.AspidaVpnService
import com.polemarxos.aspida.engine.Blocklists
import com.polemarxos.aspida.engine.Control
import com.polemarxos.aspida.engine.Native
import com.polemarxos.aspida.engine.StatsStore
import com.polemarxos.aspida.engine.Store
import com.polemarxos.aspida.update.Updater
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

class App : Application() {
    companion object {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    }

    override fun onCreate() {
        super.onCreate()
        Store.init(this)
        Native.cm = getSystemService(ConnectivityManager::class.java)
        AspidaVpnService.createChannel(this)
        Updater.cleanUp(this)
        scope.launch {
            StatsStore.restore(this@App)
            Apps.load(this@App)
            Control.applyOptions()
            Control.applyRules()
            Blocklists.apply(this@App)
        }
    }
}

package com.pcr532.tool

import android.content.Intent
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbManager
import android.os.Bundle
import androidx.appcompat.app.AppCompatActivity
import androidx.fragment.app.Fragment
import com.google.android.material.bottomnavigation.BottomNavigationView

class MainActivity : AppCompatActivity() {

    private val factories = arrayOf(
        { ReadWriteFragment() },
        { DualFreqFragment() },
        { DumpFragment() },
        { LogFragment() },
    )
    private var current = 0

    private fun fragAt(i: Int): Fragment {
        val tag = i.toString()
        return supportFragmentManager.findFragmentByTag(tag) ?: factories[i]()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        if (savedInstanceState == null) {
            val tx = supportFragmentManager.beginTransaction()
            for (i in factories.indices) {
                val f = fragAt(i)
                tx.add(R.id.container, f, i.toString())
                if (i != 0) tx.hide(f)
            }
            tx.commit()
        }

        handleUsbIntent(intent)

        findViewById<BottomNavigationView>(R.id.bottomNav).setOnItemSelectedListener { item ->
            val idx = when (item.itemId) {
                R.id.nav_rw -> 0
                R.id.nav_dual -> 1
                R.id.nav_dump -> 2
                R.id.nav_log -> 3
                else -> return@setOnItemSelectedListener false
            }
            if (idx != current) {
                val tx = supportFragmentManager.beginTransaction()
                tx.show(fragAt(idx))
                tx.hide(fragAt(current))
                tx.commit()
                current = idx
            }
            true
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleUsbIntent(intent)
    }

    /** 插入讀卡機冷啟動 app 時，把 ATTACHED intent 帶的裝置暫存給 ReadWriteFragment 消費 */
    private fun handleUsbIntent(intent: Intent) {
        if (intent.action == UsbManager.ACTION_USB_DEVICE_ATTACHED) {
            @Suppress("DEPRECATION")
            val dev = intent.getParcelableExtra<UsbDevice>(UsbManager.EXTRA_DEVICE)
            if (dev != null) Hub.pendingUsbDevice = dev
        }
    }
}

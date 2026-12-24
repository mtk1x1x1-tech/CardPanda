package com.pcr532.tool

import android.content.Intent
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import androidx.fragment.app.Fragment
import com.pcr532.tool.databinding.FragmentLogBinding

class LogFragment : Fragment() {

    private var _b: FragmentLogBinding? = null
    private val b get() = _b!!

    private val logListener: (String) -> Unit = { line ->
        val tv = _b?.tvLogFull
        tv?.post {
            if (tv.text.isNullOrEmpty()) tv.text = line else tv.append("\n$line")
        }
    }

    override fun onCreateView(
        inflater: LayoutInflater, container: ViewGroup?, savedInstanceState: Bundle?,
    ): View {
        _b = FragmentLogBinding.inflate(inflater, container, false)
        return b.root
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)
        b.tvLogFull.text = Hub.logLines.joinToString("\n")
        b.logScroll.post { b.logScroll.fullScroll(View.FOCUS_DOWN) }

        Hub.addListener(logListener)

        b.btnClearLog.setOnClickListener {
            Hub.clearLog()
            b.tvLogFull.text = ""
        }
        b.btnShareLog.setOnClickListener {
            val text = synchronized(Hub) { Hub.logLines.joinToString("\n") }
            if (text.isBlank()) return@setOnClickListener
            val intent = Intent(Intent.ACTION_SEND).apply {
                type = "text/plain"
                putExtra(Intent.EXTRA_SUBJECT, "PCR532 卡工具 紀錄")
                putExtra(Intent.EXTRA_TEXT, text)
            }
            startActivity(Intent.createChooser(intent, "分享紀錄"))
        }
    }

    override fun onDestroyView() {
        Hub.removeListener(logListener)
        _b = null
        super.onDestroyView()
    }
}

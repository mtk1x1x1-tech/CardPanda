package com.pcr532.tool

import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.TextView
import androidx.recyclerview.widget.RecyclerView

data class SectorRow(val sector: Int, val keyA: String, val keyB: String, val status: String)

class SectorAdapter : RecyclerView.Adapter<SectorAdapter.VH>() {

    private var rows: List<SectorRow> = emptyList()

    fun submit(list: List<SectorRow>) {
        rows = list
        notifyDataSetChanged()
    }

    class VH(item: View) : RecyclerView.ViewHolder(item) {
        val tvSector: TextView = item.findViewById(R.id.tvSector)
        val tvKeyA: TextView = item.findViewById(R.id.tvKeyA)
        val tvKeyB: TextView = item.findViewById(R.id.tvKeyB)
        val tvStatus: TextView = item.findViewById(R.id.tvStatus)
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH =
        VH(LayoutInflater.from(parent.context).inflate(R.layout.item_sector, parent, false))

    override fun onBindViewHolder(holder: VH, position: Int) {
        val r = rows[position]
        holder.tvSector.text = r.sector.toString()
        holder.tvKeyA.text = r.keyA
        holder.tvKeyB.text = r.keyB
        holder.tvStatus.text = r.status
    }

    override fun getItemCount(): Int = rows.size
}

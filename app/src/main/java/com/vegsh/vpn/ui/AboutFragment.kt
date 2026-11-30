package com.vegsh.vpn.ui

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import androidx.fragment.app.Fragment
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.vegsh.vpn.BuildConfig
import com.vegsh.vpn.data.OpenSourceItem
import com.vegsh.vpn.data.OpenSourceRegistry
import com.vegsh.vpn.databinding.FragmentAboutBinding
import com.vegsh.vpn.databinding.ItemOpenSourceBinding

class AboutFragment : Fragment() {

    private var _binding: FragmentAboutBinding? = null
    private val binding get() = _binding!!

    override fun onCreateView(
        inflater: LayoutInflater,
        container: ViewGroup?,
        savedInstanceState: Bundle?
    ): View {
        _binding = FragmentAboutBinding.inflate(inflater, container, false)
        return binding.root
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)
        binding.tvAboutVersion.text =
            "v${BuildConfig.VERSION_NAME} · 内置 wireguard-go + minivpn 链式内核"

        binding.rvOpenSource.layoutManager = LinearLayoutManager(requireContext())
        binding.rvOpenSource.adapter = OpenSourceAdapter(OpenSourceRegistry.items) { url ->
            try {
                startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
            } catch (_: Throwable) {
            }
        }
    }

    override fun onDestroyView() {
        super.onDestroyView()
        _binding = null
    }

    private class OpenSourceAdapter(
        private val items: List<OpenSourceItem>,
        private val onClickUrl: (String) -> Unit
    ) : RecyclerView.Adapter<OpenSourceAdapter.VH>() {

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH {
            val b = ItemOpenSourceBinding.inflate(LayoutInflater.from(parent.context), parent, false)
            return VH(b)
        }

        override fun onBindViewHolder(holder: VH, position: Int) {
            val item = items[position]
            holder.binding.tvOsName.text = item.name
            holder.binding.tvOsLicense.text = item.license
            holder.binding.tvOsRole.text = item.role
            holder.binding.tvOsUrl.text = item.url
            holder.itemView.setOnClickListener { onClickUrl(item.url) }
        }

        override fun getItemCount(): Int = items.size

        class VH(val binding: ItemOpenSourceBinding) : RecyclerView.ViewHolder(binding.root)
    }
}

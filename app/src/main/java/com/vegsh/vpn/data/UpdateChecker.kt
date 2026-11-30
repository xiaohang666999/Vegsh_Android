package com.vegsh.vpn.data

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.widget.Toast
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.google.gson.JsonParser
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import java.util.Locale
import java.util.concurrent.TimeUnit

data class UpdateCheckResult(
    val hasUpdate: Boolean,
    val currentVersion: String,
    val latestVersion: String,
    val releaseName: String,
    val releaseNotes: String,
    val releasePageUrl: String,
    val apkDownloadUrl: String,
    val apkSizeBytes: Long
)

object UpdateChecker {

    const val GITHUB_REPO_URL = "https://github.com/xiaohang666999/Vegsh_Android"
    const val GITHUB_RELEASES_URL = "https://github.com/xiaohang666999/Vegsh_Android/releases"
    private const val LATEST_RELEASE_API =
        "https://api.github.com/repos/xiaohang666999/Vegsh_Android/releases/latest"

    private val client: OkHttpClient by lazy {
        OkHttpClient.Builder()
            .connectTimeout(12, TimeUnit.SECONDS)
            .readTimeout(15, TimeUnit.SECONDS)
            .followRedirects(true)
            .build()
    }

    suspend fun checkLatestRelease(currentVersion: String): Result<UpdateCheckResult> =
        withContext(Dispatchers.IO) {
            runCatching {
                val request = Request.Builder()
                    .url(LATEST_RELEASE_API)
                    .header("Accept", "application/vnd.github+json")
                    .header("User-Agent", "vegsh-android/$currentVersion")
                    .get()
                    .build()

                client.newCall(request).execute().use { resp ->
                    val bodyStr = resp.body?.string().orEmpty()
                    if (resp.code == 404) {
                        throw IllegalStateException("仓库暂未发布任何 Release 版本")
                    }
                    if (!resp.isSuccessful) {
                        val hint = if (resp.code == 403) "（GitHub API 频率受限，请稍后再试）" else ""
                        throw IllegalStateException("GitHub 返回 HTTP ${resp.code}$hint")
                    }

                    val root = JsonParser.parseString(bodyStr).asJsonObject
                    val tagName = root.get("tag_name")?.asString?.trim().orEmpty()
                    if (tagName.isBlank()) {
                        throw IllegalStateException("未解析到 Release 版本号")
                    }

                    val releaseName = root.get("name")?.asString?.trim().orEmpty()
                        .ifBlank { "vegsh $tagName" }
                    val releaseNotes = root.get("body")?.asString?.trim().orEmpty()
                        .ifBlank { "暂无更新日志，请前往 GitHub Release 页面查看详情。" }
                    val htmlUrl = root.get("html_url")?.asString?.trim().orEmpty()
                        .ifBlank { GITHUB_RELEASES_URL }

                    var apkUrl = ""
                    var apkSize = 0L
                    val assets = root.getAsJsonArray("assets")
                    if (assets != null) {
                        for (el in assets) {
                            val obj = el.asJsonObject
                            val name = obj.get("name")?.asString.orEmpty()
                            if (name.endsWith(".apk", ignoreCase = true)) {
                                apkUrl = obj.get("browser_download_url")?.asString.orEmpty()
                                apkSize = obj.get("size")?.asLong ?: 0L
                                break
                            }
                        }
                    }

                    val cleanLatest = normalizeVersion(tagName)
                    val cleanCurrent = normalizeVersion(currentVersion)
                    val hasUpdate = compareVersions(cleanLatest, cleanCurrent) > 0

                    UpdateCheckResult(
                        hasUpdate = hasUpdate,
                        currentVersion = cleanCurrent,
                        latestVersion = cleanLatest,
                        releaseName = releaseName,
                        releaseNotes = releaseNotes,
                        releasePageUrl = htmlUrl,
                        apkDownloadUrl = apkUrl,
                        apkSizeBytes = apkSize
                    )
                }
            }
        }

    fun normalizeVersion(raw: String): String {
        return raw.trim().removePrefix("v").removePrefix("V")
    }

    /**
     * Compares numeric dot-separated versions (e.g. "1.0.1" > "1.0", "1.10" > "1.2", "1.0.0" == "1.0").
     */
    fun compareVersions(v1: String, v2: String): Int {
        val parts1 = v1.substringBefore('-').split('.').map { it.toIntOrNull() ?: 0 }
        val parts2 = v2.substringBefore('-').split('.').map { it.toIntOrNull() ?: 0 }
        val maxLen = maxOf(parts1.size, parts2.size)
        for (i in 0 until maxLen) {
            val a = parts1.getOrElse(i) { 0 }
            val b = parts2.getOrElse(i) { 0 }
            if (a != b) return a.compareTo(b)
        }
        return 0
    }

    fun openUrl(context: Context, url: String) {
        try {
            val intent = Intent(Intent.ACTION_VIEW, Uri.parse(url))
            context.startActivity(intent)
        } catch (_: Throwable) {
            Toast.makeText(context, "无法打开链接：$url", Toast.LENGTH_LONG).show()
        }
    }

    fun showUpdateDialog(context: Context, result: UpdateCheckResult) {
        if (result.hasUpdate) {
            val sizeText = if (result.apkSizeBytes > 0) {
                String.format(Locale.US, " (%.2f MB)", result.apkSizeBytes / (1024.0 * 1024.0))
            } else {
                ""
            }
            val message = buildString {
                append("当前版本：v").append(result.currentVersion).append('\n')
                append("最新版本：v").append(result.latestVersion).append(sizeText).append("\n\n")
                append(result.releaseNotes)
            }
            val builder = MaterialAlertDialogBuilder(context)
                .setTitle("发现新版本 · ${result.releaseName}")
                .setMessage(message)
                .setNegativeButton("稍后再说", null)

            if (result.apkDownloadUrl.isNotBlank()) {
                builder.setPositiveButton("下载 APK") { _, _ ->
                    openUrl(context, result.apkDownloadUrl)
                }
                builder.setNeutralButton("查看 Release") { _, _ ->
                    openUrl(context, result.releasePageUrl)
                }
            } else {
                builder.setPositiveButton("前往下载") { _, _ ->
                    openUrl(context, result.releasePageUrl)
                }
            }
            builder.show()
        } else {
            MaterialAlertDialogBuilder(context)
                .setTitle("已是最新版本")
                .setMessage(
                    "当前版本：v${result.currentVersion}\n" +
                        "GitHub 最新 Release：v${result.latestVersion}\n\n" +
                        "无需更新。"
                )
                .setPositiveButton("确定", null)
                .setNeutralButton("查看 Releases") { _, _ ->
                    openUrl(context, result.releasePageUrl)
                }
                .show()
        }
    }
}

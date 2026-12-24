# 设置页开发规范

设置页按**功能类型**分类。页面本身（`SettingsFragment`）只负责按顺序组装各分类，不写业务逻辑。

## 分类

| 顺序 | 分类标题 | 放什么 | 布局 / 类 |
| --- | --- | --- | --- |
| 1 | 连接与检测 | 影响连接建立、节点验证、状态检测的选项 | `settings_section_connectivity.xml` / `ConnectivitySection` |
| 2 | 路由与保护 | 流量与域名如何处理：拦截、分流、DNS | `settings_section_protection.xml` / `AdBlockSection`、`GeoRouteSection` |
| 3 | 网络共享 | 让其他设备使用本机连接 | `settings_section_sharing.xml` / `LanProxySection` |
| 4 | 关于与更新 | 版本、项目链接、开源致谢。**固定在最后** | `settings_section_about.xml` / `AboutSection` |

布局在 `app/src/main/res/layout/`，类在 `app/src/main/java/com/vegsh/vpn/ui/settings/`。

## 新增一个设置项

能归入现有分类时，在该分类的卡片里追加一行，前面放一条分隔线：

```xml
<View style="@style/Widget.Vegsh.Settings.Divider" />

<LinearLayout style="@style/Widget.Vegsh.Settings.Row">
    <LinearLayout style="@style/Widget.Vegsh.Settings.RowText">
        <TextView style="@style/Widget.Vegsh.Settings.Title" android:text="功能名称" />
        <TextView style="@style/Widget.Vegsh.Settings.Summary" android:text="一句话说明开启后发生什么" />
    </LinearLayout>
    <com.google.android.material.materialswitch.MaterialSwitch
        android:id="@+id/swFeature"
        style="@style/Widget.Vegsh.Settings.Switch"
        android:contentDescription="功能名称" />
</LinearLayout>
```

开启后才需要的参数，放在该行下方，默认 `gone`，随开关显示。

## 新增一个分类

1. 新建 `settings_section_<名称>.xml`，结构固定为：根节点 `Widget.Vegsh.Settings` → `SectionHeader` → `Card` → `CardContent`。
2. 新建 `ui/settings/<名称>Section.kt`，实现 `SettingsSection`，在 `bind(owner)` 里完成全部绑定。
3. 在 `fragment_settings.xml` 里 `<include>`，并在 `SettingsFragment` 的列表中按相同顺序加一行。
4. 把新分类补进上面的表格。放在「关于与更新」之前。

## 约定

- **样式**：只用 `res/values/styles_settings.xml` 里的样式；颜色用 `colors.xml`，不写色值。
- **存储**：读写统一经过 `PrefsStore`，键名用小写下划线，例如 `ad_block_enabled`。新设置项默认关闭。
- **开关状态**：以 `PrefsStore` 为唯一来源（样式已设置 `saveEnabled=false`）。
- **对已连接的 VPN 生效**：调用 `context.notifyRunningVpn(ACTION_SYNC_…)`，在 `VegshVpnService.onStartCommand` 里处理；只能重连生效时，不自行弹提示：把该选项加入 `TunnelSettings` 和 `PrefsStore` 的 `TUNNEL_SETTING_KEYS`，并在 `VpnRuntimeSnapshot.needsReconnect` 中比较，底部提示条会自动显示和消失。全屏子页面需 `<include>` `view_reconnect_notice.xml` 并调用 `bindReconnectNotice`。
- **弹窗**：分类里的 `binding.root.context` 是主题包装层，不是 Activity。需要 Activity 的流程（例如应用内更新的对话框）由 `SettingsFragment` 传入 `requireActivity()`。
- **异步**：用 `owner.lifecycleScope`，文件与网络操作放 `Dispatchers.IO`；持续刷新放在 `repeatOnLifecycle(STARTED)` 里。

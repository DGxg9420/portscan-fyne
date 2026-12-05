# PortScan (Fyne)

基于 Fyne 的跨平台端口扫描器，功能来自此前的 Go CLI 原型：TCP / UDP / TCP+UDP / URL(HTTP(S)) 探测、端口表达式解析、并发 worker pool、进度与 ETA、超时重试、三态区分、结果只显示有效项、JSON 导出、内置帮助示例。

## 本地运行

```bash
go mod tidy          # 首次运行，生成 go.sum
go run .
```

Windows / Linux 需要 OpenGL、X11 相关系统库（Linux: `libgl1-mesa-dev xorg-dev`）。

## 本地打包

```bash
go install fyne.io/fyne/v2/cmd/fyne@v2.6.3

fyne package -os windows -icon Icon.png -name PortScan   # Windows -> PortScan.exe
fyne package -os darwin  -icon Icon.png -name PortScan   # macOS   -> PortScan.app
fyne package -os linux   -icon Icon.png -name PortScan   # Linux   -> PortScan.tar.xz
fyne package -os android -appID com.example.portscan -icon Icon.png -name PortScan  # 需 Android SDK/NDK
```

Android 打包前置（一次性）：

```bash
export ANDROID_HOME=/path/to/Android/Sdk
export ANDROID_NDK_HOME=$ANDROID_HOME/ndk/26.3.11579264
go install golang.org/x/mobile/cmd/gomobile@v0.0.0-20231127183840-76ac6878050a
gomobile init
```

CI 产出的 APK 经过 `zipalign` 对齐，并用仓库内固定的 debug keystore `portscan-debug.keystore`（alias `androiddebugkey`，密码 `android`，仅限本地/测试签名）重签，包含 **v1 + v2 + v3** 三种签名；可直接安装，但上架应用商店需用你自己的发布 keystore 重新签名。

- 请安装 `.apk` 文件本身（Release 里的 `PortScan-Android.apk`，或 Actions Artifacts 压缩包里解压出的 `PortScan-Android.apk`），**不要直接安装 `.zip` 压缩包**，否则会报“解析软件包时出现问题”。
- 若设备上已安装过旧版本且签名密钥不同（例如此前装的 Fyne 默认 `CN=gomobile` 版本），请先卸载旧版再装，否则 Android 会报 `INSTALL_FAILED_UPDATE_INCOMPATIBLE`。

## 自动发布

把整个目录推到 GitHub 仓库后：

```bash
git tag v1.0.0
git push origin v1.0.0
```

或在 Actions 页面手动运行 `Build & Release` 并填写 tag。

产物会自动发布到 Release：

- `PortScan-Windows-x64.zip`（便携 exe）
- `PortScan-Linux-x64.tar.xz`
- `PortScan-macOS-x64.zip` / `PortScan-macOS-arm64.zip`
- `PortScan-Android.apk`（debug 签名）

四个构建 job 必须全部成功才会创建 Release；任一平台失败（含 Android）则整个 Release 不发布，桌面版产物仍可在 Actions 的 Artifacts 中单独下载。

iOS 需要 Apple 开发者账号与签名，CI 未包含，请在 macOS 上本地执行 `fyne package -os ios`。

## 说明

- Fyne 依赖 CGO（OpenGL/GLFW），无法可靠交叉编译，因此 workflow 在各平台原生 runner 上分别构建。
- 公网 CDN 域名扫描结果可能漂移（DNS 轮询 / 限速），属正常现象；确认服务可用性优先用「URL 探测」模式。
- 请仅对自有或已获授权的目标进行探测。

## 许可证

[MIT](LICENSE)

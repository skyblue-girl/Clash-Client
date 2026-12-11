# Clash 保留本机回环（loopback）定制版

目标：以官方最新公开代码为底，保留 iOS 本机回环（`tun.loopback-address`，如 `10.7.0.1`），让 SideStore / LiveContainer 在 Clash 开着时仍能 Refresh All Apps。

## 关键事实（2026-12-11 核实）

- TestFlight 1.0.21 (247) 的更新日志说：iOS/iPadOS 不再支持本机回环，配置里的回环设置会被直接忽略、不报错；Mac / Apple TV 不变。
- 但 GitHub 公开源码还没到 1.0.21：`ProjectClash/Clash-Client` 最新提交仍是 1.0.20 (243) `eb1a375`（2026-12-07），`ProjectClash/Clash` 内核仍是 mihomo v1.19.34（SDK `v1.19.34-clash.3`）。1.0.21 去回环的那次提交还没公开，所以现在能拿到的“最新版代码”本身就还保留回环。

## 回环在最新代码里的三层链路（都还在）

1. 配置层（内核）：解析 `tun.loopback-address`，转成 /32 路由。
2. 路由层（客户端扩展）：`ExtensionProvider.swift` 里 iOS 上 `loopbackConfigured` 为真时，`10.7.0.1` 的流量留在隧道外、回到本机。
3. 改写层（内核 Darwin）：对回环地址做 IP 改写。

1.0.21 的“直接忽略”最可能落在这三处之一。等 1.0.21 源码公开后，对照 diff，只把去回环的那几段 revert，其余改动全部保留。

## 定制的底

- Client：`ProjectClash/Clash-Client` @ `eb1a375`（iOS 1.0.20 build 243）
- Kernel：`ProjectClash/Clash` @ `c00c82073`（`Dependencies.lock.json` pinned）
- Adapter：`ProjectClash/Clash-Adapter` @ `9ba5c2724`
- 许可证 GPL-3.0，fork 需保留 LICENSE / NOTICE。

## 构建

构建脚本在 `.github/workflows/build-ios.yml`：GitHub macOS runner + Xcode 27 + XcodeGen + Go 1.26.11，bootstrap 后打未签名 .app，装进 Payload 打包成 IPA。产物是未签名 IPA，需用 SideStore / AltStore 以自己的 Apple ID 重签后安装。

## 未验证的风险

- 自签 Clash 能不能装上、VPN 扩展能不能跑，还没在真机上验证过：它要 packet-tunnel NetworkExtension + App Groups + iCloud 权限，免费个人证书重签不一定全给过。
- 1.0.21 源码未公开前，这个定制版 = 1.0.20 + 保留回环，不含 1.0.21 的虚拟 IP 模块修复和控制中心同步；等源码公开后再 rebase 一次才能两者兼得。
- 定制版装上后不要再从 TestFlight 更新官方版，否则回环又没了。

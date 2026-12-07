# trashlens — macOS 废纸篓审计镜

你的废纸篓是一个没有货架的仓库。**trashlens** 是只读的废纸篓审计工具：四类编号判决（TL-01～04）扫出可复原孤本、巨型滞留件、稀疏假胖文件（du 报 50GB 实占 2GB 的那种）、深径难归位高危件——**只报计数与打码证据，绝不清空，绝不打印完整路径**。

零依赖 · 单文件 · 纯 Python 标准库 · `os.st_blocks` 双口径核算 · 不需要任何磁盘权限授予。

## 判决体系

| 编号 | 判决 | 说明 |
|---|---|---|
| TL-01 | 可复原孤本 | 删除时间 < 7 天 且 全筐无同名冲突——用户改主意可一键放回 |
| TL-02 | 巨型滞留 | 单文件 > 4GB 或 单文件夹累计 > 10GB（`--baseline` 可覆盖）且 滞留 > 30 天，按删除时间倒序 TOP5 |
| TL-03 | 稀疏假胖 | APFS clone/sparse：apparent size 大但 `st_blocks` 实占小（阈值：实占 < 表观 50% 且表观 ≥ 16MiB） |
| TL-04 | 深径难归位 | 路径深度 > 6 层 或 文件名 > 150 字节 或 含 emoji/控制符——恢复后找不回原位的高危件 |

## 用法

```bash
# 40 项不变量自测（全合成夹具，只写 scratch 沙箱，绝不碰 ~/.Trash）
python3 trashlens.py --selftest

# 只读审计废纸篓：四判决 + 滞留天数 + 逻辑/实际双口径汇总
python3 trashlens.py --scan

# 演示：自动造夹具（稀疏/深径/长名/emoji/重名/4GB ftruncate）跑一遍并自清理
python3 trashlens.py --demo

# 按 SHA 前缀把文件放回（--restore 是唯一显示真实路径的地方）
python3 trashlens.py --restore 6f3f5da4e4

# 手动兜底：文件夹累计阈值改 5GB
python3 trashlens.py --scan --baseline 5

# TCC 拦截 ~/.Trash 时的逃生舱：审计任意可读目录（副本/夹具均可）
python3 trashlens.py --trash /path/to/some/folder --scan
```

## 生命线设计（本工具的灵魂）

**「列出清单」和「执行清空」是两个命令。** `--scan`/`--restore`/`--demo` 全程不可能清空任何东西；清空是独立的 `--dump`，且有三重保险：

1. 缺 `--i-know-this-nukes` 旗标 → 直接拒绝（exit 4）
2. 缺环境变量 `TRASHLENS_CONFIRM=I-KNOW-THIS-NUKES` → 直接拒绝（exit 4）
3. 拒绝信息给出正确命令示例

```bash
TRASHLENS_CONFIRM=I-KNOW-THIS-NUKES python3 trashlens.py --dump --i-know-this-nukes
```

即便两道保险都通过，本构建也**在此停住**：trashlens 拒绝成为那个按钮。看完 `--scan`、放回 TL-01 孤本，然后自己在 Finder 里清空。自测只验证「拒绝逻辑」本身，自测与演示全程不执行 `--dump`。

恢复机制：`--scan` 把「hash → 废纸篓内完整路径」记入 `~/.trashlens_manifest.json`（不依赖不可靠的 `~/.DS_Store`）；`--restore <SHA前缀>` 按它放回，落地到 `~/.trashlens-restored/`（`--into` 可指定），目录结构保留，重名自动加 `.trashlens-1` 后缀，**绝不覆盖**。

## 隐私铁律

所有输出（含 `--json`）路径打码：顶层件只显示 `#<哈希前10位>`，嵌套件显示 `首层目录/...#<哈希前10位>`——完整原始路径与文件名明文绝不出现，截图分享不翻车。唯一例外是 `--restore`：用户主动操作，必须看到真实路径。

## 非目标声明

- **只管 `~/.Trash` 本筐**：`/Volumes/*/.Trashes` 与 iOS 设备回收站明确**看不到、也不看**。
- **永不代用户清空第三方清理工具的专属目标**（邮件附件缓存、浏览器缓存等）——那些不是废纸篓。
- 不做定时清空、不做自动策略、不联网。

## 权限说明

`~/.Trash` 受 macOS TCC 保护。未授权的终端里运行会得到优雅引导（exit 3，附替代路线），而不是一屏 traceback；此时可用 `--trash` 指向任意可读目录完成同样的四判决审计。`--selftest` 只在 `~/.hermes/cache/scratch/` 下建沙箱，绝不写 `~/.Trash`。

## License

MIT

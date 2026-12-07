# trashlens Changelog

## v1.0.0 — 2026-12-07

初始发布。

- 四判决体系 TL-01..04：可复原孤本（<7 天无重名）、巨型滞留（单文件 >4GB / 文件夹累计 >10GB 且 >30 天，倒序 TOP5）、稀疏假胖（`os.st_blocks` 实占核算，非 `st_size` 表观）、深径难归位（深度 >6 / 文件名 >150B / emoji+控制符）。
- 逻辑/实际双口径汇总（apparent vs `st_blocks*512`），APFS clone/sparse 的 du 谎报直接可见。
- `--restore <SHA前缀>`：manifest（`~/.trashlens_manifest.json`）驱动放回，结构保留，重名 `.trashlens-N` 后缀绝不覆盖；`--into` 可指定落地目录。
- `--demo`：`~/.Trash/.trashlens-demo/` 自动造夹具（稀疏 300MB / 4.4GB+10.2GB ftruncate 不落盘 / 8 层深径 / 151B 超长名 / emoji / 跨层重名），扫描 → 活体恢复证明 → 全量自清理，硬性验收「废纸篓回到演示前状态」。
- `--baseline`：文件夹累计阈值手动兜底参数。
- 生命线：`--dump` 三重保险（旗标 + `TRASHLENS_CONFIRM` 环境变量 + 正确命令示例的拒绝信息），缺一拒绝 exit 4；自测只验证拒绝逻辑，从不真执行。
- 隐私：输出与 `--json` 全部路径打码到 `#哈希前10位` / `首层目录/...#哈希前10位`，仅 `--restore` 显示真实路径。
- `--selftest`：40 项不变量，全合成夹具，沙箱只建在 `~/.hermes/cache/scratch/`，清理由 `shutil.rmtree` 完成，绝不写 `~/.Trash`、绝不 `rm -rf`。
- TCC 未授权时优雅引导（exit 3）+ `--trash` 逃生舱，非 traceback。
- 明确非目标：不跨卷宗（`/Volumes/*/.Trashes`、iOS 回收站），不碰第三方清理工具专属目标。

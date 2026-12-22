# Port Keeper

TOS 自研组件：扫描已安装应用声明的宿主机端口与系统监听端口，检测冲突和未监听声明，并推荐空闲端口。

## 功能

- 扫描多个根目录（默认 `/usr/local`、`/Volume*/@apps/DockerEngine/application`，可配置自定义根）；
- 从 compose `ports` 提取声明宿主机端口；读取 `/proc/net/tcp`、`/proc/net/tcp6` 监听端口；
- 检测多应用端口冲突、声明但未监听的端口；
- 在 18000–19999（可配范围）内推荐未使用的空闲端口；
- iframe 管理页、Markdown 报告、JSONL 审计（2MB 轮转）。

## API（需 Cookie + X-Csrf-Token）

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/health` | `{ok, app}` |
| GET | `/api/scan` | 应用声明端口/监听端口/冲突/推荐 |
| GET | `/api/recommend?n=5` | 推荐空闲端口 |
| GET | `/api/report` | Markdown 报告 |
| GET/POST | `/api/config` | roots / range_start / range_end |
| GET | `/api/audit?limit=N` | 审计记录 |

## 运行时文件清单

| 路径 | 创建者 | 格式/上限 | 清理 |
|---|---|---|---|
| `/var/api/port-keeper.sock` | systemd 服务 | Unix socket 0660 | 停止时删除 |
| `/usr/local/port-keeper/data/config.json` | 服务 | JSON ≤64KB | 保留 |
| `/usr/local/port-keeper/data/audit.log` | 服务 | JSONL 2MB 轮转 | 轮转 |
| `/usr/local/port-keeper/logs/` | 平台 | 文本 ≤100MB | 平台轮转 |

Shared Folder: None。

## 许可

MIT（应用代码）；不含任何上游应用代码。

Privacy Policy: https://github.com/yv-meng/tos-privacy

# Port Keeper — 应用契约
- app_id: `port-keeper`；Deb iframe `.sock`；版本 1.0.0。
- 只读扫描配置根与 `/proc/net/tcp*`；只写自身 data/logs 与 `/var/api` socket；无出站网络依赖。
- 认证：Cookie + X-Csrf-Token（缺失 401）。

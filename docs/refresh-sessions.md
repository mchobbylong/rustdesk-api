# 自动续期登录

此扩展需要同时更新 API、定制 Flutter 客户端和后台前端。API 提供的
`resources/web` 已接入 Web Client 的登录、OIDC、HTTP 请求和连接入口，
不需要改动编译后的 `main.dart.js`、WASM、hbbs/hbbr 或 hbb_common。
游客分享开关及远程连接权限规则保持原配置。

## 配置与升级

使用现有 `jwt.key` 签名配置，并保持与 hbbs 的 JWT 配置一致。
`jwt.key` 为空时继续使用原有登录模式，不签发 refresh token。

```yaml
app:
  access-token-expire: 1h
  refresh-token-expire: 2160h # 每次成功续期后重新计算的 90 天
  refresh-retry-window: 30s
```

环境变量分别为 `RUSTDESK_API_APP_ACCESS_TOKEN_EXPIRE`、
`RUSTDESK_API_APP_REFRESH_TOKEN_EXPIRE`、
`RUSTDESK_API_APP_REFRESH_RETRY_WINDOW`。原来的 `app.token-expire` 和
`jwt.expire-duration` 继续控制旧客户端，不会自动把旧会话改成短期 JWT。

1. 备份数据库，更新 API 二进制及完整 resources，启动后数据库版本 276
   会给现有 user_token 表增量添加续期字段。
2. 构建并更新 `mchobbylong/rustdesk-api-web` 的后台 dist；API 的两个构建
   工作流已切换到该仓库。公开仓库默认使用 `GITHUB_TOKEN`，无需额外 Secret；
   如果以后将前端设为私有，需在 API 仓库设置拥有前端 Contents:read 权限的
   `PRIVATE_REPO_TOKEN` Secret，工作流会优先使用它。另一仓库的 Secret 不自动共享。
3. 清除旧网页缓存或重新加载页面，安装新版定制客户端，重新登录一次。
   旧登录不会自动补发长期凭据，新客户端连接旧 API 也会保留旧模式。
4. 验证后台进入同源 Web Client、桌面/文件传输新连接及重连。
   更新 API 不会主动切断已经建立的远程会话。

## 协议

支持扩展的客户端在密码登录或 OIDC auth-query 请求中添加
`X-RustDesk-Session: refresh-v1`。正常登录响应保留旧字段，并附加
`refresh_token`、`session_id`、`expires_at`、`refresh_expires_at`；
后台同时保留 `data.token`。过期时间均为 Unix 秒，session_id 为字符串。
客户端通常提前最多 5 分钟按需续期，网络临时异常保留凭据，稍后重试。

`POST /api/session/refresh` 不依赖仍有效的 access JWT：

```json
{"session_id":"会话编号","refresh_token":"长期凭据","request_id":"本次续期标识"}
```

成功返回扁平的 token pair，401 表示会话失效/撤销，需要重新登录；
503 表示临时失败，应保留现有凭据。响应禁止缓存。
配套客户端将 `SHA256("rustdesk-refresh-v1:" + refresh_token)` 的小写十六进制
结果用作 request_id，以便并发请求及丢失响应使用同一标识重试。

服务端事务内轮换凭据，只保存 refresh token 的 SHA256 摘要。
上一凭据仅能在 30 秒窗口内用原 request_id 取回同一结果，不能再次轮换。
重试结果使用服务端 JWT 配置派生的 AES-GCM 密钥加密保存。
超过该窗口仍未收到/保存成功响应时，可能需要重新登录。

`POST /api/session/logout` 接收 `session_id`、`refresh_token`，用于 access
JWT 已过期时退出，成功返回 204。现有退出、管理员删除登录凭证、修改密码、
设备解绑以及禁用账号均撤销对应登录行，不能再刷新。
客户端离线退出先清除本地登录，远端撤销只能尽力完成。

后台与 Web Client 在同一 HTTPS origin 共享按 API 地址隔离的续期记录。
有 Web Locks 时跨标签页串行刷新，否则由服务端幂等窗口处理并发。
退出/换号使用登录代次阻止旧响应恢复登录；长期凭据不会放入跳转 URL。
地址簿/群组缓存使用登录内稳定的归属标识，轮换 JWT 不会使本次登录的缓存失配。
不要把 token 或包含 token 的登录/刷新响应写入代理访问日志。

## 验证范围

Go 测试覆盖 JWT 过期后的真实 HTTP 刷新、现有 RustAuth、退出撤销、
90 天顺延、幂等重试、并发、密码修改、禁用后重新启用和设备解绑。
后台仓库的 Node 测试覆盖网页会话及后台到 Web Client 的登录同步。
浏览器集成验证使用合成账号，不接触生产账号；完整平台构建和实际设备间
桌面/文件传输仍应作为部署后的验收。

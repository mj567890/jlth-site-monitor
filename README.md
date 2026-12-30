# 外网网站可用性监控

每 5 分钟从 GitHub-hosted runner（公网）检查：

- `www.jlth.edu.cn`
- `yn.jlth.edu.cn`
- `yn.jlthedu.com`

无法正常访问时邮件告警；恢复后邮件通知。只使用 Python 标准库，不需要自建服务器。

## 判定

- 从 HTTPS 首页开始，跟随 3xx，最多 8 跳。
- 最终必须为 2xx，且响应正文至少 128 字节。
- DNS、TLS 证书、连接、超时、4xx、5xx、空页均判异常。
- 每一跳连接的对端必须是公网 IP；非公网地址立即判失败，避免经内网或零信任探测。
- 每个站点失败后隔 2 秒重试一次，两次都失败才告警，降低偶发抖动误报。

## 告警节奏

- 新故障：立即发告警邮件。
- 同一站点持续故障：每 4 小时提醒一次，避免每 5 分钟刷屏。
- 恢复：发恢复通知。
- `state.json` 保存故障状态和每日心跳；每日首次运行提交一次心跳，避免公开仓库连续 60 天无活动而被 GitHub 停用 schedule。

## Secrets

在仓库 Actions secrets 中配置，均不写入代码或日志：

- `EMAIL_USER`：SMTP 登录账号，同时作为发件人。
- `EMAIL_PASS`：SMTP 授权口令。
- `ALERT_TO`：告警收件人。

SMTP 默认 `mail.jlth.edu.cn`，先试 465 SMTPS，失败再试 587 STARTTLS。

## 手动运行

Actions 页面选择 `External site availability monitor` → Run workflow：

- `dry_run=true`：只探测，不发信、不改状态。
- `test_email=true`：用同一邮件通道发一封部署验证邮件，不改告警状态。

## 已知边界

这是 GitHub 公共 runner 的定时任务，GitHub 官方说明高负载时可能延迟或丢弃计划运行，不能当作严格的实时 SLA。公开仓库只放代码和运行状态；邮箱账号、口令、收件人均在 encrypted secrets 中。

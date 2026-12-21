# edav

基于 Cloudflare Pages Functions / Workers + D1 的 WebDAV 存储器，存小文件与软件配置。
核心思想：**存储层只有密文，公开也解不开；服务端零长期秘密。**

## 加密模型

```
WebDAV Basic Auth 密码（HTTPS 传输，每请求携带）
  └─ HKDF(密码, salt) ──> KEK（只活在请求内存里）
        └─ 解开 vault_key（随机主钥匙，数据库里存加密版）
              ├─ AES-256-GCM 加密每个文件 blob（每 blob 派生独立子钥匙）
              ├─ AES-256-GCM 加密路径（文件名不泄露）
              └─ HMAC 内容寻址 blob_id（去重 + 当 ETag）/ path_hash（索引）
```

- 数据库只存：`salt`、被 KEK 锁住的 `vault_key`、加密路径、加密 blob、版本哈希链。
- 不存密码、不存密码哈希：解不开 vault_key（GCM 校验失败）即密码错误。
- 改密码只重新锁 vault_key，文件不动（`POST /api/password`）。
- 密码必须随机强密码（≥16 字符，强制）：存储公开意味着攻击者可离线猜密码，
  安全性 = 密码熵。salt 公开，作用是防彩虹表与批量预计算。
- 边界：请求处理瞬间服务端内存里有明文（WebDAV 客户端发的是明文），
  防的是存储泄露，不是平台本身。TLS 在 Cloudflare 终止，账号与代码须可信。

## 存储选型

- **D1**（SQLite）：列目录、覆盖写、事务、版本记录都顺手；免费 500MB/库。
- 不用 KV：最终一致，配置覆盖后另一台可能读到旧版；免费写/list 各 1000 次/天。
- 不用 R2：开通必须绑卡。
- 大小限制（Pages 环境变量可调）：单文件最大 `MAX_FILE_BYTES` 默认 25MB（绑定 KV 时整文件一个值存 KV（25MiB 上限）；无 KV 时超过 1.8MB 切块存 D1，硬上限 100MB）、
最小 `MIN_FILE_BYTES` 默认 0（允许空文件，客户端常建占位文件）、每用户总配额 `MAX_TOTAL_BYTES` 默认 900MB（KV 版）/ 400MB（纯 D1 版）、
文件数 `MAX_FILES` 默认 10000。超限分别返回 413 / 507，根目录 PROPFIND 带 quota-used/available。

## WebDAV 实现

`OPTIONS / PROPFIND(Depth 0,1) / GET / HEAD / PUT / DELETE / MKCOL / MOVE / COPY /
LOCK / UNLOCK / PROPPATCH`，Range 读、ETag、If-None-Match、If-Match 乐观锁。
DELETE 为软删除（回收站，blob 保留）；每次 PUT 写版本记录并串哈希链
`version_hash = H(prev_hash | blob_id | mtime | path_hash)`，可回滚、可验篡改。
冲突策略：最后写入胜 + 版本历史兜底。
LOCK 返回令牌（兼容客户端），不做真排他锁。

## 部署

Pages：创建 Pages 项目导入本仓库，输出目录 `public`，绑定 D1 数据库为 `DB`，
用 `schema.sql` 建表，绑自定义域名（如 `dav.example.com`）。
只用 Pages，不用 Workers。

首次使用：`POST /api/bootstrap {"username":"...","password":"随机强密码"}`
仅在无用户时可用，建号后自动关闭。之后 WebDAV 地址为 `/dav/`，Basic Auth 登录。

## 后续项

- 回收站恢复接口与 blob 垃圾回收
- 助记词恢复锁孔（vault_key 第二把锁）
- 每设备派生密码与拉黑

## 垃圾回收

内容寻址的旧版本不会自动消失。`POST /api/gc`（Basic Auth）做标记-清除：
被现存文件、30 天内删除的文件（回收站）、或每文件最近 10 个版本引用的 blob 保留；
其余 blob 超过 7 天宽限期后删除（宽限期防误删正在上传的文件）。
参数 JSON：`dryRun`（默认 true，只报告）、`graceDays`、`keepVersions`、`trashDays`、
`stampUnknown`（给无时间戳的旧 blob 补打时间戳）。建议每周跑一次 dryRun 看报告再真删。

# EPay 聚合支付网关

仓库地址：<https://github.com/ZiDuNet/epay-leefun>

独立部署的 Go 支付网关：**对外提供标准彩虹易支付协议**，对内把订单路由到微信支付 V3、支付宝开放平台或其它三方易支付平台。单二进制、内嵌 Web 管理后台、SQLite 持久化，适合通过 Nginx 以子路径或独立子域名反代。

本服务是后续各产品接入支付的统一标准协议层：每个业务产品在后台「商户接入」分配独立的商户号（`pid`）与密钥，业务侧只需按易支付协议对接一次；订单、查单与商户回调天然按 `pid` 隔离。

---

## 1. 功能概览

- **易支付协议入口**：`/submit.php`（MD5 跳转收银台）、`/api/pay/submit`（RSA 跳转收银台，兼容 go-epay RSA 模式）、`/mapi.php`（统一下单 JSON）、`/api.php`（订单查询）。
- **MD5 / RSA 双签名**：商户可独立选择 MD5 或 RSA（SHA256WithRSA）；RSA 模式在请求、通知、同步返回与查询响应中携带 `timestamp` 与 `sign_type=RSA`，商户密钥与平台密钥均可在后台随时查看/复制（平台 RSA 密钥对首次启动自动生成）。
- **三类可配置渠道**
  - 微信支付 V3 直连：电脑 Native 扫码、手机浏览器 H5 支付、微信内公众号 OAuth + JSAPI 支付；回调验签 + AES-GCM 解密、主动查单、关单。
  - 支付宝直连：当面付扫码（precreate）、电脑网站支付（page）与手机网站支付（wap），手机浏览器自动拉起支付宝；`auto` 模式按付款场景选择，权限不足时自动回落；请求 RSA2 签名、响应与异步通知验签、查单、关单。
  - 其它三方易支付平台：标准 `mapi.php` / `api.php` + MD5 签名；异步回调严格验签并核对金额。可为渠道设置唯一「渠道编码」（如 `yiyun`），对外必须用 `type=yiyun-alipay` / `type=yiyun-wxpay` 指定该平台的支付方式，调用上游时自动还原为 `alipay` / `wxpay`；裸 `wxpay` / `alipay` 不会命中配置了编码的三方渠道。
- **移动端自动拉起**：收银台按付款人浏览器自动识别 `pc / mobile / wechat / alipay` 场景；手机浏览器自动走微信 H5 或支付宝 WAP，微信内浏览器配置公众号 AppSecret 后走 OAuth + JSAPI 自动调起微信支付；失败自动回落二维码或长按识别。
- **智能路由与失败切换**：同一支付方式可配置多个渠道，按优先级从小到大依次尝试；渠道下单失败自动切到下一个渠道。
- **商品名映射（按商户隔离）**：规则必须归属某个商户，只对该商户订单生效；支持包含、完全匹配、正则、占位符、`{rest}`/正则捕获组保留数字后缀、兜底规则，并带在线测试。
- **多商户接入**：后台管理多个 `pid + MD5 密钥 / RSA 密钥对`，可限制允许的支付方式，并可配置准入域名（支持 `*.example.com` 泛域名，校验 Origin、Referer、notify_url、return_url）。
- **后台可 iframe 嵌入**：系统设置里维护允许嵌入后台的父页面来源（CSP `frame-ancestors`）；留空保持 `X-Frame-Options: DENY`，配置后 HTTPS 下管理 Cookie 自动切为 `SameSite=None; Secure`。
- **订单与回调**：金额整数分核对、商户单号幂等、超时关单、超时补付标记、异步通知重试（15s / 1m / 5m / 15m / 30m / 1h / 2h / 4h 循环）、主动查单补单。
- **内嵌管理后台**：概览、订单、支付渠道、商品名映射、商户接入、系统设置；Go 启动即提供 Web 管理，无前后端分离构建步骤。
- **单进程部署**：纯 Go（SQLite 驱动为纯 Go 实现），`CGO_ENABLED=0` 可静态编译；静态资源与模板通过 `embed` 打进二进制。

> 当前范围聚焦收款、查单、关单、回调与移动端支付拉起，不包含退款、分账、订阅、公众号登录、公众号消息、站点首页托管。公众号 OAuth 仅用于微信内 JSAPI 支付获取 openid。旧的 `pay-hub/old` 中的公众号扫码登录与站点首页托管能力没有迁入本服务。

---

## 2. 请求链路

```text
业务系统 (New API / 其它产品)
   │  易支付 MD5 签名请求
   ▼
Nginx (HTTPS, /epay/ 或子域名)
   ▼
epay-aggregator :9220
   ├─ 校验商户与签名 → 创建本地订单（SQLite）
   │     ├─ submit.php：仅建单并跳转收银台，派单延迟到收银台打开时按付款人浏览器场景执行
   │     └─ mapi.php：按 device 参数立即派单并返回
   ├─ 收银台识别场景（pc / mobile / wechat / alipay）
   ├─ 按支付方式筛选启用渠道（优先级升序），逐渠道计算商品名映射并下单
   │     ├─ 微信 PC：Native → code_url → 二维码
   │     ├─ 微信手机浏览器：H5 → h5_url → 自动跳转拉起微信
   │     ├─ 微信内浏览器：公众号 OAuth 取 openid → JSAPI → 自动调起微信支付
   │     ├─ 支付宝电脑：precreate / page
   │     ├─ 支付宝手机：wap → 自动跳转拉起支付宝
   │     └─ 三方易支付 mapi.php → qrcode / payurl
   ├─ 用户扫码/跳转/自动拉起支付
   ├─ 渠道异步回调（验签、金额、渠道核对）→ 订单置为已支付
   ├─ 主动查单巡检（回调丢失兜底）
   └─ 按商户密钥签名回调 notify_url（失败退避重试）
```

收银台地址为 `{BASE_URL}/pay/{trade_no}`，二维码在服务端生成（PNG data URI），不依赖外部二维码服务。

---

## 3. 快速开始

### 3.1 本地运行

```bash
cp .env.example .env
# 修改 .env 中的 ADMIN_PASSWORD、EPAY_KEY、BASE_URL、PATH_PREFIX
go run .
```

程序启动时会自动读取当前目录的 `env.txt` / `.env`，也会查找可执行文件同目录的 `env.txt` / `.env`；已经存在的环境变量优先（可用 `EPAY_ENV_FILE` 指定文件）。因此也可以直接 `./epay-leefun`，无需先手工 `source` 配置文件。

默认监听 `127.0.0.1:9220`。若 `.env.example` 保持 `PATH_PREFIX=/epay`，后台地址为：

```text
http://127.0.0.1:9220/epay/admin
```

也可以用 `go build -o epay . && ./epay` 或静态编译：

```bash
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o epay .
```

首次启动时：

- 若设置了 `ADMIN_PASSWORD`，每次都按该密码同步管理员（`ADMIN_USERNAME`，默认 `admin`）。
- 若未设置 `ADMIN_PASSWORD` 且数据库中没有管理员，会生成随机密码并只在启动日志打印一次，请立即保存。
- 若数据库中没有商户，会用 `EPAY_PID` / `EPAY_KEY` / `EPAY_NAME` 创建默认商户；`EPAY_KEY` 留空则随机生成并打印一次。
- 数据保存在 `DATA_DIR/epay.db`（SQLite WAL 模式），目录权限收紧为 `0700`。

### 3.2 五分钟完成首次收款配置

1. 登录后台（默认 `/admin`，带前缀时为 `/epay/admin`）。
2. **系统设置**：确认「对外访问地址」是公网可访问、且包含路径前缀的地址，例如 `https://pay.example.com/epay`。微信 / 支付宝 / 三方易支付的回调地址都基于它生成。
3. **支付渠道**：添加入口
   - 微信支付直连：商户号、AppID、证书序列号、商户私钥、APIv3 密钥、微信支付公钥/平台证书。
   - 支付宝直连：AppID、应用私钥、支付宝公钥、网关、下单模式。
   - 三方易支付：上游网关、上游 PID、上游密钥、支持的支付方式。
4. **商品名映射**（可选）：新增规则，把业务传入的商品名（如 `TUC1`）映射为渠道展示名（如 `AI 服务费 ¥{money}`）。
5. **商户接入**：为每个业务产品分配商户号与密钥；已有默认商户 `1000`。
6. 业务侧配置易支付：
   - 接口地址：`https://pay.example.com/epay`
   - 商户号 / 密钥：后台「商户接入」中的 `pid` / 密钥
   - 支付方式：`wxpay`、`alipay`，或三方易支付渠道配置的其它方式

---

## 4. 易支付协议

所有路径均相对于「对外访问地址」（`BASE_URL`，已包含路径前缀）。

### 4.1 签名算法（MD5 / RSA）

#### MD5 模式（默认，兼容旧版易支付）

1. 取本次请求（或回调）的全部参数；
2. 剔除 `sign`、`sign_type`，剔除值为空的参数（仅空白也视为空）；
3. 按参数名 ASCII 字典序升序排序；
4. 拼接为 `k1=v1&k2=v2...`（值不做 URL 编码，使用原始值）；
5. 末尾**直接拼接商户密钥**；
6. 计算 MD5，输出 32 位小写十六进制。

示例（Python）：

```python
import hashlib

def epay_sign(params: dict[str, str], key: str) -> str:
    items = sorted(
        (k, v) for k, v in params.items()
        if k not in ("sign", "sign_type") and str(v).strip() != ""
    )
    content = "&".join(f"{k}={v}" for k, v in items)
    return hashlib.md5((content + key).encode("utf-8")).hexdigest()
```

#### RSA 模式（兼容 New API / go-epay）

- 商户在后台把「签名方式」设为 RSA，并配置商户 RSA 公钥；商户使用对应私钥签名请求（New API / go-epay 中的「商户私钥」）。
- 请求参数额外携带 `sign_type=RSA` 与 `timestamp`（Unix 秒，允许与本机时间相差 ±5 分钟），`sign` 为 Base64 编码的 SHA256WithRSA（PKCS#1 v1.5）签名。
- 待签名串与 MD5 类似：剔除 `sign`、`sign_type` 和空白值，按参数名 ASCII 升序用 `k=v` 并以 `&` 连接，**不做 URL 编码**；参数值不允许包含 `&`，参数名不能为空或包含 `&`/`=`。
- 网关返回的异步通知、同步返回与查询响应使用**平台 RSA 私钥**签名，参数含 `timestamp`、`sign_type=RSA`、`sign`；业务系统用后台展示的「平台 RSA 公钥」验签。RSA 查单响应 `code=0` 表示成功（MD5 查单响应仍为 `code=1`）。
- 网关启动时自动生成平台 RSA 2048 位密钥对；后台「系统设置」可查看/复制平台公钥与私钥，并支持粘贴新私钥替换（更换后需同步更新所有 RSA 商户的平台公钥）。

### 4.2 统一下单 `/submit.php`

- 方法：`GET` / `POST`（`application/x-www-form-urlencoded`）
- 参数：

| 参数 | 必填 | 说明 |
|---|---|---|
| `pid` | 是 | 后台分配的商户号 |
| `type` | 是 | 支付方式。`wxpay` / `wechat` / `wx` 归一为 `wxpay`；`alipay` / `ali` 归一为 `alipay`；其余小写 `[a-z0-9_-]` 透传给支持该方式的三方易支付渠道。若三方渠道配置了渠道编码（如 `yiyun`），**必须**使用 `yiyun-alipay` / `yiyun-wxpay` 才能命中该渠道；裸 `wxpay` / `alipay` 只会匹配直连渠道或未配置编码的三方渠道 |
| `out_trade_no` | 是 | 商户订单号，最长 64 字符，不能包含空白/控制字符 |
| `name` | 否 | 商品名；为空时使用「默认商品名」，再按映射规则处理 |
| `money` | 是 | 金额（元），最多 2 位小数，必须大于 0 且不低于后台最小金额 |
| `notify_url` | 是 | 异步通知地址，`http://` 或 `https://` |
| `return_url` | 否 | 支付完成后的同步返回地址 |
| `clientip` | 否 | 用户 IP；不传时取请求 IP，会透传给三方易支付 |
| `device` | 否 | 设备标识。`mapi.php` 会用它选择派单场景（`pc` / `mobile` / `wechat` / `alipay`）；`submit.php` 以收银台浏览器 UA 为准，本字段仅记录并透传给支持的上游 |
| `sign` | 是 | 按 4.1 计算的签名 |
| `sign_type` | 否 | MD5 商户可选 `MD5`；RSA 商户必须 `RSA` |
| `timestamp` | RSA 必填 | Unix 秒，±5 分钟有效；MD5 模式忽略 |

行为：验签并创建订单后，`302` 跳转到 `{BASE_URL}/pay/{trade_no}`。**派单在收银台页面打开时执行**，系统根据 `User-Agent` 判断付款人场景（电脑 / 手机浏览器 / 微信内 / 支付宝内），选择对应的支付产品；派单失败时订单仍保留在收银台可刷新重试。参数或签名错误返回 `400` HTML 错误页。

> RSA 商户（New API / go-epay RSA 模式）调用 `Purchase` 时提交到 `{BASE_URL}/api/pay/submit`，该路由与 `/submit.php` 共用校验与建单逻辑；`/mapi.php` 同样支持 RSA 与 MD5 请求。

> 商户准入域名：在后台商户编辑页配置（每行一个，支持 `example.com` 与 `*.example.com` 泛域名）后，下单请求的 `Origin`、`Referer`（如存在）以及 `notify_url`、`return_url` 的主机都必须命中白名单；留空不限制。泛域名 `*.example.com` 不匹配裸域 `example.com`。

### 4.3 统一下单 JSON `/mapi.php`

- 方法与参数同 `/submit.php`。
- 成功：

```json
{
  "code": 1,
  "msg": "success",
  "trade_no": "E20261228120000a1b2c3d4e5",
  "out_trade_no": "ORDER-001",
  "type": "wxpay",
  "name": "TUC1",
  "money": "12.34",
  "payurl": "https://pay.example.com/epay/pay/E20261228120000a1b2c3d4e5",
  "qrcode": "weixin://wxpay/bizpayurl?pr=xxxx",
  "mode": "qrcode",
  "scene": "pc"
}
```

- `payurl` 始终是本服务的收银台地址；`qrcode` 仅在渠道直接返回二维码内容（`mode=qrcode`）时非空。
- `mode` 可能为：`qrcode`（二维码内容）、`image`（二维码图片 URL）、`redirect`（跳转三方收银台）、`page`（支付宝电脑网站支付）、`h5`（微信 H5 支付，`h5_url` 通过收银台跳转）、`wap`（支付宝手机网站支付）、`jsapi`（微信内 JSAPI；仅由收银台 OAuth 后创建，不会在 `mapi.php` 中返回）。
- `scene` 是本次派单使用的场景；`mapi.php` 优先读取 `device`（`mobile` / `wechat` / `alipay` / `pc`），未传或无法识别时再参考请求 UA，否则按 `pc` 处理。手机端通过 `mapi.php` 接入时建议显式传 `device=mobile`。
- 创建订单失败、验签失败、无可用渠道、已支付单号重复提交等返回 `{"code":-1,"msg":"..."}`（HTTP 200）。
- 若订单已创建但上游渠道暂时不可用，`code` 仍为 `1`，`payurl` 指向收银台，页面会展示错误并允许刷新重试。
- 微信内 JSAPI 依赖公众号 OAuth 获取 openid，因此只能通过 `submit.php` + 收银台或直接打开收银台触发；`mapi.php` 在微信场景下未取得 openid 时会回落 Native 二维码（收银台提示长按识别）。

### 4.4 订单查询 `/api.php`

- 方法：`GET` / `POST`
- 鉴权二选一：
  - MD5 商户：`pid` + `key`（`key` 为商户密钥），或按 4.1 对请求参数 MD5 签名（`pid` + `sign`）；
  - RSA 商户：必须按 4.1 RSA 规则对请求签名（`pid` + `timestamp` + `sign_type=RSA` + `sign`），不能使用明文 `key`。
- 参数：`act=order`、`pid`、`key` 或 `sign`、`trade_no`（平台单号）或 `out_trade_no`（商户单号）。查询只返回该 `pid` 自己的订单。
- 成功响应：

```json
{
  "code": 1,
  "msg": "success",
  "trade_no": "E20261228120000a1b2c3d4e5",
  "out_trade_no": "ORDER-001",
  "type": "wxpay",
  "name": "TUC1",
  "money": "12.34",
  "status": 1,
  "addtime": "2026-12-28 12:00:00",
  "endtime": "2026-12-28 12:01:10"
}
```

- `status=1` 表示已支付（含超时补付），其它为未支付；`endtime` 仅在已支付时返回。MD5 商户响应与旧实现一致不返回签名；**RSA 商户响应额外返回 `timestamp`、`sign_type=RSA`、`sign`（平台私钥签名），成功时 `code=0`**，按 go-epay `VerifyResponse` 规则验签即可。

### 4.5 异步通知（商户侧）

订单支付成功（或超时关闭后补付）后，服务按 `notify_url` 发起 `GET`，在原有查询串基础上追加以下参数（均参与签名）：

| 参数 | 说明 |
|---|---|
| `pid` | 商户号 |
| `trade_no` | 本平台订单号 |
| `out_trade_no` | 商户订单号 |
| `type` | 归一后的支付方式 |
| `name` | 商户下单时传入的**原始**商品名 |
| `money` | 订单金额（元，两位小数） |
| `trade_status` | 固定 `TRADE_SUCCESS` |
| `sign` | 按 4.1 使用商户密钥生成的签名 |
| `sign_type` | MD5 商户为 `MD5`；RSA 商户为 `RSA` |
| `timestamp` | RSA 商户必带，Unix 秒；通知发出时生成 |

商户需要返回 HTTP 200 且响应体包含 `success`（不区分大小写），否则视为失败。重试间隔：
`15s → 1m → 5m → 15m → 30m → 1h → 2h → 4h → 之后每 4h`，直到成功；后台订单详情可手动「重发回调」。

### 4.6 同步返回 `return_url`

收银台支付成功页的「返回商户」以及自动跳转，会访问 `return_url` 并追加与异步通知相同字段的签名参数（`trade_status=TRADE_SUCCESS`；RSA 商户同样带 `timestamp`、`sign_type=RSA`、`sign`）。未支付订单不会追加。**同步返回仅用于浏览器跳转，不能作为入账依据**；入账以验签通过的渠道异步通知或主动查单为准。

### 4.7 幂等与状态

- 状态：`pending`（待支付）→ `paid`（已支付）或 `closed`（已关闭）。
- 同一 `pid + out_trade_no` 已有 `pending` 订单时：金额与支付方式一致的重复下单直接返回原订单，不重复向上游下单；金额或方式不一致则拒绝。
- 同一 `pid + out_trade_no` 已存在 `paid` 订单时，重复下单直接拒绝。
- 订单过期且开启「自动关闭」后置为 `closed`，之后同一商户单号可以重新下单。
- 已关闭订单如果仍收到渠道支付成功回调，会照常入账并标记为**超时补付**（后台状态显示「超时补付」），同时通知商户，不会吞掉用户付款。
- 每个支付回调都是幂等的：重复通知不会重复入账或重复触发商户通知。

### 4.8 curl 调用示例

```bash
# 以 Python 生成签名并调用 mapi.php 为例
python3 - <<'PY'
import hashlib, json, urllib.parse, urllib.request

base = "https://pay.example.com/epay"
params = {
    "pid": "1000",
    "type": "wxpay",
    "out_trade_no": "ORDER-20261228-001",
    "name": "TUC1",
    "money": "12.34",
    "notify_url": "https://your-app.example.com/api/user/epay/notify",
    "return_url": "https://your-app.example.com/console/log",
}
key = "your-merchant-secret"
content = "&".join(f"{k}={v}" for k, v in sorted(params.items()) if str(v).strip())
params["sign"] = hashlib.md5((content + key).encode()).hexdigest()
params["sign_type"] = "MD5"
url = base + "/mapi.php?" + urllib.parse.urlencode(params)
print(urllib.request.urlopen(url).read().decode())
PY
```

---

## 5. 渠道配置说明

### 5.1 微信支付 V3 直连

后台字段与微信商户平台对应关系：

| 字段 | 说明 |
|---|---|
| AppID | 与商户号绑定的 AppID |
| 商户号 mchid | 微信支付商户号 |
| 商户 API 证书序列号 | 商户 API 证书序列号 |
| 商户 API 私钥 | `apiclient_key.pem` 内容（支持 PKCS#8 / PKCS#1 PEM） |
| APIv3 密钥 | 32 字节，用于回调解密 |
| 微信支付公钥 / 平台证书 | 用于回调验签；使用「微信支付公钥」模式时填公钥 PEM，使用平台证书模式时填证书 PEM |
| 平台公钥 ID / 序列号（可选） | 填写后会额外校验回调头 `Wechatpay-Serial` |
| 公众号 AppSecret（可选） | 认证服务号的 AppSecret，用于微信内浏览器 `snsapi_base` 静默授权获取 openid 并创建 JSAPI 订单；AppID 必须同时是该服务号 AppID |
| API 地址（可选） | 默认 `https://api.mch.weixin.qq.com`，仅代理/测试时修改 |

- 下单产品按收银台场景自动选择：
  - **电脑**：`POST /v3/pay/transactions/native`，返回 `code_url`，收银台生成二维码。
  - **手机浏览器（非微信）**：`POST /v3/pay/transactions/h5`，携带 `scene_info.payer_client_ip` 与 `h5_info.type=Wap`，返回 `h5_url`；系统会追加 `redirect_url` 指向本地收银台，收银台自动跳转拉起微信，支付完成后回到收银台刷新状态并自动返回商户。需在微信商户平台开通 H5 支付并配置 H5 支付域名；H5 下单失败会自动回落 Native 二维码并在订单事件中记录原因。
  - **微信内浏览器**：配置公众号 AppSecret 时，收银台先跳转微信 `snsapi_base` 静默授权获取 openid，回调后创建 `POST /v3/pay/transactions/jsapi` 订单，页面通过 `WeixinJSBridge.invoke('getBrandWCPayRequest')` 自动调起支付；需在公众号后台配置「网页授权域名」。未配置 AppSecret、授权失败或 JSAPI 下单失败时回落 Native 二维码，收银台提示长按识别二维码支付。
- 回调：`POST {BASE_URL}/notify/wechat/{渠道ID}`，校验时间戳（±5 分钟）、`Wechatpay-Signature` RSA-SHA256 签名、AES-256-GCM 解密，并核对商户号/AppID/金额。
- 后台巡检会调用查单接口同步 `SUCCESS` 或 `CLOSED/REVOKED/PAYERROR`，关单时调用微信关单接口。
- 微信要求回调地址公网可达（HTTPS 443）；纯内网地址无法接收回调。
- 微信下单描述限制已由系统按 120 字节安全截断。

### 5.2 支付宝直连

| 字段 | 说明 |
|---|---|
| AppID | 支付宝开放平台应用 AppID |
| 开放平台网关 | 默认 `https://openapi.alipay.com/gateway.do`；沙箱/代理可改 |
| 下单模式 | `auto`（默认：电脑优先当面付扫码、无权限回落电脑网站支付；手机 / 支付宝内 / 微信内浏览器使用手机网站支付）、`precreate`（强制扫码）、`page`（强制电脑网站支付）、`wap`（强制手机网站支付） |
| 应用私钥 | 支付宝密钥工具生成的应用私钥，支持 PKCS#8 / PKCS#1 PEM 或纯 Base64 |
| 支付宝公钥 | 开放平台中的「支付宝公钥」，不是应用公钥 |

- 请求统一使用 RSA2（SHA256WithRSA），`sign_type` 参与请求签名。
- 接口响应会使用支付宝公钥验证 `sign`（覆盖响应节点原始 JSON 文本），验签失败直接视为下单/查单失败。
- 异步通知：`POST {BASE_URL}/notify/alipay/{渠道ID}`，验签（剔除 `sign`、`sign_type`）、核对 `app_id`、`trade_status`、`total_amount`；成功后返回纯文本 `success`。
- 同步返回：`GET {BASE_URL}/return/alipay/{渠道ID}`，仅跳回收银台，不直接入账。
- `auto` 模式下电脑端只有在错误信息命中权限/产品未开通类错误（如 `ACQ.TRADE_NOT_ALLOWED`、`ACCESS_FORBIDDEN`、`PERMISSION` 等）时才回落到电脑网站支付。
- 手机端（含支付宝内浏览器）在 `auto`/`wap` 模式下使用 `alipay.trade.wap.pay`（`product_code=QUICK_WAP_WAY`，带 `quit_url`、`notify_url`、`return_url`），收银台自动跳转支付宝网关并拉起支付宝 App；需在开放平台开通「手机网站支付」。微信内置浏览器会拦截支付宝跳转，收银台不自动跳转，改为提示用户到浏览器打开并提供复制支付链接。

### 5.3 其它三方易支付平台

| 字段 | 说明 |
|---|---|
| 平台网关地址 | 例如 `https://pay.example.com`；粘贴 `.../mapi.php` 等后缀会自动去除 |
| 上游商户 PID | 上游平台分配的商户号 |
| 上游商户密钥 | 上游平台分配的 MD5 密钥 |
| 支持的支付方式 | 逗号分隔，如 `wxpay,alipay,qqpay`；`*` 表示全部透传 |
| 渠道编码（可选） | 唯一编码，如 `yiyun`。配置后，本渠道**只接受** `yiyun-alipay` / `yiyun-wxpay` 等带编码前缀的 `type`，调用上游时自动还原为 `alipay` / `wxpay`；裸 `alipay` / `wxpay` 不会命中本渠道。留空时沿用旧行为，按优先级匹配裸支付方式 |

- 如何区分同一三方平台的微信 / 支付宝：**不需要把渠道名称改成 `yiyun-alipay`**；保持渠道名随意，填写「渠道编码 = `yiyun`」、支持的支付方式 `wxpay,alipay` 即可。业务侧调用本网关时传 `type=yiyun-alipay` 或 `type=yiyun-wxpay`，网关只选择该渠道，调用上游 `mapi.php` 时仍发送原生 `type=alipay` / `type=wxpay`。订单的 `type`、通知与查询响应保留业务传入的 `yiyun-alipay`。配置编码后，裸 `alipay` / `wxpay` 不再路由到该渠道，会去匹配直连渠道或未配置编码的三方渠道；若没有匹配渠道，下单返回无可用渠道错误。
- 下单：`POST {gateway}/mapi.php`，携带 `pid,type,out_trade_no,notify_url,return_url,name,money,clientip,device,sign,sign_type=MD5`；本地订单号作为上游 `out_trade_no`。`device` 按收银场景转成标准易支付约定的 `pc` / `mobile`，手机端由上游自行返回 H5 收银台或跳转链接。
- 响应解析 `code=1` 与 `qrcode` / `payurl` / `trade_no`：
  - 上游返回了 `payurl` 时，**统一使用 `payurl` 跳转**（`mode=redirect`、`qrcode` 为空），直接展示上游自己的收银台页面：电脑端由上游页面展示二维码，手机浏览器 / 支付宝内由上游页面拉起支付宝 App，不在本网关接管上游二维码。`submit.php` 按收银台浏览器 UA 判断场景，`mapi.php` 按 `device` 判断。
  - 上游未返回 `payurl` 但返回了 `qrcode` 时，按二维码展示（`mode=qrcode`，`qrcode` 是图片 URL 时为 `mode=image`）。**不能直接把 `qrcode` 里的 URL 当网页打开**：例如 `y1yun.net/pay/jspay/{单号}/` 是给支付宝 App 扫码后授权支付的地址，浏览器直接打开会跳到支付宝登录页。此时电脑端展示二维码；手机浏览器 / 支付宝内除展示二维码外，会通过 `alipays://platformapi/startapp?saId=10000007&qrcode=...` 尝试自动拉起支付宝 App，并提供「打开支付宝 App」按钮，失败仍可扫码支付。
  - 订单详情中同时保留 `CodeURL` 与 `PayURL` 便于排查。
- 异步通知：`{BASE_URL}/notify/epay/{渠道ID}`（GET/POST 均支持），严格使用上游密钥验签、核对 PID、订单号与金额；成功后返回 `success`。
- 查单：`GET {gateway}/api.php?act=order&pid=...&key=<上游商户密钥>&out_trade_no=...`，用于巡检补单。查单请求携带商户密钥并通过 HTTPS 发出；部分易支付平台的响应签名规则与请求不一致，因此不强制校验响应 `sign`，查单返回的已支付状态会核对金额后用于补单。
- 上游同步返回：`{BASE_URL}/return/epay/{渠道ID}` 读取 `out_trade_no` 跳回本地收银台。
- 请求上游查单时若发生网络错误，不会把带 `key` 的完整 URL 写入日志或订单错误字段。

### 5.4 路由、优先级与失败切换

- 只有「启用」且支持该支付方式的渠道会参与派单。
- 排序：`priority ASC, id ASC`（数字越小越优先）。
- 逐渠道尝试：某个渠道下单报错/配置异常时记录 `dispatch_failed` 事件，自动尝试下一个渠道；全部失败时订单保持待支付并记录错误，收银台刷新会重新尝试。
- 派单成功后记录渠道、发往渠道的商品名、二维码/跳转信息；支付回调只接受与订单当前渠道一致的渠道。
- 修改渠道配置只影响后续派单和新订单，不会改写已支付订单。

### 5.5 移动端自动拉起场景

| 付款人环境 | 微信直连 | 支付宝直连 | 三方易支付 |
|---|---|---|---|
| 电脑浏览器 | Native 扫码 | `auto`：precreate 扫码，无权限回落 page | 透传 `device=pc`，优先跳转上游 `payurl` 展示上游收银台页面 |
| 手机浏览器（Safari / Chrome 等） | 微信 H5 支付 `h5_url` 自动跳转；失败回落扫码 | `alipay.trade.wap.pay` 自动跳转拉起支付宝 | 透传 `device=mobile`；统一跳转上游 `payurl`，直接使用上游收银台页面（电脑端 / 手机端均由上游页面负责） |
| 微信内置浏览器 | 配置公众号 AppSecret：OAuth + JSAPI 自动调起；否则长按识别二维码 | 无法直接拉起支付宝，收银台提示到浏览器打开 | 透传 `device=mobile`，按上游返回处理 |
| 支付宝内置浏览器 | 使用 H5 下单；若无法拉起微信可改用其他方式 | WAP 支付 | 透传 `device=mobile`；统一跳转上游 `payurl` |

- 场景由下单入口决定：`submit.php` 延迟到收银台页面打开时读取浏览器 `User-Agent`；`mapi.php` 使用调用方传入的 `device`（缺省时参考请求 UA）。
- 微信内 JSAPI 需要：微信支付商户平台的 AppID 与公众号 AppID 一致、公众号配置 `AppSecret`、公众号后台配置网页授权域名为 `BASE_URL` 的域名、对外访问地址为公网 HTTPS。
- 微信 H5 支付需要：商户平台开通 H5 支付并配置 H5 支付域名；`clientip` 建议传递真实付款人 IP，未传时取下单请求 IP。
- 页面自动跳转由收银台 JS 完成；部分浏览器会因拦截自动跳转显示按钮，用户点击按钮即可继续。

---

## 6. 商品名映射

业务系统（如 New API）传给易支付的商品名往往是 `TUC1` 这样的内部代号。映射规则会在**提交渠道前**把原始商品名转换为渠道展示名。

**规则按商户隔离**：每条规则都必须归属一个商户（`merchant_pid`），只对该商户的订单生效，不存在全局规则。升级旧数据库时，历史规则会自动归属到最早的商户。

### 6.1 匹配流程

1. 只考虑**属于当前订单商户**且启用的规则，并按 `priority ASC, id ASC` 排序；
2. 检查作用范围是否匹配当前渠道：
   - `all`：全部渠道；
   - `wechat`：微信支付直连；
   - `alipay`：支付宝直连；
   - `epay`：全部三方易支付渠道；
   - `channel:{渠道ID}`：仅某一个具体渠道（例如某个风控较严的上游）。
3. 按匹配方式匹配原始商品名（不区分大小写）：
   - `contains`：包含子串；匹配内容为 `*` 时匹配任意商品名（可用作某渠道兜底）；
   - `exact`：完全相等；`*` 同样匹配任意名称；
   - `regex`：Go RE2 正则（默认 `(?i)` 不区分大小写）。
4. 命中第一条后，将目标模板中的占位符替换：
   - `{name}`：原始商品名
   - `{money}`：订单金额，如 `12.34`
   - `{trade_no}`：平台订单号
   - `{matched}`：本次匹配到的文本（正则时为完整匹配 `{0}`）
   - `{rest}`：命中位置之后的剩余文本
   - 正则捕获组 `{0}`、`{1}`…`{9}`：`{0}` 为完整匹配，`{1}` 起为捕获分组
5. 未命中任何规则：沿用原始商品名；原始商品名为空时使用系统设置中的「默认商品名」。

同一个订单因失败切换尝试不同渠道时，会按各自渠道重新计算商品名。

### 6.2 长度限制

- 规则输出最多 80 个字符；
- 微信直连：提交前按 120 字节截断（不切坏 UTF-8，满足微信 127 字节描述上限）；
- 支付宝直连：最多 200 个字符；
- 三方易支付：最多 60 个字符。

收银台和渠道订单展示使用映射后的渠道商品名；**发给商户的异步通知与查单接口仍返回原始商品名**。

### 6.3 示例（保留数字后缀）

| 优先级 | 商户 | 范围 | 匹配方式 | 匹配内容 | 目标模板 | 效果 |
|---|---|---|---|---|---|---|
| 5 | `1000` | `channel:ch_abc` | 包含 | `*` | `AI 服务费 ¥{money}` | 商户 1000 在该三方渠道全部改名 |
| 10 | `1000` | `all` | 包含 | `TUC` | `AI服务-{rest}` | `TUC1`→`AI服务-1`，`TUC2`→`AI服务-2`，一条规则覆盖全部数字后缀 |
| 11 | `1000` | `all` | 正则 | `^TUC(\d+)$` | `AI服务-{1}` | 等价正则写法，严格只接受数字后缀 |
| 20 | `1000` | `wechat` | 正则 | `^VIP-(\d+)$` | `VIP 会员服务` | 该商户微信渠道的 VIP 套餐 |
| 90 | `1000` | `all` | 包含 | `*` | `商品订单 ¥{money}` | 该商户兜底（按需配置） |
| 10 | `2000` | `all` | 包含 | `TUC` | `TUC-{rest}` | 另一商户的同名规则互不影响 |

> `{rest}` 与 `{1}` 会原样保留后缀（如 `1`、`2`、`09`）；需要仅匹配数字时使用正则 `^TUC(\d+)$` 与 `{1}`。

后台「商品名映射」页提供在线测试：选择商户、输入原始商品名并选择模拟渠道，即可看到最终结果与命中的规则。

---

## 7. 管理后台

登录入口：`{BASE_URL}/admin`（`BASE_URL` 已包含路径前缀，例如 `https://pay.example.com/epay/admin`）。

### 页面与功能

| 页面 | 功能 |
|---|---|
| 概览 | 今日成交额、今日订单、待支付、累计成交、支付成功率、回调失败订单、近 7 天柱状趋势、渠道状态、最近订单 |
| 订单 | 按关键字/状态/方式/渠道/每页条数筛选，分页；点击行进入详情 |
| 订单详情 | 订单/商户/商品名/渠道/回调信息；时间线事件；操作：主动查单、关闭订单、标记已付、重发回调、关闭后尝试补单 |
| 支付渠道 | 卡片展示三类渠道；新增、编辑、启停、删除（已有订单的渠道只能停用）；三方易支付可配置唯一渠道编码；编辑时密钥留空保持不变 |
| 商品名映射 | 按商户维护规则列表、启停、删除；在线测试可选商户；支持 `{rest}` 与正则捕获组 |
| 商户接入 | 新增/编辑/启停/删除商户；选择 MD5 或 RSA 签名；随时查看/复制 MD5 密钥、商户 RSA 公钥与私钥、平台 RSA 公钥；配置准入域名（支持泛域名） |
| 系统设置 | 站点名称、对外访问地址、订单有效期、自动关闭、最小金额、默认商品名；后台 iframe 白名单；平台 RSA 公钥/私钥查看与私钥替换；接口地址与运行信息展示 |

### 认证与安全

- 会话 Cookie：`HttpOnly`、默认 `SameSite=Lax`，HTTPS 下自动带 `Secure`；若配置了后台 iframe 白名单且当前为 HTTPS，则改为 `SameSite=None; Secure` 以支持跨站 iframe 登录态，12 小时有效；默认内存会话，重启后需重新登录。
- 所有后台 `POST` 表单要求会话级 CSRF Token（`SameSite=Lax` 之外的额外保护），缺失或不匹配返回 `403`。
- 管理员密码使用 PBKDF2-HMAC-SHA256（210,000 次迭代、随机盐）存储。
- 后台页面均设置 `Cache-Control: no-store`；非后台页面固定 `X-Frame-Options: DENY` 与 `Content-Security-Policy: frame-ancestors 'none'`。后台在 iframe 白名单为空时保持同样禁止；配置白名单后改为 `Content-Security-Policy: frame-ancestors 'self' ...` 并移除 `X-Frame-Options`，支持 `https://console.example.com`、`https://*.example.com`、`'self'`。
- 渠道密钥、商户密钥、商户/平台 RSA 私钥保存在 SQLite 中（数据库目录权限 `0700`、文件 `0600`）；商户编辑页与系统设置按管理员要求展示完整 MD5 / RSA 密钥，便于随时复制到业务系统，列表只展示脱敏后的商户密钥。请严格保护好服务器与 `data/` 目录。
- 可通过 Nginx 对 `/admin` 增加 IP 白名单（见 `nginx.conf.example` 尾部注释）。
- 登录失败有 300ms 延迟以缓解暴力破解；下单入口有按 IP 的令牌桶限流（`RATE_LIMIT_PER_MINUTE`）。

> 自动关闭与过期：后台关单扫描每 `SWEEP_INTERVAL_SECONDS` 运行一次；收银台和状态接口在读取到过期未付订单时也会触发关闭，避免等待扫描周期。

---

## 8. 配置项（环境变量）

| 变量 | 默认值 | 说明 |
|---|---|---|
| `LISTEN_ADDR` | `127.0.0.1:9220` | 监听地址；设置 `PORT` 且未设置 `LISTEN_ADDR` 时使用 `:{PORT}` |
| `DATA_DIR` | `./data` | SQLite 数据目录 |
| `PATH_PREFIX` | 空 | 服务路由前缀，如 `/epay`；须与 Nginx 转发方式一致 |
| `BASE_URL` | 空 | 首次启动写入「对外访问地址」，包含前缀，如 `https://pay.example.com/epay`；之后以后台设置为准 |
| `ADMIN_USERNAME` | `admin` | 管理员用户名 |
| `ADMIN_PASSWORD` | 空 | 非空时每次启动同步为该密码；空时首次启动生成随机密码并打印 |
| `EPAY_PID` | `1000` | 首次启动默认商户号（数据库无商户时） |
| `EPAY_KEY` | 空 | 首次启动默认商户密钥；空则随机生成并打印 |
| `EPAY_NAME` | `默认商户` | 首次启动默认商户名称 |
| `RATE_LIMIT_PER_MINUTE` | `120` | `/submit.php`、`/mapi.php` 每 IP 每分钟令牌数；`0` 关闭 |
| `RECONCILE_INTERVAL_SECONDS` | `30` | 主动查单巡检间隔，最小 5 |
| `SWEEP_INTERVAL_SECONDS` | `15` | 超时关单扫描间隔，最小 1 |

数据库中的业务设置（由后台维护）：站点名称、对外访问地址、订单有效期（默认 30 分钟，1–1440）、自动关闭、最小金额（默认 0.01 元）、默认商品名（默认 `商品订单`）。

### 环境文件自动加载

启动时按以下顺序查找并加载第一个存在的环境文件：

1. `EPAY_ENV_FILE` 指定的文件
2. 当前工作目录的 `env.txt`
3. 当前工作目录的 `.env`
4. 可执行文件所在目录的 `env.txt`
5. 可执行文件所在目录的 `.env`

格式为简单 `KEY=VALUE`，支持 `#` 注释、`export KEY=VALUE` 和单/双引号包裹的值；进程 / systemd 中已经存在的环境变量不会被文件覆盖。部署时把 `env.txt` 放在二进制旁边即可，systemd 的 `EnvironmentFile` 可保留也可省略。

### `PATH_PREFIX` 与 `BASE_URL` 的配合

| 部署方式 | Nginx | `PATH_PREFIX` | `BASE_URL` |
|---|---|---|---|
| 子路径 | `location /epay/ { proxy_pass http://127.0.0.1:9220; }`（无尾斜杠） | `/epay` | `https://pay.example.com/epay` |
| 独立子域名 | `location / { proxy_pass http://127.0.0.1:9220; }` | 空 | `https://pay.example.com` |
| Nginx 剥前缀 | `location /epay/ { proxy_pass http://127.0.0.1:9220/; }`（有尾斜杠） | 空 | `https://pay.example.com/epay` |

推荐前两种。后台「系统设置」在检测到 `BASE_URL` 与 `PATH_PREFIX` 不一致时会给出提示。

---

## 9. 部署

### 9.1 Docker Compose

```bash
cp .env.example .env
# 编辑 .env：至少修改 ADMIN_PASSWORD、EPAY_KEY、BASE_URL、PATH_PREFIX
docker compose up -d --build
docker compose logs -f epay
```

- 容器内监听 `0.0.0.0:9220`，宿主机仅映射到 `127.0.0.1:9220`，由 Nginx 对外。
- 数据持久化在 Docker 命名卷 `epay_data`（挂载到容器内 `/data`，`DATA_DIR=/data`）。如需改为宿主机目录，请先创建并授权给容器用户 UID `10001`：`mkdir -p ./data && sudo chown -R 10001:10001 ./data`，再把 `volumes` 改为 `./data:/data`。
- 镜像为多阶段构建，运行层仅包含静态二进制、CA 证书、时区数据，非 root 用户运行。
- 若 `.env` 里 `PATH_PREFIX=/epay`，Nginx 按方式 A 反代；无需改动 `LISTEN_ADDR`（Compose 已覆盖）。

手动运行二进制：

```bash
./epay
```

配合 systemd 时建议 `EnvironmentFile=/opt/epay/.env`、`WorkingDirectory=/opt/epay`、`Restart=on-failure`、启动后由 Nginx 反代。

### 9.2 Nginx

完整示例见 `nginx.conf.example`。核心注意点：

1. `proxy_pass http://127.0.0.1:9220;` 末尾**不加斜杠**，保留 `/epay/` 前缀；或独立子域名根路径转发时 `PATH_PREFIX` 留空。
2. 传入 `Host`、`X-Real-IP`、`X-Forwarded-For`、`X-Forwarded-Proto`，后台生成回调和客户端 IP 需要这些头。
3. 支付与后台不应被缓存：`proxy_buffering off`、`proxy_no_cache 1`、`proxy_cache_bypass 1`。
4. 超时建议 `proxy_read_timeout 120s`（多通道切换与渠道下单可能耗时）。
5. 建议访问日志只记录 `$uri`，避免 `api.php` 查询串中的 `key` 写进 Nginx 日志。

### 9.3 回调可达性

- 微信支付与支付宝的异步通知只能访问公网可达的 HTTPS（通常 80/443）；内网地址只适合三方易支付测试。
- 回调 URL 由「对外访问地址 + `/notify/{wechat|alipay|epay}/{渠道ID}`」自动生成，无需在渠道配置中单独填写。
- 修改「对外访问地址」后，新订单会使用新地址；已创建未支付订单的渠道订单仍使用旧地址，切换域名时请先处理完存量订单。

### 9.4 数据与备份

- SQLite 数据库文件：`{DATA_DIR}/epay.db`（WAL 模式，可能同时存在 `-wal`、`-shm`）。
- 备份建议：短暂停止服务后复制整个数据目录，或使用 SQLite 在线备份工具（例如 `sqlite3 epay.db ".backup '/backup/epay.db'"`）。
- 服务为**单实例**设计：SQLite 单写者、内存会话、进程内派单锁与限流；不要让多个实例同时写同一个 `DATA_DIR`。Nginx `upstream` 只配置一个后端即可；需要高可用时请先改用外部数据库与共享状态。

### 9.5 运行日志

- 访问日志只记录方法、路径、状态码、耗时、IP，不记录查询串，避免商户密钥与签名落盘。
- 启动日志会打印管理后台地址、默认商户/管理员初始化信息（随机密码/密钥只在首次创建时打印一次）。
- 后台订单详情的时间线记录创建、派单尝试（成功/失败原因）、支付、主动查单、关单、回调结果、超时补付等事件。

---

## 10. 测试与开发

```bash
go test ./...
go test -race ./...
go vet ./...
```

测试覆盖：

- 易支付 MD5 签名已知向量、金额严格解析、支付方式归一、商品名映射（范围/优先级/包含/精确/正则/占位符/截断）、PBKDF2 已知向量。
- 环境文件加载：注释、引号、export、已有环境变量优先与格式错误校验。
- 微信支付 V3：Native / H5 / JSAPI 下单请求签名与请求体、查单、关单、回调 RSA 验签 + AES-GCM 解密、时间戳过期、平台公钥 ID 校验、JSAPI 调起参数签名、公众号 OAuth 换 openid、H5 与 JSAPI 失败回落 Native。
- 支付宝：precreate / page / wap、请求签名与响应验签、查单、关单、auto 权限不足回落电脑网站支付、强制模式、手机场景自动 WAP、异步通知验签与 app_id 校验、篡改检测。
- 移动端收银台：submit 延迟派单、按浏览器 User-Agent 识别场景、微信内 OAuth + JSAPI 端到端流程、H5 / WAP 自动跳转标记、微信内支付宝提示、微信内无公众号配置时回落长按二维码。
- 端到端：仿真的三方易支付平台 + 仿真的商户通知接收端，覆盖 mapi 下单、商品名映射、渠道失败切换、幂等重复下单、签名错误、金额不一致回调、支付回调、查单、重复回调、超时关单与超时补付、同步返回与收银台页面。
- 管理后台（带路径前缀）：未登录跳转、登录失败/成功、CSRF 拒绝、规则创建、渠道创建与非法表单校验、编辑页不回显渠道密钥。

---

## 11. 与 `pay-hub/old` 的关系

实现参考了 `pay-hub/old` 的易支付签名、微信支付 V3 / 支付宝调用、收银台与后台交互方式，并按本服务定位重新设计：

| 方面 | `pay-hub/old` | 本服务 |
|---|---|---|
| 配置方式 | `.env` 驱动单套微信/支付宝配置 | 后台多商户、多渠道路由与配置 |
| 三方易支付聚合 | 无 | 支持接入任意标准易支付平台并参与路由 |
| 商品名 | 全局 `ORDER_NAME_TPL` 模板 | 按商户隔离，并可再按渠道类型/具体渠道配置映射规则，支持 `{rest}` / 正则捕获组，带测试 |
| 存储 | 单文件 JSON | SQLite（WAL），按订单字段查询、回调队列与事件表 |
| 失败切换 | 无 | 同方式多渠道按优先级自动切换 |
| 业务范围 | 支付 + 公众号扫码登录 + OAuth + 站点首页 | 专注支付协议、渠道、回调与微信内 JSAPI；不包含公众号登录和站点首页 |
| 支付宝响应验签 | 未验签响应 | 校验接口响应签名 |
| 超时补付 / 主动查单 / 幂等 | 有 | 保留并扩展（为每个订单记录渠道事件与重试队列） |
| 部署 | `.env` + Nginx 示例 | 保留环境变量 + 新增 Dockerfile / Compose / Nginx 示例 |

---

## 12. 常见问题

**微信 / 支付宝回调收不到？**

确认「系统设置 → 对外访问地址」是公网可达的 HTTPS 地址且包含正确路径前缀；Nginx 已把 `/epay/` 原样转发（保留前缀）；云防火墙 / 安全组允许 443；后台渠道配置中的私钥、公钥与商户平台一致。可用「订单详情 → 主动查单」或后台巡检补单。

**回调地址出现 `localhost` 或内网地址？**

「系统设置」里的对外访问地址为空时会根据当前请求 Host 推导；生产环境请在后台显式填写公网地址，并用环境变量 `BASE_URL` 初始化。

**收银台显示“未配置对外访问地址”或派单失败？**

检查「系统设置 → 对外访问地址」以及对应支付方式是否有启用中的渠道；收银台每次刷新会重新尝试派单，订单详情时间线有每次失败的具体原因。

**三方易支付下单成功但没有二维码？**

上游返回 `payurl` 时（`mode=redirect`）收银台会自动跳转到上游页面一次（带 sessionStorage 防回环）；只有上游未返回 `payurl` 时才由本网关渲染二维码。具体返回可在订单详情的二维码/跳转字段查看。

**手机端没有自动拉起微信 / 支付宝？**

- 微信直连手机浏览器：确认渠道已开通微信 H5 支付、H5 域名与 `BASE_URL` 域名一致；H5 失败会自动回落二维码（收银台提示扫一扫/长按识别），订单时间线会记录回落原因。
- 微信内浏览器：确认渠道填写了公众号 `AppSecret`，且微信支付 AppID 与该认证服务号 AppID 一致；公众号后台已配置「网页授权域名」；`BASE_URL` 必须是公网 HTTPS。授权失败或未配置时会回落长按识别二维码。
- 支付宝直连：确认开放平台应用已开通「手机网站支付」，渠道模式为 `auto` 或 `wap`；微信内置浏览器无法直接拉起支付宝，请点右上角到浏览器打开。
- 使用 `/mapi.php` 的手机端业务：下单时传 `device=mobile`；使用 `/submit.php` 或直接打开收银台时由浏览器 UA 自动识别，无需传 `device`。

**多个业务产品怎么区分？**

在后台「商户接入」为每个业务产品新建一个商户，系统会生成独立 `pid` 与密钥，并在创建订单时指定其可用的支付方式。各业务系统使用自己的 `pid` / 密钥向同一支付网关下单、查单和接收回调；订单、统计、商品名映射规则共享，账务与验签按 `pid` 隔离。

**为什么后台编辑渠道时看不到原来的私钥/密钥？**

私钥和渠道密钥不回显，只显示“已配置，留空保持不变”；需要更换时粘贴新内容保存即可。商户密钥在商户编辑页可见，便于配置到业务系统。

**忘记管理员密码？**

在环境变量中设置 `ADMIN_PASSWORD` 后重启，服务会按该密码同步管理员（`ADMIN_USERNAME`）。这也是推荐的恢复方式。

**业务系统（New API）怎么填？**

后台 → 支付 → 易支付：

- 接口地址：`https://pay.example.com/epay`（与 `BASE_URL` 一致）
- 商户 ID：后台商户的 `pid`
- 商户密钥：后台商户的密钥
- 支付方式标识：`wxpay` / `alipay`（若三方渠道配置了其它方式，可直接透传）
- 回调地址由业务系统按易支付标准自行携带 `notify_url`

---

## 13. 目录结构

```text
epay聚合/
├── main.go                    # 启动、后台任务、优雅退出
├── config.go                  # 环境变量配置、路径前缀
├── env_file.go                # env.txt / .env 自动加载
├── models.go                  # 领域模型、订单状态、支付方式归一
├── scene.go                   # 付款场景识别（pc / mobile / wechat / alipay）
├── store.go                   # SQLite 结构、设置/商户/渠道/规则/订单/事件/统计
├── sign.go                    # 易支付 MD5、商户 RSA 请求验签、平台 RSA 签名、支付宝签名内容、PBKDF2
├── rsa_platform.go            # 平台/商户 RSA 密钥对生成、解析与匹配
├── frame_ancestors.go         # 后台 iframe CSP 白名单解析与响应头
├── merchant_domains.go        # 商户准入域名（含泛域名）解析与请求校验
├── money.go                   # 金额严格解析与格式化、安全截断、脱敏
├── name_resolver.go           # 商品名映射规则与渠道长度限制
├── channel_adapters.go        # 渠道统一入口与校验、通用 HTTP 工具
├── pay_wechat.go              # 微信支付 V3
├── wechat_oauth.go            # 公众号 OAuth 获取 openid
├── pay_alipay.go              # 支付宝开放平台
├── pay_upstream.go            # 三方易支付平台
├── order_service.go           # 建单幂等、派单切换、状态、关单、查单巡检
├── notify.go                  # 商户签名回调、重试队列、同步返回签名
├── handlers_epay.go           # submit.php / api/pay/submit / mapi.php / api.php
├── handlers_cashier.go        # 收银台、状态轮询、渠道回调与同步返回
├── admin.go                   # 登录会话、CSRF、后台各页面处理
├── templates.go               # embed 模板与静态资源渲染
├── web/
│   ├── templates/             # layout、各后台页、login、cashier、error
│   └── static/                # admin.css / admin.js / cashier.css
├── *_test.go                  # 单元、适配器与端到端测试
├── README.md
├── .env.example
├── Dockerfile
├── docker-compose.yml
└── nginx.conf.example
```

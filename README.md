<p align="center">
  <a href="#english"><b>English</b></a>
  &nbsp;·&nbsp;
  <a href="#russian"><b>Русский</b></a>
  &nbsp;·&nbsp;
  <a href="#chinese"><b>中文</b></a>
</p>

<a id="english"></a>

# Static analysis of Stealthintel 1.0: WebRAT (Salat Stealer) disguised as a Telegram "takedown" tool

Analysis date: 13.12.2026. The sample was not executed: string and header analysis, disassembly, and emulation of individual decryption functions.

> **For defense and research only.** The repository contains no malware samples, bot source code, session files, or victim data. Indicators are defanged (`[.]`). Do not open the listed domains.

## Repository contents

- `README.md`: the report
- `webrat_salat.yar`: YARA rule

## Conclusion

`Stealthintel.exe` is a Rust-based remote access trojan and stealer of the **WebRAT / Salat Stealer** family. Attribution is based on the `salat/2.0` User-Agent, the `Global\WEBR_…` mutex, and the feature set; confidence is high. Kaspersky [described a Rust variant of WebRAT](https://www.securityweek.com/telegram-widgets-hit-by-rce-demos-malware-warning-days-after-launch/) in November 2026.

The archive also contains a Python Telegram bot for mass reporting and spam, and several hundred Telegram session files.

## Samples

| File | SHA-256 |
|---|---|
| Stealthintel_1_0.zip | `db563deab6528d5ec3b9eea63242499cd58dd2cc7ac21efa988c8366b4e2c57b` |
| Stealthintel.exe (UPX) | `2d6db6f22910e43b8395e074eae30c87368b0ed1250b5f6c7a396191e734d97a` |
| after `upx -d` | `b9e0277c4cfb2e7ec2eb005f393cb1c62e27871f4c0921f79d3b9c245d2900d0` |
| bot/handlers.py | `a8183a7f1f6923eb73192ba67f4f9c82fccb2badb14864c17c98ccc78015ad45` |
| bot/manager.py | `4d0abc688c157e8e0051244cdfbe9b7fe08457ab716bc1d4e48301b6f145825e` |

Archive MD5: `915e57f952d16de605810bf41c011e1e`.

## PE

- PE32+ x64, GUI; 2,558,464 bytes, 6,503,424 bytes after unpacking
- sections `UPX0/1/2`, `UPX1` entropy 8.0
- TimeDateStamp: 2026-12-11 21:29:40 UTC (may be forged)
- imphash of the packed file: `b6c0c50925190faee8aea563b239030b`
- main libraries: tokio, rustls, quinn, h3, tungstenite, rusqlite, nokhwa, cpal, zip

## Capabilities (from strings, module paths, and imports)

The presence of code does not prove that a feature fires on every run.

**Data theft**
- Chromium- and Gecko-based browsers: passwords, cookies; Chrome App-Bound Encryption bypass
- Telegram `tdata` (Telegram Desktop, AyuGram, Kotatogram, etc.), Discord, Steam, Roblox, the MAX messenger
- crypto wallets and their extensions

**Surveillance and control**
- screen (DXGI), webcam, microphone and audio
- cmd/PowerShell, file manager, process manager, file download and execution
- hidden remote desktop via Windows Child Sessions (RDP)
- SOCKS5 proxy: the infected machine can be used as a relay for third-party traffic
- signs of keyboard capture (`SetWindowsHookEx`, `GetAsyncKeyState`), to be confirmed in the disassembly

**Persistence and privileges**
- `Run` keys in HKCU/HKLM, Startup folder, Task Scheduler, service
- privilege escalation via `runas`, running as SYSTEM
- a PowerShell script adds the Windows, Program Files, Program Files (x86), AppData, and LocalAppData directories to Defender exclusions

## Network

- transport: WebSocket and QUIC/HTTP3
- DNS-over-HTTPS: `1.1.1[.]1`, `8.8.8[.]8`, `dns[.]google`
- C2 address lookup via blockchain: JSON-RPC `eth_call`, `tonapi[.]io`, `orbs[.]network`
- User-Agent `salat/2.0`, `X-HWID` header

The listed public services are legitimate and are not indicators of compromise on their own.

## Decrypted configuration

### C2 domains

| Domain | Found in public Salat reports (spot check) |
|---|---|
| `sa1atik[.]cn` | yes |
| `wruser[.]org` | yes |
| `morkovka[.]cn` | yes |
| `fsbrf[.]org` | not found |
| `cazar[.]cc` | not found |

References: [Joe Sandbox report](https://www.joesandbox.com/analysis/1940350/0/html), [D. Danchev's blog](https://ddanchev.blogspot.com/). Domain availability was not checked.

Paths in the code: `/sal/`, `/qqkb/` (the full URL format was not recovered).

### Blockchain fallback channel

| What | Value |
|---|---|
| EVM contract | `0x3Fa2c11b9375298B35A9876478BBA404Db42B54d` |
| EVM contract | `0x500796973b902fdc9e0C0d0f9e659030Dd1AC91d` |
| EVM contract | `0x251346f891582256E6409E5bE41920451Cb4eC6C` |
| TON address | `EQDfYLExdniYJfrqEuXh6piacByNqDCrFSTVqIRA3Yv14Siw` |
| call selector | `0x73d4a13a` (`data()`) |

The sandbox recorded requests to Ethereum, Polygon, and Base RPC nodes (see below). Which contract belongs to which network is not established. I did not query the contracts' responses. Judging by the code structure and public reports, the response is verified with an embedded RSA key (an inference; the key itself was not extracted).

## Dynamic data from the sandbox

The sample is published on [MalwareBazaar](https://bazaar.abuse.ch/sample/2d6db6f22910e43b8395e074eae30c87368b0ed1250b5f6c7a396191e734d97a/). For researchers only; do not run it outside an isolated lab.

[Joe Sandbox](https://www.joesandbox.com/analysis/2029541) network graph (14.12.2026, score 92/100, the EtherHiding YARA rule fired, Suricata alerts present):

- DNS query for `sa1atik[.]cn` (confirms a decrypted domain; no IP in the graph). The other four domains did not appear in the visible part of the graph
- TON: `tonapi[.]io`, `toncenter[.]com`, `ton.access.orbs[.]network`
- Ethereum: `eth.drpc[.]org`, `ethereum-rpc.publicnode[.]com`, `rpc.mevblocker[.]io`, and others
- Polygon: `polygon.drpc[.]org`, `polygon-bor-rpc.publicnode[.]com`, `rpc-mainnet.matic.quiknode[.]pro`, and others
- Base: `mainnet.base[.]org`

These are legitimate public services: individually they are not indicators of compromise. A single unknown process contacting many of them at once is suspicious.

## Decryption methodology

1. `upx -d`, function map from `.pdata`, string cross-references (`pefile`, `capstone`).
2. Found lazy string initializers obfuscated with stack-based computations.
3. The decryption functions were executed one by one in the `unicorn` emulator, with no network or file access. Windows API calls were replaced with stubs.

Anti-analysis in these functions: the key depends on `PEB.BeingDebugged`, `NtQueryInformationProcess` (debug port and debug object), and `QueryPerformanceCounter` timing. The stubs simulate a machine with no debugger.

| Decryptor RVA | Result |
|---|---|
| `0x56d37`, `0x595f0`, `0x5bd92`, `0x5e602`, `0x60df8` | 5 domains |
| `0x63bd7`, `0x667f6`, `0x693a8` | 3 EVM contracts |
| `0x6bdca` | TON address |
| `0x6f343` | selector |

## Python component ("spam.net 2.0")

`aiogram` + `Telethon`. Controlled by administrators through the bot and uses a pool of `.session` files: mass reports, spam, joining and leaving chats, invitations, profile changes, referral boosting.

- No backdoor was found in the fragments I reviewed or via a search for `exec`, `subprocess`, and similar calls. This is not a full code audit.
- `config.py` is missing from the archive, so the bot cannot run as is.
- No link between the EXE and the bot (launch, embedded strings) was found.
- The `.pyc` files retain a developer path: `C:\Users\X-X\Desktop\spam.net 2.0\`. Whether the `.pyc` files match the sources was not verified.

## Session files

`sessions/` contains 271 `.session` files, with another 41 in a nested `sessions.zip`; duplicates are possible. The contents were not opened or checked. They are likely access credentials to other people's accounts. File names (including phone numbers) and contents are not published.

## Host indicators

- mutex `Global\WEBR_PUVV8C7N5VKX`
- unexpected Defender exclusions for the directories listed above
- unfamiliar autorun entries and scheduled tasks
- YARA rule: [`webrat_salat.yar`](webrat_salat.yar) (for the unpacked file or memory)

## MITRE ATT&CK

T1027.002 (packing), T1547.001 (Run/Startup), T1053.005 (Task Scheduler), T1562.001 (Defender exclusions), T1555.003 (browser passwords), T1539 (cookies), T1113 (screen), T1125 (camera), T1123 (audio), T1059.001 / T1059.003 (PowerShell, cmd), T1090 (proxy), T1102.001 (dead drop resolver).

## If the file was run

1. Disconnect the computer from the network.
2. From another device, change passwords, terminate all sessions (Telegram, Discord, Steam, email), enable 2FA; move crypto assets to a new wallet.
3. Reinstall Windows from clean media.

## Limitations

No dynamic analysis of my own was performed. Only the parts related to the configuration were disassembled. The mapping of contracts to networks and the protocol format were not recovered.

---

<a id="russian"></a>

# Статический анализ Stealthintel 1.0: WebRAT (Salat Stealer) под видом «сносера» Telegram

Дата анализа: 13.12.2026. Образец не запускался: анализ строк и заголовков, дизассемблирование и эмуляция отдельных функций расшифровки.

> **Только для защиты и исследования.** В репозитории нет образцов вредоноса, исходников бота, файлов сессий и данных пострадавших. Индикаторы обезврежены (`[.]`). Не открывайте перечисленные домены.

## Содержимое репозитория

- `README.md`: отчёт
- `webrat_salat.yar`: правило YARA

## Вывод

`Stealthintel.exe` — троян удалённого доступа и стилер на Rust семейства **WebRAT / Salat Stealer**. Атрибуция основана на User-Agent `salat/2.0`, мьютексе `Global\WEBR_…` и наборе функций; уверенность высокая. «Лаборатория Касперского» [описывала Rust-вариант WebRAT](https://www.securityweek.com/telegram-widgets-hit-by-rce-demos-malware-warning-days-after-launch/) в ноябре 2026 г.

В архиве также лежат Telegram-бот на Python для массовых жалоб и спама и сотни файлов сессий Telegram.

## Образцы

| Файл | SHA-256 |
|---|---|
| Stealthintel_1_0.zip | `db563deab6528d5ec3b9eea63242499cd58dd2cc7ac21efa988c8366b4e2c57b` |
| Stealthintel.exe (UPX) | `2d6db6f22910e43b8395e074eae30c87368b0ed1250b5f6c7a396191e734d97a` |
| после `upx -d` | `b9e0277c4cfb2e7ec2eb005f393cb1c62e27871f4c0921f79d3b9c245d2900d0` |
| bot/handlers.py | `a8183a7f1f6923eb73192ba67f4f9c82fccb2badb14864c17c98ccc78015ad45` |
| bot/manager.py | `4d0abc688c157e8e0051244cdfbe9b7fe08457ab716bc1d4e48301b6f145825e` |

MD5 архива: `915e57f952d16de605810bf41c011e1e`.

## PE

- PE32+ x64, GUI; 2 558 464 байт, после распаковки 6 503 424 байт
- секции `UPX0/1/2`, энтропия `UPX1` 8.0
- TimeDateStamp: 2026-12-11 21:29:40 UTC (может быть подделан)
- imphash упакованного файла: `b6c0c50925190faee8aea563b239030b`
- основные библиотеки: tokio, rustls, quinn, h3, tungstenite, rusqlite, nokhwa, cpal, zip

## Возможности (по строкам, путям модулей и импортам)

Наличие кода не доказывает, что функция срабатывает при каждом запуске.

**Кража данных**
- браузеры на Chromium и Gecko: пароли, cookies; обход App-Bound Encryption в Chrome
- Telegram `tdata` (Telegram Desktop, AyuGram, Kotatogram и др.), Discord, Steam, Roblox, мессенджер MAX
- криптокошельки и их расширения

**Наблюдение и управление**
- экран (DXGI), веб-камера, микрофон и звук
- cmd/PowerShell, файловый менеджер, диспетчер процессов, загрузка и запуск файлов
- скрытый удалённый рабочий стол через Windows Child Sessions (RDP)
- SOCKS5-прокси: заражённый компьютер может служить узлом для чужого трафика
- признаки перехвата клавиатуры (`SetWindowsHookEx`, `GetAsyncKeyState`), требуют проверки в дизассемблере

**Закрепление и права**
- ключи `Run` в HKCU/HKLM, папка Startup, планировщик задач, служба
- повышение прав через `runas`, запуск от имени SYSTEM
- PowerShell-скрипт добавляет в исключения Defender каталоги Windows, Program Files, Program Files (x86), AppData и LocalAppData

## Сеть

- транспорт: WebSocket и QUIC/HTTP3
- DNS-over-HTTPS: `1.1.1[.]1`, `8.8.8[.]8`, `dns[.]google`
- поиск адреса C2 через блокчейн: JSON-RPC `eth_call`, `tonapi[.]io`, `orbs[.]network`
- User-Agent `salat/2.0`, заголовок `X-HWID`

Перечисленные публичные сервисы легитимны и сами по себе не являются индикаторами компрометации.

## Расшифрованная конфигурация

### Домены C2

| Домен | Встречается в открытых отчётах о Salat (выборочный поиск) |
|---|---|
| `sa1atik[.]cn` | да |
| `wruser[.]org` | да |
| `morkovka[.]cn` | да |
| `fsbrf[.]org` | не найден |
| `cazar[.]cc` | не найден |

Подтверждения: [отчёт Joe Sandbox](https://www.joesandbox.com/analysis/1940350/0/html), [блог D. Danchev](https://ddanchev.blogspot.com/). Доступность доменов не проверялась.

Пути в коде: `/sal/`, `/qqkb/` (полный формат URL не восстановлен).

### Резервный канал через блокчейн

| Что | Значение |
|---|---|
| EVM-контракт | `0x3Fa2c11b9375298B35A9876478BBA404Db42B54d` |
| EVM-контракт | `0x500796973b902fdc9e0C0d0f9e659030Dd1AC91d` |
| EVM-контракт | `0x251346f891582256E6409E5bE41920451Cb4eC6C` |
| TON-адрес | `EQDfYLExdniYJfrqEuXh6piacByNqDCrFSTVqIRA3Yv14Siw` |
| селектор вызова | `0x73d4a13a` (`data()`) |

Песочница зафиксировала обращения к RPC-узлам Ethereum, Polygon и Base (см. ниже). Какой контракт в какой сети, не установлено. Ответы контрактов мной не запрашивались. По структуре кода и открытым отчётам, ответ проверяется встроенным RSA-ключом (вывод, сам ключ не извлекался).

## Динамические данные из песочницы

Образец опубликован на [MalwareBazaar](https://bazaar.abuse.ch/sample/2d6db6f22910e43b8395e074eae30c87368b0ed1250b5f6c7a396191e734d97a/). Только для исследователей, запускать вне изолированной лаборатории нельзя.

Сетевой граф [Joe Sandbox](https://www.joesandbox.com/analysis/2029541) (14.12.2026, оценка 92/100, сработало YARA-правило EtherHiding, есть алерты Suricata):

- DNS-запрос `sa1atik[.]cn` (подтверждает расшифрованный домен; IP в графе не указан). Остальные четыре домена в видимой части графа не встретились
- TON: `tonapi[.]io`, `toncenter[.]com`, `ton.access.orbs[.]network`
- Ethereum: `eth.drpc[.]org`, `ethereum-rpc.publicnode[.]com`, `rpc.mevblocker[.]io` и другие
- Polygon: `polygon.drpc[.]org`, `polygon-bor-rpc.publicnode[.]com`, `rpc-mainnet.matic.quiknode[.]pro` и другие
- Base: `mainnet.base[.]org`

Это легитимные публичные сервисы: по отдельности они не индикаторы компрометации. Обращение одного неизвестного процесса ко многим из них сразу подозрительно.

## Методика расшифровки

1. `upx -d`, карта функций по `.pdata`, перекрёстные ссылки на строки (`pefile`, `capstone`).
2. Найдены ленивые инициализаторы строк с обфускацией вычислениями на стеке.
3. Функции расшифровки выполнены по отдельности в эмуляторе `unicorn`, без доступа к сети и файлам. Вызовы Windows заменены заглушками.

Защита от анализа в этих функциях: ключ зависит от `PEB.BeingDebugged`, `NtQueryInformationProcess` (отладочные порт и объект) и замеров `QueryPerformanceCounter`. Заглушки имитируют машину без отладчика.

| RVA расшифровщика | Результат |
|---|---|
| `0x56d37`, `0x595f0`, `0x5bd92`, `0x5e602`, `0x60df8` | 5 доменов |
| `0x63bd7`, `0x667f6`, `0x693a8` | 3 EVM-контракта |
| `0x6bdca` | TON-адрес |
| `0x6f343` | селектор |

## Python-часть («spam.net 2.0»)

`aiogram` + `Telethon`. Управляется администраторами через бота и использует пул `.session`: массовые жалобы, спам, вступление и выход из чатов, приглашения, смена профилей, накрутка рефералов.

- В просмотренных фрагментах и поиске по `exec`, `subprocess` и подобным вызовам бэкдор не найден. Это не полный аудит кода.
- `config.py` в архиве отсутствует, поэтому в таком виде бот не запустится.
- Связи между EXE и ботом (запуск, встроенные строки) не обнаружено.
- В `.pyc` остался путь разработчика: `C:\Users\X-X\Desktop\spam.net 2.0\`. Соответствие `.pyc` исходникам не проверялось.

## Файлы сессий

В `sessions/` 271 файл `.session`, ещё 41 во вложенном `sessions.zip`; возможны дубликаты. Содержимое не открывалось и не проверялось. Вероятно, это доступы к чужим аккаунтам. Имена файлов (в том числе номера телефонов) и содержимое не публикуются.

## Индикаторы на хосте

- мьютекс `Global\WEBR_PUVV8C7N5VKX`
- неожиданные исключения Defender для перечисленных выше каталогов
- незнакомые записи автозапуска и задачи планировщика
- правило YARA: [`webrat_salat.yar`](webrat_salat.yar) (для распакованного файла или памяти)

## MITRE ATT&CK

T1027.002 (упаковка), T1547.001 (Run/Startup), T1053.005 (планировщик), T1562.001 (исключения Defender), T1555.003 (пароли браузеров), T1539 (cookies), T1113 (экран), T1125 (камера), T1123 (звук), T1059.001 / T1059.003 (PowerShell, cmd), T1090 (прокси), T1102.001 (dead drop resolver).

## Если файл запускали

1. Отключить компьютер от сети.
2. С другого устройства сменить пароли, завершить все сеансы (Telegram, Discord, Steam, почта), включить 2FA; криптоактивы перевести на новый кошелёк.
3. Переустановить Windows с чистого носителя.

## Ограничения

Собственный динамический анализ не проводился. Дизассемблированы только участки, связанные с конфигурацией. Привязка контрактов к сетям и формат протокола не восстановлены.

---

<a id="chinese"></a>

# Stealthintel 1.0 静态分析：伪装成 Telegram「封号工具」的 WebRAT (Salat Stealer)

分析日期：2026 年 12 月 13 日。样本未被运行：分析内容包括字符串和文件头、反汇编，以及对个别解密函数的模拟执行。

> **仅用于防御与研究。** 本仓库不包含恶意软件样本、机器人源代码、会话文件或受害者数据。所有指标均已无害化处理（`[.]`）。请勿访问所列域名。

## 仓库内容

- `README.md`：分析报告
- `webrat_salat.yar`：YARA 规则

## 结论

`Stealthintel.exe` 是用 Rust 编写的远程访问木马和信息窃取器，属于 **WebRAT / Salat Stealer** 家族。归属依据为 User-Agent `salat/2.0`、互斥体 `Global\WEBR_…` 以及功能集合，置信度较高。卡巴斯基曾在 2026 年 11 月[描述过 WebRAT 的 Rust 变种](https://www.securityweek.com/telegram-widgets-hit-by-rce-demos-malware-warning-days-after-launch/)。

压缩包中还包含一个用于批量举报和刷屏的 Python Telegram 机器人，以及数百个 Telegram 会话文件。

## 样本

| 文件 | SHA-256 |
|---|---|
| Stealthintel_1_0.zip | `db563deab6528d5ec3b9eea63242499cd58dd2cc7ac21efa988c8366b4e2c57b` |
| Stealthintel.exe (UPX) | `2d6db6f22910e43b8395e074eae30c87368b0ed1250b5f6c7a396191e734d97a` |
| `upx -d` 脱壳后 | `b9e0277c4cfb2e7ec2eb005f393cb1c62e27871f4c0921f79d3b9c245d2900d0` |
| bot/handlers.py | `a8183a7f1f6923eb73192ba67f4f9c82fccb2badb14864c17c98ccc78015ad45` |
| bot/manager.py | `4d0abc688c157e8e0051244cdfbe9b7fe08457ab716bc1d4e48301b6f145825e` |

压缩包 MD5：`915e57f952d16de605810bf41c011e1e`。

## PE 信息

- PE32+ x64，GUI 程序；2,558,464 字节，脱壳后 6,503,424 字节
- 节区 `UPX0/1/2`，`UPX1` 熵值 8.0
- TimeDateStamp：2026-12-11 21:29:40 UTC（可能被伪造）
- 加壳文件的 imphash：`b6c0c50925190faee8aea563b239030b`
- 主要库：tokio、rustls、quinn、h3、tungstenite、rusqlite、nokhwa、cpal、zip

## 功能（依据字符串、模块路径和导入表）

代码的存在并不能证明该功能在每次运行时都会触发。

**数据窃取**
- 基于 Chromium 和 Gecko 的浏览器：密码、cookies；绕过 Chrome 的 App-Bound Encryption
- Telegram `tdata`（Telegram Desktop、AyuGram、Kotatogram 等）、Discord、Steam、Roblox、MAX 即时通讯软件
- 加密货币钱包及其扩展

**监控与控制**
- 屏幕（DXGI）、摄像头、麦克风和音频
- cmd/PowerShell、文件管理器、进程管理器、文件下载与执行
- 通过 Windows Child Sessions（RDP）实现隐藏的远程桌面
- SOCKS5 代理：被感染的计算机可被用作第三方流量的中继节点
- 存在键盘记录迹象（`SetWindowsHookEx`、`GetAsyncKeyState`），需在反汇编中进一步确认

**持久化与提权**
- HKCU/HKLM 中的 `Run` 键、Startup 文件夹、计划任务、服务
- 通过 `runas` 提权，以 SYSTEM 身份运行
- PowerShell 脚本会将 Windows、Program Files、Program Files (x86)、AppData 和 LocalAppData 目录加入 Defender 排除项

## 网络

- 传输方式：WebSocket 和 QUIC/HTTP3
- DNS-over-HTTPS：`1.1.1[.]1`、`8.8.8[.]8`、`dns[.]google`
- 通过区块链查找 C2 地址：JSON-RPC `eth_call`、`tonapi[.]io`、`orbs[.]network`
- User-Agent `salat/2.0`，`X-HWID` 请求头

上述公共服务本身是合法的，其自身并不构成入侵指标。

## 解密得到的配置

### C2 域名

| 域名 | 是否出现在公开的 Salat 报告中（抽样检索） |
|---|---|
| `sa1atik[.]cn` | 是 |
| `wruser[.]org` | 是 |
| `morkovka[.]cn` | 是 |
| `fsbrf[.]org` | 未找到 |
| `cazar[.]cc` | 未找到 |

佐证来源：[Joe Sandbox 报告](https://www.joesandbox.com/analysis/1940350/0/html)、[D. Danchev 的博客](https://ddanchev.blogspot.com/)。未检查域名是否仍可访问。

代码中的路径：`/sal/`、`/qqkb/`（完整 URL 格式未还原）。

### 区块链备用通道

| 项目 | 值 |
|---|---|
| EVM 合约 | `0x3Fa2c11b9375298B35A9876478BBA404Db42B54d` |
| EVM 合约 | `0x500796973b902fdc9e0C0d0f9e659030Dd1AC91d` |
| EVM 合约 | `0x251346f891582256E6409E5bE41920451Cb4eC6C` |
| TON 地址 | `EQDfYLExdniYJfrqEuXh6piacByNqDCrFSTVqIRA3Yv14Siw` |
| 调用选择器 | `0x73d4a13a`（`data()`） |

沙箱记录到对 Ethereum、Polygon 和 Base RPC 节点的请求（见下文）。尚无法确定哪个合约属于哪条链。我没有查询过这些合约的返回值。根据代码结构和公开报告，返回结果由内置的 RSA 密钥验证（这是推断，密钥本身未被提取）。

## 沙箱动态数据

该样本已发布在 [MalwareBazaar](https://bazaar.abuse.ch/sample/2d6db6f22910e43b8395e074eae30c87368b0ed1250b5f6c7a396191e734d97a/)。仅供研究人员使用，切勿在隔离实验环境之外运行。

[Joe Sandbox](https://www.joesandbox.com/analysis/2029541) 网络图（2026 年 12 月 14 日，评分 92/100，触发了 EtherHiding YARA 规则，并有 Suricata 告警）：

- 对 `sa1atik[.]cn` 的 DNS 查询（印证了解密出的域名；图中未给出 IP）。其余四个域名未出现在图的可见部分
- TON：`tonapi[.]io`、`toncenter[.]com`、`ton.access.orbs[.]network`
- Ethereum：`eth.drpc[.]org`、`ethereum-rpc.publicnode[.]com`、`rpc.mevblocker[.]io` 等
- Polygon：`polygon.drpc[.]org`、`polygon-bor-rpc.publicnode[.]com`、`rpc-mainnet.matic.quiknode[.]pro` 等
- Base：`mainnet.base[.]org`

这些都是合法的公共服务：单独来看并不是入侵指标。但如果同一个未知进程同时访问其中许多服务，则十分可疑。

## 解密方法

1. 使用 `upx -d` 脱壳，依据 `.pdata` 建立函数表，并对字符串做交叉引用（`pefile`、`capstone`）。
2. 发现了通过栈上计算进行混淆的惰性字符串初始化函数。
3. 在 `unicorn` 模拟器中逐个执行解密函数，不提供网络和文件访问。Windows API 调用被替换为桩函数。

这些函数中的反分析手段：密钥取决于 `PEB.BeingDebugged`、`NtQueryInformationProcess`（调试端口和调试对象）以及 `QueryPerformanceCounter` 的计时。桩函数模拟的是没有调试器的机器。

| 解密函数 RVA | 结果 |
|---|---|
| `0x56d37`、`0x595f0`、`0x5bd92`、`0x5e602`、`0x60df8` | 5 个域名 |
| `0x63bd7`、`0x667f6`、`0x693a8` | 3 个 EVM 合约 |
| `0x6bdca` | TON 地址 |
| `0x6f343` | 选择器 |

## Python 部分（「spam.net 2.0」）

`aiogram` + `Telethon`。由管理员通过机器人控制，使用 `.session` 会话池：批量举报、刷屏、加入和退出聊天、邀请、修改个人资料、刷推荐。

- 在我查看的代码片段中，以及对 `exec`、`subprocess` 等调用的搜索中，均未发现后门。这并非完整的代码审计。
- 压缩包中缺少 `config.py`，因此机器人无法按现状运行。
- 未发现 EXE 与机器人之间的关联（启动关系、内嵌字符串）。
- `.pyc` 中保留了开发者路径：`C:\Users\X-X\Desktop\spam.net 2.0\`。未验证 `.pyc` 与源代码是否一致。

## 会话文件

`sessions/` 中有 271 个 `.session` 文件，嵌套的 `sessions.zip` 中还有 41 个；可能存在重复。文件内容未被打开或检查。它们很可能是他人账号的访问凭据。文件名（包括手机号码）和内容均不公开。

## 主机端指标

- 互斥体 `Global\WEBR_PUVV8C7N5VKX`
- 上述目录被意外加入 Defender 排除项
- 陌生的自启动项和计划任务
- YARA 规则：[`webrat_salat.yar`](webrat_salat.yar)（用于脱壳后的文件或内存）

## MITRE ATT&CK

T1027.002（加壳）、T1547.001（Run/Startup）、T1053.005（计划任务）、T1562.001（Defender 排除项）、T1555.003（浏览器密码）、T1539（cookies）、T1113（屏幕）、T1125（摄像头）、T1123（音频）、T1059.001 / T1059.003（PowerShell、cmd）、T1090（代理）、T1102.001（dead drop resolver）。

## 如果运行过该文件

1. 让计算机断开网络。
2. 在另一台设备上修改密码，终止所有会话（Telegram、Discord、Steam、邮箱），启用 2FA；将加密资产转移到新钱包。
3. 使用干净的安装介质重装 Windows。

## 局限性

未进行自己的动态分析。仅反汇编了与配置相关的部分。合约与网络的对应关系以及协议格式未被还原。

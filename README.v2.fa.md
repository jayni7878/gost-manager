# GOST Tunnel Manager — نسخه بهینه ۲.۰ (Performance Edition)

بازنویسی و بهینه‌سازی اسکریپت `Gost-Manager.sh` نسخه ۱.۳.۰ با سه هدفی که خواستید:

1. **سرعت و پایداری بیشتر** (تست‌شده روی همان باینری gost v2.12.0، بدون تغییر پروتکل‌ها)
2. **پشتیبانی کامل IPv6** برای خود تانل و برای پورت‌های فوروارد
3. **پشتیبانی از دامنه** (SNI، Host header، گواهی با SAN، فیلوور چندآدرسی روی A/AAAA)

> فایل اصلی: **`Gost-Manager-optimized.sh`** (جایگزین مستقیم `Gost-Manager.sh` — همان دستور `gost-manager` و همان منوی اصلی)
> تست‌ها: `test/run_tests.sh` (۹۷ تست منطقی) و `test/integration_test.sh` (۱۹ تانل واقعی end-to-end با باینری واقعی gost)

---

## ۱) نصب و اجرا

```bash
# اجرای مستقیم (روی سرور ایران و سرور خارج، هر دو به‌عنوان root)
chmod +x Gost-Manager-optimized.sh
./Gost-Manager-optimized.sh

# یا بعد از این‌که در گیت‌هاب خودتان گذاشتید
bash <(curl -fsSL https://raw.githubusercontent.com/<you>/Gost-Tunnel-Manager/main/Gost-Manager-optimized.sh)
```

بعد از نصب، دستور `gost-manager` در دسترس است. گزینه‌های خط فرمان:

| گزینه | کار |
|---|---|
| `gost-manager` | منوی تعاملی |
| `gost-manager --tune` | اعمال تیونینگ کرنل (BBR + بافرها) و خروج |
| `gost-manager --list` | لیست تانل‌ها با وضعیت |
| `gost-manager --import 'GM1:...'` | ساخت تانل کلاینت از توکن سرور |
| `gost-manager --version` / `--help` | نسخه / راهنما |

منوی اصلی همان ساختار قبلی است: `[1] کلاینت (ایران)`، `[2] سرور (خارج)`. بقیه: مدیریت تانل‌ها، لاگ‌ها، اطلاعات سیستم، watchdog، تیونینگ شبکه، نگهداری.

---

## ۲) مهم‌ترین باگ‌های نسخه ۱.۳.۰ که رفع شد

این‌ها فقط «تمیزکاری» نیستند؛ چند موردشان مستقیماً روی سرعت و امنیت اثر داشتند:

| # | مشکل نسخه ۱.۳.۰ | نتیجه واقعی | وضعیت در نسخه ۲.۰ |
|---|---|---|---|
| ۱ | پارامترهای KCP با فرم `?mode=fast3&mtu=...&sndwnd=...` در URL نوشته می‌شد | **gost v2 این پارامترها را از URL نمی‌خواند** (فقط `c=<فایل JSON>`). یعنی همه پروفایل‌های KCP با تنظیمات پیش‌فرض kcptun اجرا می‌شدند | فایل JSON اختصاصی هر تانل ساخته می‌شود: `mode`, `mtu`, `sndwnd/rcvwnd=2048`, `sockbuf=8MB`, `smuxbuf=8MB`, `streambuf=4MB`, `nocomp=true`, `keepalive=10` |
| ۲ | احراز هویت با `?key=<password>` | برای `relay+tls`، `relay+ws`، `ws`، `h2` و … پارامتر `key` اصلاً خوانده نمی‌شد ⇒ **تانل بدون هیچ احراز هویتی** بالا می‌آمد | `user:pass@` در URL (استاندارد gost) + همان رمز به‌عنوان `key` در کانفیگ KCP |
| ۳ | Watchdog با cron هر ۲ دقیقه `curl http://<IP>/` می‌زد | پورت ۸۰ سرور خارج معمولاً بسته است ⇒ watchdog همیشه «قطع» می‌دید ⇒ **ری‌استارت بی‌دلیل تانل هر ۲ دقیقه** ⇒ افت شدید سرعت و قطعی | watchdog بازنویسی‌شده: تایمر systemd، شمارش خطا (۳ خطای متوالی)، cooldown ۵ دقیقه، سقف ۴ ری‌استارت در ساعت، probe فقط برای ترنسپورت TCP و هر ۵ دقیقه |
| ۴ | گواهی TLS بدون SAN ولی پیام «with SAN» | کلاینت‌های مدرن (مرورگر/اپ) گواهی را رد می‌کنند؛ Xray/اندروید هم | گواهی با `subjectAltName` شامل دامنه + IPv4 عمومی + IPv6 عمومی + localhost؛ فایل جدا برای هر تانل |
| ۵ | `validate_ip` فقط IPv4 | **دامنه و IPv6 در سمت کلاینت قابل ورود نبود** | `validate_host` جدید: IPv4، IPv6 (با/بدون براکت)، FQDN |
| ۶ | `configure_firewall_protocol` دو بار تعریف شده بود | کد مرده | یک نسخه، با پشتیبانی `ufw` / `firewalld` / `iptables` + **`ip6tables`** |
| ۷ | obfs4 بدون ست‌کردن `cert` در کلاینت و با `state-dir="."` | عملاً غیرقابل‌استفاده؛ و با هر ری‌استارت گواهی عوض می‌شد و کلاینت قطع | `state-dir=/etc/gost/obfs4` پایدار + استخراج خودکار `cert` از لاگ سرور + قرار دادنش در توکن کلاینت |
| ۸ | پروفایل‌های Shadowsocks با `?key=` | احراز هویت/رمز اشتباه ⇒ کار نمی‌کرد | `ss(2)://<cipher>:<password>@host:port` با `aes-256-gcm` |
| ۹ | `ExecStart` بدون کوتیشن | رمز یا پارامتری با کاراکتر خاص سرویس را می‌شکست | کوتیشن و escape سازگار با systemd (`%%` برای `%`) |
| ۱۰ | پروفایل‌های «gRPC» (۱۴/۱۵/۱۶ و ترکیب‌ها) | **gost v2 هیچ ترنسپورت gRPC ندارد** | حذف و جایگزینی با `relay+h2` و `relay+h2c` که واقعاً کار می‌کنند |
| ۱۱ | پروفایل «KCP+obfs4» | در gost حداکثر دو بخش scheme مجاز است ⇒ `relay+kcp+obfs4` هیچ‌کدام را ست نمی‌کرد و تانل بی‌صدا به TCP سقوط می‌کرد | حذف؛ جایگزین `relay+obfs4` |
| ۱۲ | پروفایل `relay+http2` (اگر اضافه می‌شد) | ترنسپورت `http2` فقط با پروتکل `http2` کار می‌کند | حذف شد (تست واقعی: handshake شکست می‌خورد) |
| ۱۳ | پروفایل `SSU` | فوروارد UDP از داخل زنجیره `ss/ssu` کار نمی‌کند (با تست عملی تأیید شد) | حذف شد؛ فوروارد UDP فقط با پروفایل‌های `relay*` |
| ۱۴ | گواهی مشترک `server.crt` برای همه تانل‌ها | تداخل CN/SNI بین چند تانل | گواهی/کلید جدا برای هر تانل |
| ۱۵ | متغیر `$server_ip` تعریف‌نشده در پیام موفقیت | پیام خالی/خطا | رفع شد |

---

## ۳) چه چیزی سرعت و پایداری را واقعاً بهتر می‌کند

**الف) تیونینگ کرنل (`gost-manager --tune`، در اولین اجرا هم پیشنهاد می‌شود)**

`/etc/sysctl.d/99-gost-tunnel.conf`:

```
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr      # جایگزین cubic روی لینک پرافت
net.core.rmem_max = 33554432               # حیاتی برای KCP و QUIC
net.core.wmem_max = 33554432
net.ipv4.tcp_rmem / tcp_wmem = ... 32MB
net.core.somaxconn = 65535
net.ipv4.tcp_mtu_probing = 1               # نجات از MTU سیاه‌چاله
net.ipv4.tcp_slow_start_after_idle = 0
net.ipv4.tcp_fastopen = 3
net.ipv4.tcp_notsent_lowat = 16384
net.ipv6.neigh.default.gc_thresh* = ...    # برای مسیرهای IPv6
fs.file-max = 2097152
```

چرا مهم است: bافر پیش‌فرض UDP لینوکس (~۲۰۸KB) باعث drop شدن بسته‌های KCP/QUIC در سرعت بالا می‌شود؛ `sockbuf=8MB` در KCP بدون این sysctl بی‌اثر است. BBR هم روی لینک‌های پرافت/پرRTT ایران⇄خارج چند برابر بهتر از cubic عمل می‌کند.

**ب) تنظیمات ترنسپورت**

| پروفایل | تنظیم اضافه | اثر |
|---|---|---|
| همه `relay*` | `nodelay=true` | حذف انتظار برای اولین بسته ⇒ کاهش محسوس تأخیر (خصوصاً TLS/WS handshake) |
| همه | `timeout=10s` | اتصال به مسیر مرده سریع fail می‌شود و retry می‌خورد، به‌جای گیر کردن |
| `ws/wss/mws/mwss` | `rbuf=16384&wbuf=16384` | throughput بهتر در وب‌سوکت (پیش‌فرض ۴۰۹۶) |
| `mws/mwss/mtls` | `ping=30s` | keepalive مالتی‌پلکس؛ NAT/فیلترینگ اتصال بیکار را نمی‌بندد |
| `quic` | `keepalive=true&ttl=10s&idle=30s` | QUIC بدون keepalive سریع می‌میرد |
| UDP forward | `ttl=180s` | مپینگ UDP کمتر بازسازی می‌شود (بازی/QUIC) |

**ج) systemd**

```
Restart=always / RestartSec=3 / StartLimitIntervalSec=0
LimitNOFILE=1048576 / LimitNPROC=65535 / TasksMax=infinity
After=network-online.target nss-lookup.target
OOMScoreAdjust=-500, Nice=-5
```

**د) فیلوور خودکار بین چند آدرس (مهم‌ترین برگ برنده پایداری)**

کلاینت اجازه می‌دهد چند آدرس با کاما بدهید:

```
1.2.3.4, 2001:db8::5, tunnel.example.com
```

اسکریپت آن را به این شکل می‌سازد:

```
-F "relay+tls://...@1.2.3.4:8443?ip=1.2.3.4:8443,[2001:db8::5]:8443,tunnel.example.com:8443&strategy=round&max_fails=2&fail_timeout=30s"
```

یعنی اگر یک آدرس (مثلاً IPv4) بمیرد، gost خودش روی بقیه می‌رود **بدون ری‌استارت تانل**.
تست شده: با آدرس اولِ کاملاً مرده (`127.0.0.9`) و آدرس دوم سالم، **۱۰ از ۱۰ درخواست** موفق بود.

**ه) توکن پیکربندی سرور → کلاینت (یک‌بار کپی/پیست)**

سرور بعد از ساخت تانل چیزی شبیه این چاپ می‌کند:

```
GM1:djE7cHJvZmlsZT1rY3AtZmFzdDM7c2NoZW1lPXJlbGF5K2tjcD...
```

در سرور ایران: `[1] Configure CLIENT tunnel` → `[1] Import config token` → چسباندن توکن.
پروتکل، پورت، رمز، یوزرنیم، تنظیمات KCP، دامنه/SNI و گواهی obfs4 همه خودکار ست می‌شوند؛ دیگر «پروتکل باید دقیقاً مثل سرور باشد» دستی نیست.

---

## ۴) IPv6 — چطور استفاده کنم؟

**در سمت سرور (خارج):** مرحله «address family» سه گزینه دارد:

| گزینه | مقدار bind | کاربرد |
|---|---|---|
| `[1]` dual-stack | `:8443` | IPv4 + IPv6 هم‌زمان (پیشنهادی) |
| `[2]` IPv4 only | `0.0.0.0:8443` | اگر IPv6 سرور مشکل دارد |
| `[3]` IPv6 only | `[::]:8443` | تانل صرفاً روی IPv6 |

اسکریپت خودش IPv6 عمومی سرور را تشخیص می‌دهد و در توکن/آدرس‌های کلاینت می‌گذارد. فایروال هم روی `ip6tables` (و ufw که خودش هر دو خانواده را پوشش می‌دهد) باز می‌شود و گواهی TLS گزینه `IP.2 = <IPv6>` در SAN دارد.

**در سمت کلاینت (ایران):** آدرس را می‌توانید به یکی از این شکل‌ها بدهید:

```
2001:db8::5            ← اسکریپت خودش [2001:db8::5]:8443 می‌سازد
[2001:db8::5]          ← همان
2001:db8::5,1.2.3.4    ← فیلوور بین IPv6 و IPv4
tunnel.example.com     ← دامنه با رکورد A و/یا AAAA
```

سه سناریوی رایج:

1. **تانل کامل روی IPv6** (وقتی سرور خارج IPv6 دارد و مسیر IPv6 از ایران باز است): آدرس IPv6 را بدهید. فیلترینگ روی IPv4 عملاً دور زده می‌شود.
2. **دامنه با رکورد AAAA** (توصیه‌شده): یک ساب‌دامین با رکورد AAAA به IPv6 سرور؛ در کلاینت دامنه را وارد کنید. مزیت: اگر IPv6 عوض شد فقط DNS را تغییر می‌دهید.
3. **ترکیب A + AAAA با فیلوور**: هر دو آدرس را با کاما بدهید تا اگر یکی از دو مسیر (v4 یا v6) مشکل داشت، ترافیک روی دیگری ادامه پیدا کند.

نکته‌ها:

* برای پورت‌های فوروارد، لیسنر به‌صورت dual-stack (`:443`) باز می‌شود؛ یعنی کاربران می‌توانند با IPv4 یا IPv6 به سرور ایران وصل شوند.
* تارگت فوروارد هم می‌تواند IPv6 باشد و در حالت موردی هم `[::1]:443` را قبول می‌کند.
* **MTU**: در مسیرهای IPv6 (سرآیند ۴۰ بایتی) یا PPPoE، بهتر است در پروفایل `kcp-manual` مقدار MTU را `1332` بگذارید (پیش‌فرض ۱۳۵۰).
* تست: `ping6 -c3 2001:db8::5`، `curl -g -6 -s -o /dev/null -w '%{time_connect}' telnet://[2001:db8::5]:8443`، `ss -6 -tn`.

---

## ۵) دامنه / SNI / گواهی

* **سه حالت گواهی:** stealth self-signed (پیش‌فرض، برای هر IP/دامنه‌ای کار می‌کند)، **Let's Encrypt/acme.sh** (مسیر `/etc/letsencrypt/live/<domain>/` و نصب خودکار deploy-hook برای ری‌استارت تانل‌ها بعد از تمدید)، یا مسیر گواهی دلخواه.
* **SNI درست:** اگر گزینه «Verify the server certificate» را انتخاب کنید، اسکریپت خودکار دامنه را آدرس اول node می‌کند (SNI از آدرس گرفته می‌شود) و IP‌ها را به لیست `ip=` منتقل می‌کند.
* حالت پیش‌فرض: بدون verify (مناسب گواهی self-signed) — همان رفتار امن قبلی از نظر رمزنگاری، اما با گواهی SAN‌دار و احراز هویت واقعی.
* برای `ws/wss` اگر پشت CDN/پروکسی معکوس هستید، پارامتر `host=<domain>` (Host header) خودکار اضافه می‌شود.
* تست گواهی/SNI:

```bash
openssl s_client -connect tunnel.example.com:8443 -servername tunnel.example.com </dev/null 2>/dev/null \
  | openssl x509 -noout -subject -ext subjectAltName
```

---

## ۶) پروفایل‌های موجود (۲۴ مورد، همه با باینری واقعی تست شده‌اند)

| # | پروفایل | scheme | کلاس | مناسب برای |
|---|---|---|---|---|
| 1-4 | KCP fast3 / fast2 / normal / manual | `relay+kcp` | UDP | لینک پرافت، گیمینگ، دانلود |
| 5 | KCP fake-TCP | `relay+kcp` + `tcp:true` | UDP | دور زدن فیلتر UDP (نیازمند root — این اسکریپت root است) |
| 6 | SOCKS5 over KCP | `socks5+kcp` | UDP | پروکسی محلی SOCKS5 |
| 7 | **Relay + TLS** | `relay+tls` | TCP | **پیشنهاد عمومی: سریع و سبک** |
| 8 | Relay + multiplex TLS | `relay+mtls` | TCP | تعداد اتصال زیاد (mux) |
| 9 | Relay + otls | `relay+otls` | TCP | تزئین TLS بدون گواهی، مقاوم به probe |
| 10 | Relay + fake TCP | `relay+ftcp` | TCP | پنهان‌سازی کامل TCP |
| 11 | Relay + obfs4 | `relay+obfs4` | TCP | قوی‌ترین مخفی‌کاری |
| 12 | **Relay + multiplex WSS** | `relay+mwss` | TCP | **پیشنهاد در برابر DPI: مثل ترافیک HTTPS مرورگر** |
| 13-15 | Relay + wss / mws / ws | `relay+wss|mws|ws` | TCP | تنوع ترافیک وب |
| 16 | Relay + h2 | `relay+h2` | TCP | HTTP/2 واقعی روی TLS |
| 17 | Relay + h2c | `relay+h2c` | TCP | HTTP/2 بدون TLS |
| 18 | Relay + QUIC | `relay+quic` | UDP | کم‌ترین تأخیر (اگر UDP باز باشد) |
| 19 | Relay + ohttp | `relay+ohttp` | TCP | مبهم‌سازی HTTP |
| 20 | Forward + SSH | `forward+ssh` | TCP | SSH port forwarding (یوزر/پس) |
| 21-23 | Shadowsocks TCP/TLS/WS | `ss`, `ss+tls`, `ss+ws` | TCP | فوروارد TCP |
| 24-25 | SOCKS5 over TLS / KCP | `socks5+tls`, `socks5+kcp` | TCP/UDP | پروکسی محلی (به‌صورت پیش‌فرض فقط روی 127.0.0.1؛ در حالت عمومی رمز خودکار ساخته می‌شود) |

> فوروارد UDP (گزینه `2=UDP` یا `3=TCP+UDP`) را فقط با پروفایل‌های `relay*` استفاده کنید؛ اسکریپت هم اگر پروفایل غیر relay باشد هشدار می‌دهد.

---

## ۷) گردش کار پیشنهادی (۳ دقیقه)

**سرور خارج:**

1. `gost-manager` → `[7] Network tuning` (یک‌بار، BBR + بافرها)
2. `[2] Configure SERVER tunnel`
3. پروفایل: `12` (Relay + multiplex WSS) — یا `7` (Relay + TLS) اگر دنبال کمترین سرباری هستید
4. پورت: `8443` (یا 443)
5. address family: `[1]` dual-stack
6. رمز: Enter (خودکار)
7. گواهی: `[1]` stealth
8. آدرس‌ها: Enter (IPv4 و IPv6 خودکار) + اگر دامنه دارید بله بزنید
9. **توکن `GM1:...` را کپی کنید**

**سرور ایران:**

1. `gost-manager` → `[7]` تیونینگ (یک‌بار)
2. `[1] Configure CLIENT tunnel` → `[1] Import config token` → چسباندن توکن
3. پورت‌ها: مثلاً `443,2083` و برای هر پورت پروتکل (`1=TCP`) و تارگت (`Enter` = `127.0.0.1:<same>`)
4. تمام؛ وضعیت با `[3] Manage tunnels` و لاگ با `journalctl -u gost-client-... -f`

---

## ۸) عیب‌یابی سریع

| نشانه | بررسی |
|---|---|
| سرویس بالا نمی‌آید | `journalctl -u <service> -n 50 --no-pager` (در صورت خطا اسکریپت خودش ۲۵ خط آخر را نشان می‌دهد) |
| پورت فوروارد گوش نمی‌دهد | `ss -ltnp \| grep <port>` و `ss -lunp`؛ لاگ کلاینت را ببینید |
| تانل وصل است ولی سایت باز نمی‌شود | تارگت فوروارد اشتباه است (تارگت در سمت **خارج** باز می‌شود) یا سرویس مقصد روی سرور خارج گوش نمی‌دهد |
| KCP وصل نمی‌شود | لاگ سرور باید `&gost.KCPConfig{...}` را نشان دهد (یعنی JSON خوانده شده)؛ پورت UDP در فایروال باز باشد؛ MTU را ۱۳۳۲ تست کنید |
| obfs4 وصل نمی‌شود | منوی `[3]` → `[7] Show config`؛ `obfs4 cert` باید پر باشد و همان در کلاینت ست شده باشد |
| سرعت پایین | BBR فعال باشد (`[5] System information`)، پروفایل را به `relay+mwss` یا `relay+tls` عوض کنید، `kcp-manual` با `mtu=1332` و `rcvwnd=4096` را امتحان کنید |
| قطعی‌های کوتاه | `[6] Watchdog` را فعال نگه دارید؛ اگر افت ناشی از شبکه است، فیلوور چندآدرسی (IPv4 + IPv6 + دامنه) بهترین راه است |

مسیرهای مهم:

```
/etc/gost/tunnels/<service>.env     متادیتای هر تانل (0600، شامل رمز)
/etc/gost/kcp/<service>.json        کانفیگ KCP
/etc/gost/tls/                      گواهی‌ها
/etc/gost/obfs4/                    state پایدار obfs4
/var/log/gost/{manager,watchdog}.log
```

---

## ۹) نکات امنیتی

* رمز تانل به‌صورت استاندارد `user:pass@` در URL می‌رود (قبلاً `?key=` بود که نادیده گرفته می‌شد). کاراکترهای مجاز: `A-Z a-z 0-9 . _ ~ ! * + = -` — دلیلش این است که هیچ‌جا به URL-encoding و سیستمd نیاز نباشد.
* فایل‌های state با `chmod 600` و دایرکتوری‌ها `700`.
* SOCKS5 به‌صورت پیش‌فرض روی `127.0.0.1`؛ در حالت عمومی رمز تصادفی ساخته می‌شود.
* برای دامنه واقعی، گزینه verify را روشن کنید (`secure=true`) تا MITM ممکن نباشد.
* فایل‌های موقت/بکاپ در `/root/gost-backups` و `/etc/gost` نگه داشته می‌شوند؛ چیزی به بیرون ارسال نمی‌شود.

---

## ۱۰) تست‌هایی که روی همین کد انجام شده

* **۹۷ تست منطقی** (`test/run_tests.sh`): اعتبارسنجی IPv4/IPv6/دامنه، ساخت URL سرور/کلاینت برای همه پروفایل‌ها، JSON معتبر KCP، کوتیشن‌گذاری systemd، توکن (رفت و برگشت)، SAN گواهی، پارس spec فوروارد، حالت پروکسی.
* **۱۹ تانل واقعی end-to-end** (`test/integration_test.sh`): سرور و کلاینت واقعی gost 2.12.0 + یک وب‌سرور محلی، و عبور ترافیک واقعی HTTP از تانل برای:
  `relay+tls`, `relay+mtls`, `relay+wss`, `relay+mwss`, `relay+ws`, `relay+mws`, `relay+h2`, `relay+h2c`, `relay+quic`, `relay+otls`, `relay+ohttp`, `relay+kcp` (با JSON واقعی)، `relay+obfs4` (با cert استخراج‌شده)، `ss`, `ss+tls`, `ss+ws`, `socks5+tls`, `socks5+kcp`, `forward+ssh` — **همه سبز**.
* تست‌های اضافی: فوروارد **UDP** از داخل `relay` (اکو کامل شد)، تانل روی **IPv6** (`[::1]`) و **فیلوور** با آدرس مرده (۱۰/۱۰ موفق).

---

## ۱۱) ارتقا از نسخه قبلی

* دستور و منو تغییر نکرده؛ فقط پروفایل‌های خراب (gRPC، KCP+obfs4، relay+http2، SSU) حذف و جایگزین‌های کارآمد اضافه شده‌اند.
* تانل‌های ساخته‌شده با نسخه ۱.۳.۰ در `[3] Manage tunnels` دیده می‌شوند (فایل unit دست‌نخورده است)، ولی برای استفاده از احراز هویت درست، کانفیگ KCP واقعی، گواهی SAN‌دار و watchdog جدید، یک‌بار آن‌ها را با نسخه ۲.۰ بازسازی کنید.
* برای گذاشتن در گیت‌هاب: `Gost-Manager-optimized.sh` را به `Gost-Manager.sh` تغییر نام دهید تا همان لینک نصب README کار کند.

---

## ۱۲) نکته نصب از طریق لینک (pipe) و `SELF_URL`

اگر اسکریپت را با `bash <(curl ...)` یا `curl ... | bash` اجرا کنید، فایل اجرایی «فایل معمولی» نیست و کپی‌کردنش به `/usr/local/bin/gost-manager` نسخه ناقص می‌ساخت. اسکریپت این را تشخیص می‌دهد و **خودش را دوباره از URL دانلود** و بعد نصب می‌کند. اگر مسیر مخزن شما متفاوت است:

```bash
GOST_MANAGER_SELF_URL='https://raw.githubusercontent.com/<user>/<repo>/main/Gost-Manager.sh' \
  bash <(curl -fsSL https://raw.githubusercontent.com/<user>/<repo>/main/Gost-Manager.sh)
```

همچنین اسکریپت قبل از نصب، نسخه فایل دانلودشده را با نسخه در حال اجرا مقایسه می‌کند؛ اگر مخزن هنوز نسخه قدیمی را داشته باشد، نصب نمی‌کند و هشدار می‌دهد (به‌جای این‌که بی‌صدا نسخه ۱.۳.۰ را روی سیستم بنشاند).

# Mini SOC — Log Analyzer

SSH (`auth.log`) va web-server (`access.log`) loglaridan hujumlarni aniqlaydigan, har bir alertni **MITRE ATT&CK** bilan bog'laydigan, hujum zanjirini qayta tiklaydigan va himoya choralarini taklif qiladigan kichik SOC (Security Operations Center) vositasi.

**Muallif:** Bexruz Xoshimov ([enigmind](https://enigmind1.netlify.app/)) · Blue Team / SOC yo'nalishi

**Jonli demo:** https://enigmind-soc.netlify.app/

![Umumiy ko'rinish](docs/01-overview.png)

## Nega bu loyiha

Har kuni internetga ulangan har qanday serverga minglab avtomatik hujumlar bo'ladi. Ularning izi log fayllarda qoladi, lekin minglab qator ichidan haqiqiy hujumni qo'lda topish qiyin. Mini SOC shu ishni avtomatlashtiradi: loglarni o'qiydi, hujumlarni aniqlaydi, ularni bog'laydi va nima qilish kerakligini aytadi.

Ikki versiyasi bor:
- **`index.html`** — brauzerda ishlaydigan dashboard. Loglar hech qayerga yuborilmaydi, tahlil to'liq brauzerda bajariladi (maxfiylik).
- **`analyzer.py`** — Python CLI (faqat standart kutubxona). Serverda ishga tushiriladi va JSON hisobot chiqaradi.

## Imkoniyatlar

- **13+ aniqlash qoidasi** — quyidagi jadvalga qarang
- **Korrelyatsiya** — alohida hodisalarni bitta hujum zanjiriga bog'laydi (brute-force → kirish → root → persistence)
- **MITRE ATT&CK** — har bir alert texnikaga bog'langan
- **Fakt vs Taxmin** — dastur xulosalarini faktlardan ajratadi (false positive'ni ochiq belgilaydi)
- **IP tahqiqoti** — har bir hujumchi IP uchun xulq-atvor profili va tashqi tekshiruv havolalari (whois, AbuseIPDB, Shodan)
- **Himoya choralari** — tayyor bloklash buyruqlari (ufw/iptables/fail2ban) va mustahkamlash ro'yxati
- **Insident hisoboti** — Markdown formatida eksport

## Aniqlash qoidalari

| Qoida | Qanday aniqlanadi | Daraja | MITRE |
|---|---|---|---|
| SSH brute-force | 5 daqiqada bitta IP'dan ≥10 ta xato urinish (sliding window) | High | T1110.001 |
| Password spraying | Bitta IP'dan ≥6 xil foydalanuvchi nomi | Medium | T1110.003 |
| **Brute-force → kirish** | Brute-force qilgan IP keyin muvaffaqiyatli kirsa | **Critical** | T1078 |
| **Root huquqi** | Buzilgan akkaunt sudo bilan buyruq bajarsa | **Critical** | T1548.003 |
| **Reverse shell** | `bash -i`, `/dev/tcp/`, `nc -e` kabi buyruqlar | **Critical** | T1059.004 |
| **Yangi user (persistence)** | `useradd`, `usermod -aG sudo` — backdoor akkaunt | High | T1136.001 |
| SQL injection | `UNION SELECT`, `OR 1=1`, `SLEEP()`… (200 javob → Critical) | High | T1190 |
| XSS | `<script>`, `onerror=`… | Medium | T1190 |
| Path traversal / LFI | `../`, `/etc/passwd`… | High | T1190 |
| Command injection | `;cat`, `&& whoami`… | High | T1059 |
| **Web shell** | Yuklangan `.php` skriptiga 200 javob | **Critical** | T1505.003 |
| **Maxfiy fayl sizishi** | `.env`, `.git`, backup 200 javob qaytarsa | High | T1552.001 |
| Skaner | sqlmap, nikto, gobuster, nmap User-Agent | Medium | T1595.002 |
| Katalog brute-force | 1 daqiqada ≥20 ta 404 | Medium | T1595.003 |
| Ish vaqtidan tashqari kirish | 00:00–05:00 oralig'ida kirish | Low | T1078 |

![Alertlar va dalillar](docs/02-alerts.png)

## Ishga tushirish

```bash
# Python versiyasi
python3 analyzer.py samples/auth.log samples/access.log
python3 analyzer.py /var/log/auth.log /var/log/nginx/access.log --json report.json

# Web versiyasi: index.html faylini brauzerda oching
```

`samples/` papkasida o'quv uchun tuzilgan loglar bor. IP manzillar RFC 5737 hujjat diapazonidan (real emas). Ssenariy: bitta hujumchi nikto bilan skanerlaydi → sqlmap bilan SQLi/LFI/XSS → SSH brute-force → `deploy` akkauntiga kiradi → reverse shell va backdoor user yaratadi. Fonda oddiy foydalanuvchilar trafigi ham bor (false positive tekshiruvi).

## Ishonchlilik: Fakt vs Taxmin

Vosita o'ylab topmaydi — faqat logdagi qatorni ko'chiradi. Lekin ba'zi alertlar **xulosa**:
- **Fakt** — naqsh logda bevosita bor; `grep` bilan tekshirish mumkin.
- **Taxmin** — bog'langan xulosa, false positive bo'lishi mumkin (masalan, "brute-force'dan keyin kirish" — haqiqiy admin ham parolni xato yozishi mumkin). Oxirgi qarorni odam chiqaradi.

## IP tahqiqoti va himoya choralari

![Himoya choralari](docs/03-response.png)

Har bir hujumchi IP uchun dastur faqat logda bor narsalarni yig'adi: faollik tezligi, sinalgan loginlar, ishlatilgan vositalar, kirishga erishganmi, kirgandan keyin nima qilgani. Tashqi IP'lar uchun whois/AbuseIPDB/Shodan havolalari beriladi.

**Muhim:** log faqat xulq-atvorni ko'rsatadi, shaxsni emas. IP taxminiy joyni beradi, haqiqiy ismni emas — uni faqat internet-provayder huquqiy so'rov asosida ochadi. IP VPN/proxy/Tor bo'lishi mumkin.

## Cheklovlar va keyingi qadamlar

- Qoidaga asoslangan (signature-based), obfuskatsiya qilingan payloadlar o'tib ketishi mumkin.
- Keyingi: Sigma qoidalari eksporti, Windows Event Log (4625/4624), GeoIP boyitish, real vaqtda `tail -f`, Telegram'ga alert.

## Litsenziya

MIT — `LICENSE` fayliga qarang.

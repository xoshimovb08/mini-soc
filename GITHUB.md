# Loyihani GitHub'ga qo'yish (qadamma-qadam)

Suhbatga borishdan oldin loyihani GitHub'ga joylang — SOC kompaniyalari GitHub profilingizni albatta ochib ko'radi. 10 daqiqa vaqt oladi.

## 1. GitHub akkaunt
Agar yo'q bo'lsa, https://github.com/signup da ro'yxatdan o'ting. Foydalanuvchi nomini professional tanlang (masalan `bexruz-xoshimov` yoki `enigmind`).

## 2. Yangi repozitoriy yarating
1. https://github.com/new sahifasini oching.
2. **Repository name:** `mini-soc` yoki `mini-soc-log-analyzer`
3. **Description:** `SSH va nginx loglaridan hujumlarni aniqlovchi mini SOC vositasi (MITRE ATT&CK)`
4. **Public** tanlang (ko'rsata olishingiz uchun).
5. **README, .gitignore, license qo'shmang** — bizda allaqachon bor.
6. **Create repository** bosing.

## 3. Kompyuteringizda git sozlang (bir martalik)
Kali terminalida:
```bash
git config --global user.name "Bexruz Xoshimov"
git config --global user.email "sizning@email.com"
```

## 4. Loyihani yuklang
Bu papka (`mini-soc`) ichida terminal oching va quyidagini bajaring. `USERNAME` o'rniga o'z GitHub nomingizni yozing:
```bash
cd mini-soc
git init
git add .
git commit -m "Mini SOC log analyzer: aniqlash, korrelyatsiya, MITRE, response"
git branch -M main
git remote add origin https://github.com/USERNAME/mini-soc.git
git push -u origin main
```

GitHub login va parol so'rasa: parol o'rniga **Personal Access Token** kerak bo'ladi.
- https://github.com/settings/tokens → **Generate new token (classic)** → `repo` ruxsatini belgilang → tokenni nusxalang va parol o'rniga qo'ying.

## 5. Tekshiring
`https://github.com/USERNAME/mini-soc` sahifasini oching. README skrinshotlar bilan chiroyli ko'rinishi kerak.

## ⚠️ Muhim xavfsizlik qoidasi
`.gitignore` fayli `*.log` fayllarni repoga qo' shmaydi — bu ataylab qilingan. **Hech qachon haqiqiy server loglaringizni GitHub'ga yuklamang:** ularda IP, foydalanuvchi nomlari va boshqa maxfiy ma'lumotlar bor. Faqat `samples/` papkasidagi namuna loglar (ular xavfsiz, maxsus tuzilgan) repoda qoladi.

## Suhbatda GitHub haqida
Rezyumega GitHub havolasini qo'shing. Suhbatda: *"Loyiha kodi GitHub'da ochiq, README'da arxitekturasi va har bir aniqlash qoidasi tushuntirilgan."* Bu ochiqlik va professional yondashuvni ko'rsatadi.

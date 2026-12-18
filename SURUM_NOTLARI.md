# Sürüm notları — Accessfy Accessibility Gate

## v1.0.0
- İlk herkese açık sürüm: POST /api/audit/ci üzerinden WCAG 2.2 denetimi, eşik puanı, kritik bulguda başarısızlık, SARIF çıktısı.
- Idempotency-Key ile tekrar koşuda çift kayıt yok; RateLimit-* ve Retry-After başlıklarına uyum.
- Depo yalnız derlenmiş dağıtımı (`dist/index.mjs`) içerir; bütünlük için `SHA256SUMS.txt`. Kaynak kod yayımlanmaz.

## v1.1.1 (18.12.2026)
- Tek politika: CI denetimi (`urls` / `sitemap`, `audit:ci` kapsamı) Pro ve üstü; `scenario` kipi Free dahil `mcp` kapsamlı anahtarla çalışır. Plan metinleri kataloğa bağlı üretilir.
- Koşu başına sayfa sınırı plana göre (`run_page_limit`): kalan sayfalar taranmaz, günlük/ek açıklama/özet EN-TR-NL söyler.
- Paket lisans alanı `SEE LICENSE IN LICENSE`.

## v1.1.0
- `scenario` girdisi (giriş arkasındaki sayfalar, tıklama sonrası değişenler), `fix-pr` ve önizleme (Vercel/Netlify) örnekleri; `dist/index.mjs` yeniden derlendi.

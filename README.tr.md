# Accessfy Erişilebilirlik Kapısı (GitHub Action)

[English](README.md)

Site · [accessfy.ai](https://accessfy.ai) · [a1y.ai](https://a1y.ai) · Panel: [app.accessfy.ai](https://app.accessfy.ai)

Web sayfalarınızı, iş akışınız her çalıştığında (örneğin her push ya da çekme isteğinde) erişilebilirlik sorunları (WCAG 2.2) için denetler.
Bir sayfanın puanı sınırınızın altında kalırsa ya da kritik bir sorun varsa iş başarısız olur; böylece sorunlar kullanıcılarınıza ulaşmadan yakalanır.

## Hızlı başvuru

| Ne | Nasıl |
|---|---|
| İş akışına ekle | `uses: accessfy-ai/gh-action@v1` |
| API anahtarı | depo sırrı `ACCESSFY_API_KEY` → `api-key: ${{ secrets.ACCESSFY_API_KEY }}` |
| Denetlenecek sayfalar | `urls:` (satır başına bir adres) ya da `sitemap:` |
| Ne zaman başarısız olsun | `threshold:` (puan), `fail-on:` (önem), `level:` (A, AA ya da AAA) |
| Yalnız yeni sorunlar | `baseline:` + `only-new: true` |
| Pull request'e yorum | `comment-on-pr: true` |
| Raporlar | `report: html,sarif` · `report-dir:` |

## Neye ihtiyacınız var

- **Pro ya da üzeri** planda bir accessfy.ai hesabı. CI denetimi (bu eylem) Pro planıyla, REST API Team planıyla başlar; aşağıdaki plan tablosuna bakın.
- **CI denetimi (audit:ci)** izni olan bir API anahtarı. accessfy.ai panelinde oluşturun: **Ayarlar → API anahtarları**. Anahtarlar `afy_live_…` biçimindedir ve oluşturulduktan bir yıl sonra süresi dolar.
- Denetlediğiniz sayfalar, accessfy.ai hesabınıza ekleyip doğruladığınız bir siteye ait olmalıdır.
- Sayfalar internetten erişilebilir olmalıdır. accessfy.ai onları GitHub çalıştırıcınızdan değil, kendi sunucularından denetler.
- **Gereksinimler:** Node 24 eylemlerini çalıştırabilen bir çalıştırıcı. GitHub'ın barındırdığı çalıştırıcılar bunu yapar. Kendi barındırdığınız çalıştırıcılar [actions/runner](https://github.com/actions/runner/releases) 2.327.1 ya da daha yeni sürümde olmalı; macOS 13.4 ve öncesi ile 32 bit ARM'da Node 24 çalışmaz. GitHub Enterprise Server için 3.19 ya da daha yeni sürüm gerekir (bu sürümün en düşük çalıştırıcısı 2.328.0, Node 24'ü çalıştırır); eylem de sunucuda kullanılabilir olmalıdır (GitHub Connect ya da eşitlenmiş kopya).

## Hızlı başlangıç

1. GitHub deponuzda **Settings → Secrets and variables → Actions** bölümüne gidin ve anahtarınızı `ACCESSFY_API_KEY` adlı bir sır olarak ekleyin. Anahtarı iş akışı dosyasına asla yazmayın.
2. Bir iş akışı dosyası ekleyin, örneğin `.github/workflows/accessibility.yml`:

```yaml
name: Erişilebilirlik denetimi

on: [push, pull_request]

jobs:
  accessibility:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write   # yalnız aşağıdaki isteğe bağlı SARIF yüklemesi için gerekir
    steps:
      - name: Accessfy denetimi
        id: accessibility
        uses: accessfy-ai/gh-action@v1
        with:
          urls: |
            https://example.com
            https://example.com/about
          api-key: ${{ secrets.ACCESSFY_API_KEY }}

      - name: Sonuçları GitHub Code Scanning'de göster (isteğe bağlı)
        uses: github/codeql-action/upload-sarif@v3
        if: always() && steps.accessibility.outputs.sarif-valid == 'true'
        with:
          sarif_file: accessfy.sarif
          category: accessfy
```

3. Push edin. Sonuçlar iş günlüğünde ve iş özetinde görünür. Yükleme adımını eklediyseniz **Security → Code scanning** altında da görünür.

**Fork'lardan gelen çekme istekleri:** GitHub, fork'tan açılan çekme isteğinin başlattığı iş akışına depo sırlarını vermez; bu yüzden orada `api-key` boş kalır. Eylem bunu algılar, "Skipped: pull requests from forks do not receive repository secrets…" iletisini yazar ve `exit-reason: skipped-no-key` ile başarılı biter; hiçbir sayfa taranmaz, tarama hakkı harcanmaz. Kendi deponuzun dallarından açılan çekme istekleri ve push'lar her zamanki gibi denetlenir. Sırrı almak için `pull_request_target`'a geçmeyin: o olay sırlarınızla çalışır ve fork'tan gelen kodu çalıştırabilir; anahtar çalınabilir.

## Girdiler

| Girdi | Ne yapar | Ne zaman değiştirilir | Varsayılan |
|---|---|---|---|
| `urls` | Denetlenecek sayfalar. Her satıra bir adres ya da "virgül + boşluk" ile ayrılmış. Boşluksuz virgül adresin parçasıdır (`?ids=1,2` bölünmez). `#` ile başlayan satırlar yok sayılır. En çok `max-pages` adres (varsayılan 50). `sitemap` ya da `.accessfyrc.json` içindeki adresleri kullanıyorsanız boş bırakın. | `sitemap` kullanmıyorsanız her zaman. | — |
| `api-key` | accessfy.ai API anahtarınız. Sırlardan verin: `${{ secrets.ACCESSFY_API_KEY }}`. | Her zaman. | zorunlu |
| `level` | Kapı düzeyi: `A`, `AA` ya da `AAA`. Her sayfa her zaman AAA dahil bütün WCAG 2.2 ölçütlerine göre denetlenir; puan ve sayılar bu denetimden gelir. `level` yalnız kapıda hangi bulguların sayılacağını belirler (kritik bulgular ve başarısız ölçütler). | En sıkı kapı için `AAA`. | `AA` |
| `threshold` | Geçmek için gereken en düşük puan (0–100). | Kapıyı sıkılaştırmak için yükseltin. | `80` |
| `fail-on-critical` | Puan ne olursa olsun kritik bir sorun bulunursa işi başarısız sayar. `true` ya da `false`. | Yalnız puana göre karar vermek için `false`. | `true` |
| `sarif-file` | SARIF raporunun dosya adı (GitHub Code Scanning'in okuduğu standart biçim). | Başka bir dosya adı istiyorsanız. | `accessfy.sarif` |
| `live` | Denetimi accessfy.ai panelinde canlı izlemenizi sağlar. Bağlantı günlüğe yazılır. `true` ya da `false`. | Denetimi çalışırken izlemek ya da ekibinizle paylaşmak için. | `false` |
| `api-url` | accessfy.ai panel adresi. | Normalde boş bırakın. | `https://app.accessfy.ai` |
| `dashboard-url` | Canlı izleme bağlantısı için kullanılan adres. | Normalde boş bırakın. | `https://app.accessfy.ai` |
| `engine-url` | Artık kullanılmıyor. Yok sayılır ve uyarı verir. | Eski iş akışlarından kaldırın. | yok |
| `preview-paths` | `deployment_status` olayında (Vercel, Netlify ve dağıtımı GitHub'a bildiren öbür sağlayıcılar): önizleme adresinde denetlenecek yollar, satır başına bir tane. Yalnız tek `/` ile başlayan yollar kullanılır. | Önizlemenin ana sayfasından fazlasını denetlemek için. | `/` |
| `preview-comment` | `deployment_status` olayında: dağıtılan commit'in pull request'ine sonuçla tek yorum yazar, sonraki dağıtımlarda günceller. `true` ya da `false`. | Yalnız iş özeti istiyorsanız `false`. | `true` |
| `fix-pr` | Denetimden sonra Accessfy Code Fix'ten düzeltme ister, kaynak dosyalarınıza uygular ve değişikliklerle tek bir pull request açar (dal `accessfy/fix-...`). Fork'tan gelen pull request'lerde ve `pull_request_target`'ta kapalıdır. `true` ya da `false`. | Hazır düzeltmeleri pull request olarak almak için (plan sınırları geçerlidir). | `false` |
| `fix-pr-max` | Bir koşuda en çok bu kadar düzeltme iste (1–50). | Düzeltme pull request'lerini küçük tutmak için. | `20` |
| `fix-pr-min-severity` | Yalnız bu önem ve üstündeki sorunları düzelt: `critical`, `serious`, `moderate` ya da `minor`. | En ciddi sorunlardan başlamak için. | `minor` |
| `scenario` | Oturum açıp sayfaları adım adım açan senaryo dosyasının yolu (YAML ya da JSON; `goto`, `click`, `fill`, `wait`, `audit`); her `audit` adımı sayfayı tarayıcının o anda gösterdiği hâliyle denetler. Önceki bir adımda kurulmuş Playwright ve `mcp` kapsamlı API anahtarı ister. Bu kipte `urls` ve `sitemap` kullanılmaz. Bkz. [Giriş arkasındaki sayfaları denetleme](#giriş-arkasındaki-sayfaları-denetleme-scenario). | Oturum ya da tıklama gerektiren pano, ödeme adımı ya da açılır pencereyi denetlemek için. | — |

`fail-on-critical` ve `live` yalnız `true` ya da `false` kabul eder. Başka bir değer (örneğin `yes` ya da `1`) işi girdi hatasıyla durdurur; böylece bir yazım hatası kapınızı asla sessizce gevşetmez. `engine-url` girdisi kullanım dışıdır.

## Çıktılar

| Çıktı | Ne içerir | Ne zaman kullanılır |
|---|---|---|
| `score` | Denetlenen sayfalar arasındaki en düşük puan (0–100). Hiçbir sayfa puanlanamadıysa boş. | Puanı sonraki adımlarda göstermek ya da karşılaştırmak için. |
| `passed` | Her sayfa geçtiyse `true`, yoksa `false`. Denetim atlandıysa (fork'tan çekme isteği) boş. | Sonraki adımları yalnız geçme ya da kalma durumunda çalıştırmak için. |
| `summary` | Sonuçların okunur özeti (Markdown). | Sonucu başka bir yere, örneğin çekme isteği yorumuna yazmak için. |
| `sarif-file` | SARIF raporunun yolu. Rapor yazılmadıysa boş. | Raporu yüklemek ya da saklamak için. |
| `sarif-valid` | SARIF raporu eksiksizse `true`. Herhangi bir sayfa denetimi başarısız olduysa `false`; o zaman rapor yazılmaz. | Code Scanning yüklemesini buna bağlayın (örneklere bakın). |
| `sarif-truncated` | Rapor GitHub Code Scanning için fazla büyük olduğundan kısaltıldıysa `true`. En ciddi bulgular korunur. | Bazı bulguların yalnız panelde olduğunu belirtmek için. |
| `preview-url` | `deployment_status` olayında denetlenen önizleme adresi. Öbür olaylarda boş. | Sonraki adımlarda denetlenen önizlemeye bağlantı vermek için. |
| `fix-pr-url` | Düzeltme pull request'inin bağlantısı. Açılmadıysa boş. | Düzeltme pull request'ini göstermek ya da incelemek için. |
| `fix-pr-branch` | Düzeltme pull request'inin dalı (`accessfy/fix-...`). Açılmadıysa boş. | Düzeltme dalında başka adımlar çalıştırmak için. |
| `fixes-applied` | Düzeltme pull request'inde uygulanan düzeltme sayısı (`fix-pr` kapalıysa ya da güvenle uygulanacak düzeltme yoksa `0`). | Kaç sorunun düzeltildiğini bildirmek için. |

CI özellikleri (temel çizgi, eşikler, site haritası, PR yorumu, rapor dosyaları) için girdi ve çıktıların tamamı İngilizce README'nin [CI features](README.md#ci-features-baseline-thresholds-sitemap-pr-comment-reports) bölümündedir. Öne çıkanlar:

- `report`: ek rapor dosyaları, virgülle: `pdf`, `xlsx`, `html`, `sarif`, `md`, `json` (Chrome uzantısı ve CLI ile aynı raporlar). PDF, panelin ürettiği PDF'tir; doğrulanmış bir sitenin kayıtlı taramasını ister. Eylem Pro ve üzeri planda çalıştığı için bu raporlar her zaman bütün bulguları içeren tam rapordur. İstenen dosya yazılamazsa iş `exit-reason: report-error` ile başarısız olur.
- `report-dir`: bütün rapor dosyaları için çalışma alanı içinde tek klasör (varsayılan `accessfy-report`). `report-dir`, `baseline`, `sarif-file` ve `config` çalışma alanının dışına çıkamaz: `..`, mutlak yol ya da dışarıyı gösteren sembolik bağ reddedilir. `update-baseline: true` ile temel çizgi dosyası (girdiden ya da `.accessfyrc.json` dosyasından) `.json` ile bitmeli ve adı nokta ile başlayan bir klasörde (ör. `.github`) olmamalıdır; eylem bunu hiçbir sayfayı taramadan önce denetler.
- `max-pages`: en çok 1000. `.accessfyrc.json` içindeki daha büyük `maxPages` 1000'e indirilir ve günlükte yazılır. Koşu başına sayfa sınırı planınıza göre uygulanır (Free 1, ücretli planlar: https://accessfy.ai/pricing); sınırı aşan sayfalar taranmaz.
- `exit-reason`: `passed`, `gate-failed`, `scan-error`, `stopped-early`, `report-error` ya da `skipped-no-key` (fork'tan çekme isteği; denetim çalışmadı).
- `lang: tr`: iş özeti, PR yorumu ve iletiler Türkçe olur; `lang: nl` Felemenkçe (varsayılan İngilizce).
- İş özeti ve PR yorumu nasıl okunur: başlık, Chrome uzantısıyla aynı ihlal sayısını verir. Altındaki tablo ihlalleri listeler; "inceleme gerekli" etiketli satır ihlal sayısına dahildir, ama bir kişinin doğrulaması gerekir. İyileştirme önerileri (en iyi uygulama) ihlal değildir: ayrı bölümde listelenir ve ihlal sayısına girmez.

## İş ne zaman başarısız olur?

İş şu durumlarda başarısız olur (çıkış kodu 1):

- bir sayfanın puanı `threshold` altındaysa;
- bir sayfada kritik sorun varsa ve `fail-on-critical` `true` ise;
- bir sayfa puanlanamadıysa (örneğin sayfa boştu ya da engellendi). Puanın olmaması asla "geçti" sayılmaz;
- denetim çalışamadıysa (anahtar eksik ya da yanlış, plan, ağ ya da yanlış girdi).

İş yalnız her sayfa geçtiğinde başarılı olur (çıkış kodu 0).

## Plan, anahtar ve sınırlar

- **Planlar:** Accessfy Chrome uzantısıyla aynı plan kuralları. Aynı sayfa için her planda puan ve bulgu sayıları aynıdır; planlar, ne kadar ayrıntı gördüğünüzde ve hangi araçları kullanabildiğinizde ayrılır.

  <!-- afy:plan-block:start (generated by scripts/kanal-plan-metni.ts from src/lib/plans/catalog.ts; do not edit by hand) -->
  | Plan | Neler var |
  |---|---|
  | Hesapsız | Puan, bulgu sayıları ve en önemli 5 bulgunun ayrıntısı (Chrome uzantısı ve sitedeki denetim). Editörünüzdeki araçlar, MCP sunucusu ve CLI en az ücretsiz bir hesap ve anahtar ister. |
  | Free (ücretsiz hesap) | Anahtarınızla çalışır (MCP sunucusu, CLI, VS Code, editör kitleri). Denetim başına tek sayfa, o sayfadaki her A ve AA bulgusunun ayrıntısı, özet PDF ve Excel raporları. |
  | Pro | Free'deki her şey, ayrıca birden çok sayfa taraması (planınızın izin verdiği sayıda sayfa, her kanalda aynı), WCAG AAA bulguları, yapay zekâ kod düzeltme önerileri, tam PDF ve Excel raporları, CI denetimi (GitHub Action ve CI'da `accessfy` komutu, `audit:ci` anahtar kapsamı). |
  | Team ve üzeri | Pro'daki her şey, ayrıca REST API ve canlı köprü. |
  <!-- afy:plan-block:end -->

  Fiyatlar ve tam liste: https://accessfy.ai/pricing
- **Anahtar:** panel → Ayarlar → API anahtarları, **CI denetimi (audit:ci)** izniyle. Bir yıl geçerlidir; süresi dolmadan yenisini oluşturup sırrı güncelleyin.
- **Aylık hak:** denetlenen her sayfa, planınızın aylık tarama hakkından bir tarama düşer. Aylık tarama hakkı: Free 300 (günde en çok 30); ücretli planlarda plan sınırları geçerlidir. Tüm Accessfy araçları tek sayacı paylaşır (panel, Chrome uzantısı, VS Code, MCP sunucusu ve CLI, Claude Code, test-matchers, GitHub Action, Netlify, REST API); birden çok sayfalı koşuda her sayfa bir tarama sayılır. Koşu başına sayfa: Free 1; ücretli planlarda sınır planınıza göre uygulanır. Eylem iş akışı koşu kimliğini (`X-CI-Run-Id`) gönderir ve sunucu o koşunun sayfalarını sayar; sınır dolunca (`run_page_limit`) kalan sayfalar taranmaz ve aylık haktan düşmez, günlük, ek açıklama ve iş özeti bunu yazar (`exit-reason: stopped-early`).
- **Sayfalar birkaçı birlikte denetlenir** (`concurrency`, varsayılan 3; ilk sayfa tek başına). 3 dakikadan uzun süren bir sayfa denetimi durdurulur ve başarısız sayılır. Uzun listeler daha uzun sürer; gerekirse birkaç adıma bölün.

## Sık sorunlar

| Ne görüyorsunuz | Anlamı | Ne yapmalı |
|---|---|---|
| `api-key` boş | Sır eksik. (Fork'tan gelen çekme isteğinde eylem başarısız olmak yerine denetimi atlar; aşağıya bakın.) | `ACCESSFY_API_KEY` sırrını ekleyin. Dependabot'un başlattığı işler için sırrı **Settings → Secrets and variables → Dependabot** altına da ekleyin. |
| Anahtar geçersiz ya da süresi dolmuş | Anahtar yanlış, iptal edilmiş ya da bir yıldan eski. | Yeni anahtar oluşturup sırrı güncelleyin. |
| Anahtarın izni yok | Anahtarda **CI denetimi (audit:ci)** izni yok. | Bu izinle anahtar oluşturun. |
| Planınız bunu içermiyor | Planınız bu aracı içermiyor. | Planınızı yükseltin. |
| Site doğrulanmamış | Sayfa, hesabınızda doğrulanmış bir siteye ait değil. | Siteyi panele ekleyip doğrulayın. |
| Aylık tarama sınırı doldu | Bu ayın taramalarının hepsini kullandınız. | Aylık yenilenmeyi bekleyin ya da planınızı yükseltin. |
| Çok fazla istek | Kısa sürede çok fazla denetim. | Eylem kendiliğinden bekleyip en çok iki kez yeniden dener. Yine olmazsa işi daha sonra yeniden çalıştırın. |
| Hizmet geçici olarak kullanılamıyor | accessfy.ai kısa süreliğine erişilemiyor. | Eylem en çok iki kez yeniden dener. İşi daha sonra yeniden çalıştırın. |
| SARIF raporu yok / `sarif-valid` `false` | En az bir sayfa denetimi başarısız oldu; rapor eksik kalırdı. Eksik rapor, Code Scanning'deki açık sorunları yanlışlıkla "düzeltildi" gösterebilir. | Nedeni iş günlüğünde okuyun, düzeltin, yeniden çalıştırın. |

**Fork'lardan gelen çekme istekleri:** GitHub bu çalıştırmalara sır vermez, bu yüzden `api-key` boş kalır. Eylem denetimi bir bilgi iletisiyle atlar ve başarılı biter (`exit-reason: skipped-no-key`, `passed` boş, SARIF yok). Anahtarı `pull_request_target` altında kullanmayın; fork'tan gelen kod anahtarı çalabilir.

## Daha fazla örnek

### Sıkı denetim

```yaml
- uses: accessfy-ai/gh-action@v1
  with:
    urls: https://example.com
    level: AAA
    threshold: 95
    api-key: ${{ secrets.ACCESSFY_API_KEY }}
```

### Panelde canlı izleme

```yaml
- uses: accessfy-ai/gh-action@v1
  with:
    urls: https://example.com
    live: true
    api-key: ${{ secrets.ACCESSFY_API_KEY }}
```

### Raporu çekme isteği yorumu olarak yazma

```yaml
permissions:
  contents: read
  pull-requests: write   # comment-on-pr için gerekli
steps:
  - uses: accessfy-ai/gh-action@v1
    with:
      urls: https://example.com
      api-key: ${{ secrets.ACCESSFY_API_KEY }}
      comment-on-pr: true
```

Eylem tek bir yorum yazar ve her koşuda aynı yorumu günceller; çekme isteği kopya yorumlarla dolmaz. `summary` gibi çıktıları kendi betiklerinize verirseniz `env:` ile verin, betiğin içine `${{ }}` yazmayın. Böylece sayfa içeriği kod olarak çalışamaz.

### Özel rapor dosya adı

```yaml
- uses: accessfy-ai/gh-action@v1
  id: accessibility
  with:
    urls: https://example.com
    sarif-file: accessibility-report.sarif
    api-key: ${{ secrets.ACCESSFY_API_KEY }}

- uses: github/codeql-action/upload-sarif@v3
  if: always() && steps.accessibility.outputs.sarif-valid == 'true'
  with:
    sarif_file: accessibility-report.sarif
    category: accessfy
```

Not: denetlenen sayfalar deponuzdaki dosyalar değil, canlı web adresleridir. Bu yüzden bulgular **Security → Code scanning** altında listelenir ama çekme isteğinde kod satırlarına bağlanmaz. Çekme isteğinde göstermek için iş özetini ya da bir yorumu kullanın.

SARIF dosyasında her bulgunun konumu, sitenin köküne göreli sayfa yoludur (örneğin `products/shoes`; ana sayfa için `./`); sitenin adresi `originalUriBaseIds` içindedir. Code scanning mutlak `https://` adreslerini reddettiği için yükleme bu sayede çalışır.

### Önizleme dağıtımlarını denetleme (Vercel, Netlify)

Vercel ve Netlify her dağıtımı GitHub'a bildirir. Eylemi `deployment_status` olayında çalıştırın: dağıtım başarılı olunca önizleme adresini denetler, o commit'in pull request'ine tek yorum yazar (sonraki dağıtımda günceller) ve kapı geçmezse işi başarısız kılar. Örnekler: [`examples/vercel-preview.yml`](examples/vercel-preview.yml), [`examples/netlify-preview.yml`](examples/netlify-preview.yml). accessfy.ai hesabınızda doğruladığınız sitelerin sayfalarını denetler: önizlemelere doğrulanmış alan adınızda bir adres verin (ör. `preview.example.com`), yoksa denetim sitenin doğrulanmadığını bildirir.

### Düzeltmelerle pull request açma

`fix-pr: true` ile eylem bulduğu sorunlar için Accessfy Code Fix'ten (plan sınırları geçerlidir) düzeltme ister, kaynak dosyalarınıza uygular ve yeni bir `accessfy/fix-...` dalından tek bir pull request açar. Yalnız kesin yerleştirebildiği erişilebilirlik özniteliklerini değiştirir (ör. `alt`, `aria-label`, `lang`, `role`); öbür düzeltmeler önerilen kodla birlikte pull request'te bir kişinin yapması için listelenir. İzinler: `contents: write`, `pull-requests: write` ve **Settings → Actions → General → Allow GitHub Actions to create and approve pull requests**. Fork'tan gelen pull request'lerde ve `pull_request_target`'ta kapalıdır; pull request'e anahtar, jeton ya da günlük yazılmaz. Örnek: [`examples/fix-pr.yml`](examples/fix-pr.yml).

### Giriş arkasındaki sayfaları denetleme (scenario)

Oturum arkasındaki sayfalar ve bir tıklamadan sonra değişen sayfalar (menü, açılır pencere, ödeme adımı) yalnız adresle denetlenemez. `scenario` ile eylem bir senaryo dosyasını çalıştırıcıda Chromium'la koşar: oturum açar, tıklar, bekler ve her `audit` adımında sayfayı tarayıcının o anda gösterdiği hâliyle denetler. Playwright'ı önceki bir adımda kurun; parolaları sırlarda tutup `env` ile verin.

```yaml
steps:
  - uses: actions/checkout@v4
  - run: npm ci && npm run build && (npm start &)          # uygulamanız http://127.0.0.1:3000'de
  - run: npm install --no-save playwright && npx playwright install --with-deps chromium
  - uses: accessfy-ai/gh-action@v1
    env:
      ADMIN_PASSWORD: ${{ secrets.E2E_ADMIN_PASSWORD }}
    with:
      api-key: ${{ secrets.ACCESSFY_API_KEY }}
      scenario: e2e/accessfy-scenario.yml
```

```yaml
# e2e/accessfy-scenario.yml
name: Yönetim alanı
baseUrl: http://127.0.0.1:3000
steps:
  - goto: /login
  - audit: Giriş sayfası
  - fill: { selector: "#email", value: ci-admin@example.com }
  - fill: { selector: "#password", value: { env: ADMIN_PASSWORD } }
  - click: "button[type=submit]"
  - wait: { url: "**/dashboard" }
  - audit: Pano
  - click: "#open-settings"
  - wait: "[role=dialog]"
  - audit: Ayarlar penceresi
```

İş özeti (ve `comment-on-pr: true` ile tek pull request yorumu) her denetim adımını puanı ve bulgularıyla, her adımı da sonucuyla listeler. Yapılamayan adım (ör. hiçbir öğeyle eşleşmeyen seçici) senaryo dosyasındaki satırında işaretlenir ve sonraki adımlar koşulmaz. Kapı girdileri (`level`, `threshold`, `min-score`, `fail-on`, `fail-on-critical`) `urls` ile aynı çalışır; `sarif-file` her denetim adımı için ayrı SARIF run'ı alır. Her denetim `mcp` kapsamlı API anahtarı ister (`audit:ci` ile aynı anahtara ekleyin). Senaryo dosyasındaki hata, tarayıcı açılmadan satırında bildirilir; dosyaya düz yazılmış parola reddedilir. `deployment_status` olayında senaryonun `baseUrl`'i önizleme adresi olur. Aynı dosya yerelde `accessfy scan --scenario` ile koşar.

## Sürüm sabitleme

`@v1` her zaman en yeni v1 sürümünü gösterir. Tedarik zinciri güvenliği için eylemi tam commit SHA'sına da sabitleyebilirsiniz: `uses: accessfy-ai/gh-action@<40 karakterli SHA>  # v1.x.y`.

Eylem Node 24 ile çalışır; çalıştırıcı ve GitHub Enterprise Server sürümleri için [Neye ihtiyacınız var](#neye-ihtiyacınız-var) altındaki **Gereksinimler** maddesine bakın.

## Veri ve gizlilik

- Telemetri yok.
- Eylem yalnız accessfy.ai paneliyle konuşur (`https://app.accessfy.ai`). Sayfa adreslerini, ayarlarınızı (düzey, eşik, kritik sorun kuralı) ve anahtarınızı gönderir.
- Anahtar, iş günlüğünde en baştan gizlenir.
- SARIF raporu yalnız sizin çalıştırıcınıza yazılır.
- Denetlenen sayfalardan gelen metin, iş özetine yazılmadan önce zararsız hale getirilir (içindeki bağlantı, görsel ve HTML çalışmaz).

## Eylemin kendi erişilebilirliği

Tüm çıktı metindir (iş günlüğü, iş özeti, SARIF). Renk hiçbir zaman tek başına anlam taşımaz.

## Otomatik denetimin yapamadıkları

Otomatik denetim, makinenin ölçebildiği sorunları bulur. 0 bulgu, sayfanın WCAG'ye uyduğu anlamına gelmez: klavye kullanımı, ekran okuyucu kullanımı ve içerik için yine insan incelemesi gerekir. İş özeti ve PR yorumu da bunu söyler.

## Destek

Web sitesi: [accessfy.ai](https://accessfy.ai) · [a1y.ai](https://a1y.ai)

- Yardım ve sorular: https://accessfy.ai/support ya da info@accessfy.ai.
- Çalıştırma bağlantısını ve iş günlüğündeki iletiyi gönderin. API anahtarınızı asla göndermeyin; accessfy.ai onu hiçbir zaman istemez.

## Lisans

Tescilli yazılım. © 2026 A1Y TECHNOLOGY LTD (accessfy.ai). Tüm hakları saklıdır. Kullanmak için geçerli bir accessfy.ai hesabı ve API anahtarı gerekir. Koşullar: https://accessfy.ai/terms.

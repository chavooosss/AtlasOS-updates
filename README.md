# AtlasOS APT yayınları için GitHub Pages

Hedef depo `chavooosss/AtlasOS-updates`. Tanıtım sitesi ve ana AtlasOS
deposu dağıtımın dışında kalır. GitHub Free için proje deposu herkese
açık olmalı. Pages yayımlanan site için 1 GB üst sınır, kaynak deposu için
1 GB öneri, aylık 100 GB yumuşak trafik sınırı ve 10 dakika yayın zaman
aşımı bildiriyor. Bu paket deposu için derleyici 500 MB ve 32 geçerli
nesil sınırı uygular. ISO, okul profili, kullanıcı verisi, QA günlükleri ve
özel imzalama anahtarları yayımlanan dosyalar arasında yer almaz.

- [GitHub Pages sınırları](https://docs.github.com/en/pages/getting-started-with-github-pages/github-pages-limits)
- [HTTPS ve HTTPS zorunluluğu](https://docs.github.com/en/pages/getting-started-with-github-pages/securing-your-github-pages-site-with-https)
- [GitHub Actions ile GitHub Pages](https://docs.github.com/en/pages/getting-started-with-github-pages/using-custom-workflows-with-github-pages)

## İlk Testing yayını

1. Üretim Testing ve Stable imzalayıcıları ayrı çevrimdışı ortamlarda
   hazırlanır. Kurum yetkilisi ve yedekleme sorumlusu imza anahtarlarının
   sahipliğini, açık anahtar parmak izlerini ve iptal işlemini kaydeder.
   GitHub'un eline yalnızca onaylanmış açık anahtarlıklar ve önceden
   imzalanmış arşivler geçer.
2. Yetkili Testing operatörü kabul edilen üç DEB'nin SHA-256 değerlerini
   bağımsız kanıt listesiyle eşleştirir ve mevcut `publish.py` aracını
   `--applications`, izinli Updater sürümü ve bir sonraki seriyle
   çalıştırır. Önceki üretim yayını varsa `--previous-repo`, ilk üretim
   yayınıysa `--first-release` kullanılır. QA serileri ve anahtarları
   üretim için kullanılmaz.
3. Ayrı depoya taşınacak taslakta `tools/` altında `pages.py`,
   `activate.py`, `publish.py` ve `repository.py` bulunur.
   `keys/` altında yalnızca iki açık anahtarlık, `signed/` altında
   onaylanmış imzalı arşivler tutulur. `publication.example.json`
   örneğinden `publication.json` hazırlanır. Operatör her iki açık
   anahtarlığın SHA-256 değerini ve her arşivin **Release** dosyasının
   SHA-256 değerini ekler. İlk yayın yalnızca Testing girdisi içerebilir.
4. Depo sahibinin kamuya açık Testing için onayı alındıktan sonra depo
   açılır. Pages kaynağı GitHub Actions olarak seçilir ve HTTPS zorunlu
   tutulur. `github-pages` ortamı ana dalla sınırlandırılır. Ortam
   onayı planda destekleniyorsa kullanılır. Her dağıtımın ayrı onayı
   manuel `workflow_dispatch` girdisine verilen `publication.json`
   özetiyle bağlanır. Korumalı ana dalda workflow, doğrulayıcı, public
   keyring hash'leri ve onay dosyası birlikte gözden geçirilir.
5. Workflow, yayımlaması istenen imzaların ve paketlerin kopyasını
   doğrular. Yayın doğrulayıcısı, imza, geçerlilik, paket indeksleri,
   kanal kimliği, beklenen arşiv özetleri, seri tekrarları ve dosya
   izin listesi dışında giriş gördüğünde işleme devam etmez. Actions
   üretim imzası atmaz ve imzalama sırrı taşımaz. Yalnızca deploy işi
   Pages yazma yetkisine sahiptir.

## Önbellek ve canlı doğrulama

Üretim yayın yolu
`https://chavooosss.github.io/AtlasOS-updates/releases/KANAL/SERI-RELEASE_SHA256`
olur. URL aynı imzalı nesli göstermeye devam eder. Yeni nesil yeni URL
alır ve önceki geçerli nesiller tükenene kadar aynı site paketinde tutulur.
`history.json` başvuru ve denetim amaçlıdır. Cihazın güven zinciri bu
dosyayı işlemez. Yayımlanan arşivde sembolik bağlantı, yönlendirme ve
değiştirilebilir kanal takma adı kullanılmaz.

Pages/CDN yayını, yönlendirme ve önbellek yayılımı için atomiklik
varsayılmaz. Dağıtım bittikten sonra cihaz yapılandırmasını değiştirmeden
önce bağımsız istemciden şu komutlarla gerçek nesil doğrulanır:

```bash
python3 -B tools/pages.py assemble publication.json verified-site
python3 -B tools/pages.py probe verified-site https://chavooosss.github.io/AtlasOS-updates/
```

Probe normal sertifika doğrulamasıyla ve yönlendirmesiz GET ile metadata,
paket, SHA-256 ve katalog dosyalarını byte düzeyinde karşılaştırır. Yanıt
önbellek başlığını kaydeder. Bir CDN noktasındaki başarılı cevap diğer
bölgeleri kapsamıyor. Okul ağı ve başka bir ağ üzerinden yeni nesil
görünene kadar pilot yapılandırması etkinleştirilmez. Israrlı 404, 429,
kesilmiş indirme veya tutarsız yanıt varsa güvenilir eski uç süresi
içinde kalır. Sonraki dağıtımda aynı nesilde dosya değiştirilmez.
Karışık nesil ve eksik paket istemcide güvenli şekilde reddedilir.
`Valid-Until` süresinin sonuna kalan sürede pilot geçiş planlanır.
Süresi geçmiş nesiller aktif siteye tekrar eklenmez. İmzalı tarih arşivi
işletim açısından ayrı saklanabilir. Bir önceki GitHub Pages dağıtımını
geri yüklemek, cihazın anti-rollback tabanını düşürmez.

Stable için önce gerçek internetten Testing + Polkit, üç paket,
yeniden açılış ve veri bütünlüğü kabulü gerekir. İkinci yetkili,
Test Release özetini onaylar. `publish.py stable` bu Testing arşivini
ve açık Testing anahtarını kullanırken imzayı ayrı Stable ortamında üretir.
Site derleyicisi Stable'ın bütün DEB özetlerini manifestteki onaylı
Testing nesliyle eşleştirir. Bir sonraki site yayını Testing ve Stable
için hâlâ kullanılan geçerli nesilleri birlikte taşır.

## Anahtar ve cihaz geçişi

- Anahtarları güvenilen, şifreli ve operatör denetimindeki çevrimdışı
  ortamda normal pinentry ile oluştur. Anahtar başına ayrı imza yetkisi,
  çevrimdışı yedek ve iptal sertifikası tut. Çıktıya veya GitHub sırrına
  private key verme. Üretim anahtarı oluşturma veya içe aktarma bu
  hazırlığın sırasında yapılmadı.
- Yeni cihaz ilk kaydında `bootstrap.py CHANNEL LOCAL_ARCHIVE PUBLIC_KEY
  APPROVED_RELEASE_SHA256 DIRECT_HTTPS_URL NEW_DIR` kullanılır. Açık
  anahtar parmak izi ve onaylanan Release SHA-256 ayrı, yetkili kanaldan
  teyit edilir. Çıktı yalnızca yapılandırma üretir. Bunu cihazda ayrı
  yetkili provisioning ile yerleştir. Anahtarlık `/usr/share/keyrings`
  altında root:root 0644, kanal JSON'u `/etc/atlasos` altında root:root
  0644, anti-rollback kayıt çifti ve uygulama politikası root:root 0600
  olmalıdır. Kurulumdan sonra kanal, seri ve tam içerik hash'i pilot
  istemcide doğrulanır.
- Mevcut cihazın `atlas-release` veya `atlas-stable-release` durum ve
  seal çifti korunur. Aynı kanal ve güven zincirinde taşınmada daha önce
  görülmüş sürümler geri getirilmez. Yeni anahtar önce güvenilir yönetim
  kanalıyla doğrulanır. Yeni imza daha yüksek seri taşır. Geçiş açılış
  kaydı ve Polkit kabulü pilotta alınır. Düşürme, seri sıfırlama ve eski
  işlem kimliğinin yeniden açılması yasaktır.
- Planlı rotasyonda ilgili kanalda eski ve yeni açık anahtarın kısa
  örtüşmesi, yeni imzaya geçiş ve daha sonra eski anahtarın güvenilir
  yönetim yoluyla kaldırılması gerekir. İptalde ilgili yayımlar
  durdurulur ve istemci anahtarlığı güvenilen yönetim kanalından
  değiştirilir. CDN üzerinden eski dosyanın silinmesi tek başına
  istemci güvenini iptal etmez. Rotasyon ve iptal gerçek üretim
  anahtarlarıyla henüz sınanmadı.
- Eski tek paket kapılı istemci (.13 ve benzeri) yeni updater'ı kendi
  kurallarını kullanarak OTA ile yükleyemez. Bu cihazlar yetkili,
  doğrulanmış yönetim kurulumu ile uygun istemciye geçirilmelidir.
  Hangi istemcinin tahtada kurulu olduğu doğrulanmadan geçiş yapılmaz.
- Bu sürümün uygulama kapısı cihazdaki
  `/etc/atlasos/application-apply.json` ile **tam** Release özetini,
  başlangıç/hedef paket sürümlerini, paket hash'lerini ve kurulu bakım
  betiklerini sabitler. Değişmez URL veya yeni Release yayınlamak
  kendiliğinden bir sonraki güncellemeyi yetkilendirmez. Her yeni
  Release için yetkili, root sahipliğinde kaynak ve uygulama politikası
  dağıtımı gerekir. Yeniden ISO üretmeden yönetilen uygulama mümkündür.
  Açıktan kendini kaydeden ya da yönetilen profil dağıtımı mevcut
  motorun parçası değildir. Uygulama kapısı genişletilmedi.

## Testing seri 3 ve sonrası

[Manifest örneği](publication.enrollment.example.json), şema 2'nin alanlarını
gösterir. Önceki yayındaki arşiv girdilerini koru. Yeni her arşiv için Release
ve bütün imzalı arşiv dosyalarını bağlayan SHA256SUMS özetini ekle. Katalog,
politika ve her cihaz belgesi üç ayrı açık anahtar yetkisine göre işlenir. Her
JSON ve ayrı imzanın SHA-256 değeri, yetkili operatörün onayladığı
publication.json dosyasına girer. Doğrulayıcı yeni Testing başı için katalogdan
Release ve paket satırlarına uzanan bağı denetler. Kurulu paket bakım dosyalarının
özetleri imzalama kabulünde onaylanır ve istemcide gerçek kurulu dosyalara
karşı doğrulanır.

Actions, önceki başarılı github-pages dağıtımının commit'inden geçmişi ve
dosya özetlerini okur. Daha küçük veya aynı sırayla farklı belge, arşiv geçmişi
kaybı ve cihaz yetki sırasının gerilemesi reddedilir. Bir cihaz çıkarılacaksa
belgesini atlamak yerine cihaz yetkilendirme anahtarıyla daha yüksek sırada bir
iptal belgesi hazırlanır. Bir önceki imzalı belgeyi aynen kullanmak, geçerlilik
süresi içindeyse aynı sıra için desteklenir.

Üretim öncesi prova:

    python3 -B -m unittest discover -s tests -v
    python3 -B tools/pages.py assemble publication.json verified-site --deployed-baseline
    python3 -B tools/pages.py deadline verified-site

Verify işi yalnız doğrulanan artefaktı yükler. Deploy, onay beklerken artefaktın
en erken imzalı geçerlilik süresi dolduysa durur. İmzalı cihaz kimliği kamusal
dosya adına da girer. Kimlik takma adlı ve kalıcıdır, aynı tanımlayıcının
yayınlar arasında ilişkilendirilmesine olanak verir. Cihaz belgelerinde okul,
kişi, kimlik bilgisi ve özel veri kullanılmaz.

<!--
SPDX-FileCopyrightText: 2026 Özgür Koca <ozgurkoca@gmail.com>
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Antivirüs — Ankamon eklentisi (ankamon-antivirus)

Ankamon'un yönettiği cihazlarda **zararlı yazılım taraması**: Linux'ta [ClamAV](https://www.clamav.net), Windows'ta
Microsoft Defender. Sonuçlar **Sağlık ▸ Antivirüs** sekmesinde; bulunan dosyaya dokunulmaz, karantina onaylı ve geri
alınabilir.

## Kurulum

```sh
cd <ankamon dizini>
git clone https://github.com/enseitankado/ankamon-antivirus ext/antivirus
docker compose up -d --build
```

ClamAV Ankamon imajında **yoktur**: eklentinin süreci ilk açılışta resmi ClamAV imajından (Docker Hub, katman özetleri
doğrulanır) merkezi motoru, resmi `.deb` paketinden (özet sabit) cihazlara dağıtılan motoru hazırlar (yaklaşık 150 MB
indirme, `/data/ext/antivirus/engine` altında ~60 MB). Kesilen indirme kaldığı yerden sürer. Hazırlık sürerken ve imzalar
inene dek Sağlık ▸ Antivirüs motorun durumunu gösterir. Eklenti Ayarlar ▸ Eklentiler'den kapatılabilir: yeni tarama
başlamaz, imzalar güncellenmez, sekme ve API uçları kapanır.

İmzalar (ClamAV freshclam) yalnız istenince güncellenir: Sistem ▸ Zamanlanmış görevler ▸ **Antivirüs imzalarını güncelle**
(`av_signatures_update`, cihazsız sunucu görevi; varsayılan 4 saatte bir, dakikası kurulum başına rastgele — göç 002) ve
sekmedeki «İmzaları güncelle». İkisi de antivirüs sürecine `NOTIFY ankamon_antivirus 'update'` gönderir; görev sonucu
`av_engine_state`'ten bekler. Harici araç güncellemesi olduğundan görev yalnız sistem sahibi `ankamon` hesabına görünür
(çekirdek `Core\ExternalToolUpdates`; kullanıcı isteği 2026-12-10). Süreçte sabit aralıklı imza denetimi yoktur; açılışta
yalnız sabit sürümlü motor hazırlanır.

## Ne yapar?

- **Nerede taranır?** Küçük dizin ve belleği az cihaz **merkezde** (dosyalar şifreli SSH akışıyla Ankamon'a gelir, cihaza
  kurulum yok); büyük dizin ve tam tarama **cihazda** (motor ve imzalar Ankamon'dan dağıtılır, ağsız ve yalnız okuma
  yetkili, kaynakları sınırlı bir systemd biriminde çalışır); Windows'ta **Defender** (`MpCmdRun`, yalnız bildirir).
- **Nereden başlatılır?** Sağlık ▸ Antivirüs ▸ *Tarama başlat…*; cihaz sağ menüsü / araç çubuğu *Dosyalar ▸ Antivirüs
  taraması…*; dosya yöneticisinde *Hızlı işlemler* kartı ve sağ tık menüsü; Komut çalıştır'daki hazır komut ve
  Sistem ▸ Zamanlanmış görevler.
- **Süren tarama simgesi:** bir cihazda tarama sürerken alt çubukta dönen halka ve «Antivirüs taraması %…» görünür;
  üzerine gelince hangi cihazlarda sürdüğü, tıklayınca Sağlık ▸ Antivirüs açılır (sırada bekleyen tarama tek başına
  göstermez).
- **Kaynak kullanımı:** beş kademe, tarama sürerken değiştirilebilir; ders saatinde ya da açık oturumda en düşüğe iner.
- **Özet havuzu:** Ankamon'un kendi taradığı sistem dosyalarının özetleri başka cihazda yeniden taranmaz; kullanıcı
  dosyalarının özetleri havuza girmez. Yeni imza çıkınca yalnız referans cihazdaki kopya yeniden taranır.
- **Anomaliler:** `av_malware` (zararlı bulundu) ve `av_signature_old` (imzalar eski) Sağlık ▸ Durum/Geçmiş'e ve ntfy
  bildirimlerine düşer.

## Yetkiler

| Anahtar | Ne verir |
|---|---|
| `antivirus` | Tarama durumlarını ve bulguları görme (bulgular cihazdaki dosya yollarını içerir) |
| `antivirus.scan` | Tarama başlatma/duraklatma/iptal, kaynak kademesi, imza güncelleme, motoru cihazdan kaldırma |
| `antivirus.quarantine` | Bulgulara karar verme (karantina, geri yükleme, yok sayma), tarama kaydını silme |

Ayarlar (saklama süresi, eşzamanlı cihaz sınırı, imza yaşı uyarısı, referans cihaz) yalnız yöneticiye açıktır. Bütün uçlar
cihaz başına varlık grubu kapsamını (yönetme yetkisi) denetler.

## Yapı (çekirdeğin genel eklenti kancaları — bkz. Ankamon `ext/README.md`)

| Yol | Ne |
|---|---|
| `backend/` | `AnkamonExt\Antivirus\AntivirusApi` (`/api/antivirus/…`), `boot.php`: `av_scan` görev türü (`Core\JobTypes`) |
| `frontend/` | `ankamonext.antivirus.*`: Sağlık sekmesi (`addPageTab`), sağ menü (`addDeviceMenu`, Dosyalar altında), hazır komut + zamanlama formu (`addReadyCommandSource`), alt çubuk simgesi (`addStatusIndicator`, `GET /api/antivirus/active`) |
| `filemanager/` | Dosya yöneticisi eylemi (`window.__ankamonFbActions`) |
| `worker/ankamon_antivirus/` | Ayrı süreç (`supervisor.conf`): motor hazırlığı (`provision.py`), kuyruk, imza güncelleme, merkezi tarama, cihaz ajanı, Defender |
| `worker/job_types.py`, `worker/anomaly_rules.py` | Runner görev türü, anomali kuralları |
| `db/migrations/` | Tablolar (`av_*`, `device_id` ile varlık grubu kapsamında) |
| `anomaly_kinds.json`, `platforms.json`, `services.json`, `software.json`, `files-exclude.conf` | Sağlık türleri, OS desteği, Sistem ▸ Servisler / Yazılımlar, yedek dışı veri |

Veri: `/data/ext/antivirus` (motor, imzalar, özet envanteri, geçici tarama dosyaları — dosya yedeğine girmez; tarama kayıtları
ve ayarlar veritabanındadır). Antivirüs çekirdekteyken kullanılan `/data/antivirus` ilk açılışta buraya taşınır; tablolar
(çekirdek göçü 074) olduğu gibi kullanılır.

Testler: `python3 -m unittest discover -s ext/antivirus/tests` (Ankamon dizininden).

## Lisans

Eklenti: AGPL-3.0-or-later (`LICENSE`). Çalışırken indirilen ClamAV GPL-2.0-only, içindeki `libclamunrar` UnRAR
lisanslıdır (RAR açmak serbest, RAR sıkıştırmasını yeniden üretmek yasak); ikisi de ayrı program olarak çalışır, lisans
notu motor dizinindeki `LISANS.txt`'tedir. Kaynak: <https://github.com/Cisco-Talos/clamav>.

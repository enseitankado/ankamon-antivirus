/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Ankamon — Ağ Varlıkları İzleme ve Yönetim Merkezi
 * Copyright (C) 2026 Özgür Koca <ozgurkoca@gmail.com>
 * https://github.com/enseitankado/ankamon
 *
 * Bu program özgür yazılımdır: Free Software Foundation tarafından yayımlanan
 * GNU Affero Genel Kamu Lisansı'nın 3. sürümü ya da (tercihinize bağlı olarak)
 * daha sonraki herhangi bir sürümü koşulları altında yeniden dağıtabilir ve/veya
 * değiştirebilirsiniz.
 *
 * Bu program yararlı olması umuduyla dağıtılmaktadır, ancak HİÇBİR GARANTİSİ
 * YOKTUR; satılabilirlik veya belirli bir amaca uygunluk garantisi dahi
 * verilmez. Ayrıntılar için GNU Affero Genel Kamu Lisansı'na bakınız.
 *
 * Bu programla birlikte GNU Affero Genel Kamu Lisansı'nın bir kopyasını (LICENSE
 * dosyası) almış olmalısınız. Almadıysanız <https://www.gnu.org/licenses/>
 * adresine bakınız.
 *
 * Bu dosyadan (sınıf, işlev ya da işlev içi kod bloğu dahil) alınan her türlü
 * parça da AGPL-3.0-or-later ile lisanslıdır: parçayı kullanan türev eser aynı
 * lisansla yayımlanmalı, bu telif/atıf bildirimi ve değişiklik notu
 * korunmalıdır; değiştirilmiş sürüm ağ üzerinden hizmet olarak sunulursa
 * kullanıcılarına kaynak kodu sunulmalıdır (AGPLv3 madde 4, 5, 7(b) ve 13).
 */

/**
 * ankamon-antivirus eklentisinin arayüz kayıtları (çekirdek ankamon.ext.Extensions kancaları; eklenti yalnız etkinse kaydolur):
 *  - Sağlık ▸ Antivirüs sekmesi (addPageTab "anomalies"; yetki "antivirus") ve Sağlık ▸ Yardım ▸ Kılavuz'daki bölümü;
 *  - cihaz sağ menüsü / araç çubuğu Dosyalar ▸ Antivirüs taraması… ve Yönet ▸ Antivirüs taraması… (addDeviceMenu, parent
 *    "Dosyalar" ve "Yönet"; Linux ve Windows);
 *  - hazır komut "Antivirüs taraması" (Komut çalıştır, Komut menüsü sabitleri) ve Sistem ▸ Zamanlanmış görevler'de "av_scan"
 *    görevi (addReadyCommandSource schedule — sunucuda görev türünü eklentinin backend/boot.php'si kaydeder);
 *  - alt çubukta süren tarama simgesi (addStatusIndicator; GET /api/antivirus/active): tarama sürerken ya da sıradayken dönen
 *    halka, tıklayınca Sağlık ▸ Antivirüs (kullanıcı isteği 2026-12-10).
 *
 * ZAMANLANMIŞ GÖREV SÖZLEŞMESİ (KALICI — kullanıcı isteği 2026-12-04: "eklenti geliştirilirken, özellik eklenip çıkarılırken
 * zamanlanmış görev olarak antivirüs tam çalışsın"). Taramaya dokunan her değişiklikte şu zincir birlikte korunur; biri
 * kırılırsa zamanlanmış tarama sessizce çalışmaz. tests/test_schedule_contract.py bunları denetler:
 *  1. backend/boot.php: JobTypes::add('av_scan', spec, 'Antivirüs taraması') — üçüncü değer (ad) zamanlanabilirliği açar;
 *     spec AntivirusApi::spec($request) ile elle tarama ve zamanlanmış görev AYNI doğrulamadan geçer.
 *  2. AntivirusApi::spec: zamanlanmış görev gövdesi {type:"av_scan", kind, paths, level, engine, off_lesson} — yeni alan
 *     eklenirse varsayılanlı olmalı (eski kayıtlı zamanlamalar job_request'te o alan olmadan durur), alan kaldırılırsa
 *     spec eski gövdeyi yine kabul etmeli (bilinmeyen alanı yok saymalı).
 *  3. worker/job_types.py "av_scan" işleyicisi (JOB_TYPES): zamanlayıcının açtığı işin her hedefini store.enqueue ile
 *     antivirüs kuyruğuna ekler, parametreleri varsayılanla okur (.get); kuyruk reddederse hedef nedeniyle "başarısız" olur.
 *  4. Bu dosyadaki __readyCommands: schedule.matches(req) av_scan'ı tanır, schedule.form → ScanDialog.scheduleForm alanları
 *     çizer ve values() spec'in kabul ettiği gövdeyi verir. Çekirdek bu formu Zamanlanmış görevler ▸ Görev türü
 *     "Antivirüs taraması" seçeneğinde (ve Hazır işlem listesinde) kullanır; id/label/type değişirse eski kayıtlar açılmaz.
 *  5. Yetki "antivirus.scan" hem elle hem zamanlanmış görevde aynı; eklenti pasifken görev "devre dışı" ile biter.
 * Dosya yöneticisindeki "Antivirüs taraması" eklentinin filemanager/ betiğindedir (FileBrowser sayfasına çekirdek ekler).
 */
qx.Class.define("ankamonext.antivirus.Extension", {
  type: "static",

  statics: {
    /** Sağlık ▸ Yardım ▸ Kılavuz'daki bölüm (çekirdek, sekmeyi görebilen kullanıcıya gösterir). */
    HELP: "<h3>Antivirüs — cihazlarda zararlı taraması</h3>\n<ul>\n<li><b>Nereden başlatılır?</b> <b>Sağlık ▸ Antivirüs</b> sekmesinde <b>Tarama başlat…</b>, cihazın sağ menüsünde <b>Dosyalar ▸ Antivirüs taraması…</b>, dosya yöneticisinde soldaki\n kart ya da sağ tık menüsü (seçili öğeler ya da görüntülenen klasör), <b>Sistem ▸ Zamanlanmış görevler</b>.</li>\n<li><b>Nerede taranır?</b> Küçük dizin ve belleği az cihaz <b>merkezde</b> (dosyalar şifreli bağlantıyla Ankamon'a akar, cihaza kurulum yok); büyük dizin ve tam\n tarama <b>cihazda</b> (motor ve imzalar Ankamon'dan dağıtılır, ağsız ve yalnız okuma yetkili birimde çalışır); Windows'ta <b>Microsoft Defender</b>.</li>\n<li><b>Sıra (tam tarama):</b> kullanıcı dosyaları, takılı ve ek diskler, geçici yerler, çalışan süreçler, başlangıç yerleri (cron, systemd, autostart, /usr/local),\n paket dışı sistem dosyaları, en son paket dosyaları. Bağlı olmayan disk bağlanmaz, ağ paylaşımı taranmaz.</li>\n<li><b>Durumlar:</b> Sırada, Sürüyor, Duraklatıldı, Cihaz kapandı (açılınca kaldığı dosyadan sürer), Yarım (tarama sürerken disk çıkarıldı), Bitti, Hata, İptal edildi.\n Cihaz başına tek tarama. Ankamon ya da bu sayfa kapansa da cihazdaki tarama sürer.</li>\n<li><b>Kaynak kullanımı:</b> beş kademe, çalışırken değişir; ders saatinde ya da açık oturumda «Çok düşük»e iner. Yerel taramada bellek (yaklaşık 1–1,2 GB)\n kademeyle azalmaz; yeterli boş bellek yoksa yerel tarama başlamaz.</li>\n<li><b>Bulunursa:</b> dosyaya dokunulmaz, bildirilir. <b>Karantinaya al</b> onaylıdır ve geri alınır; sistem paketine ait dosyada ayrıca uyarılır. Dosya taramadan\n sonra değiştiyse karantinaya alınmaz. <b>Hangi cihazlarda?</b> aynı içeriğin görüldüğü cihazları listeler.</li>\n<li><b>Özet havuzu:</b> Ankamon'un kendi taradığı sistem dosyaları başka cihazda yeniden taranmaz. Yeni imza çıkınca karar belirlenen gün boyunca «yeniden taranacak»\n olarak geçerlidir; yalnız <b>referans cihazdaki</b> kopya yeniden taranır. Kullanıcı dosyalarının özetleri havuza girmez.</li>\n<li><b>Sınırlar:</b> 100 MB üstü dosya, parolalı arşiv ve okunamayan dosya taranmaz, ayrı sayılır. «Zararlı bulunmadı» cihazın temiz olduğunu kanıtlamaz (2022\n ölçümünde tespit yaklaşık %60). Tamamen ele geçirilmiş cihaz yanlış bilgi verebilir.</li>\n</ul>",

    /** @return {Boolean} kullanıcı bu yetkiye sahip mi (yönetici hepsine) */
    can(user, feature) {
      return !!user && (user.is_admin || (user.features || []).includes(feature));
    },

    /** @param context {Map} { user, app } */
    init(context) {
      const E = ankamon.ext.Extensions;
      const sessionUser = context.user;
      if (!E.enabled("antivirus")) {
        return;
      }
      if (E.addPageTab) {
        E.addPageTab("anomalies", {
          key: "antivirus", label: "Antivirüs", feature: "antivirus", before: "Geçmiş", help: this.HELP,
          create: page => new ankamonext.antivirus.Tab(page)
        });
      }
      // Aynı madde iki grupta (kullanıcı isteği 2026-12-04: Dosyalar ▸ Antivirüs taraması "Yönet" altında da olsun). Her grup
      // kendi menü düğmesini kurar (qx'te bir widget tek üst öğeye bağlanır); araç çubuğunun Yönet/Dosyalar düğmeleri sağ menüyü
      // yansıttığı için orada da görünür (çekirdek ui.devices.ActionBar mirror).
      ["Dosyalar", "Yönet"].forEach(parent => E.addDeviceMenu({
        parent,
        platforms: ["linux", "windows"],
        build: (device, devices, user) => this.__menuItem(devices, user || sessionUser)
      }));
      if (E.addReadyCommandSource) {
        E.addReadyCommandSource({ name: "antivirus", list: user => this.__readyCommands(user || sessionUser) });
      }
      if (E.addStatusIndicator && this.can(sessionUser, "antivirus")) {
        E.addStatusIndicator({
          key: "antivirus", intervalMs: 5000,
          poll: () => this.__activeScans(),
          open: () => qx.event.message.Bus.dispatchByName(ankamon.ui.Shell.OPEN_PAGE, { page: "anomalies", tab: "antivirus" })
        });
      }
    },

    /**
     * Alt çubuk simgesi: süren tarama varsa {text, hint}, yoksa null (simge gizlenir). Sırada bekleyen (ör. ders dışı saati ya
     * da kapalı cihazı bekleyen — günlerce sürebilir), duraklatılmış ve cihazı kapalı taramalar simgeyi tek başına göstermez,
     * süren tarama varken ipucunda sayılır.
     */
    async __activeScans() {
      const scans = (await ankamon.io.Api.get("/antivirus/active")).scans || [];
      const running = scans.filter(s => s.status === "running");
      if (!running.length) {
        return null;
      }
      const pct = s => (s.files_total > 0 ? ` %${Math.min(100, Math.floor(100 * s.files_done / s.files_total))}` : "");
      const text = running.length === 1 ? "Antivirüs taraması" + pct(running[0]) : `Antivirüs taraması: ${running.length} cihaz`;
      const lines = ["Süren antivirüs taramaları — tıklayın: Sağlık ▸ Antivirüs"];
      const names = running.slice(0, 5).map(s => s.device + pct(s));
      lines.push("Sürüyor: " + names.join(", ") + (running.length > 5 ? ` ve ${running.length - 5} cihaz daha` : ""));
      const count = (status, label) => {
        const n = scans.filter(s => s.status === status).length;
        if (n) {
          lines.push(`${label}: ${n} cihaz`);
        }
      };
      count("queued", "Sırada");
      count("paused", "Duraklatıldı");
      count("device_off", "Cihaz kapalı (açılınca sürer)");
      return { text, hint: lines.join("\n") };
    },

    /** Dosyalar ▸ Antivirüs taraması…: dizin ya da tam tarama penceresi (desteklenmeyen sistemdeki cihazlar çıkarılır). */
    __menuItem(devices, user) {
      if (!this.can(user, "antivirus.scan")) {
        return null;
      }
      const list = devices || [];
      const count = list.length > 1 ? ` (${list.length} cihaz)` : "";
      return ankamon.ui.DeviceOps.menuButton("⛨", "Antivirüs taraması…" + count, () => {
        const targets = ankamon.ui.devices.Platforms.only("Antivirüs taraması…", list);
        if (targets.length) {
          ankamonext.antivirus.ScanDialog.open(targets);
        }
      });
    },

    __readyCommands(user) {
      if (!this.can(user, "antivirus.scan")) {
        return [];
      }
      const D = ankamonext.antivirus.ScanDialog;
      return [{
        id: "scan", label: "Antivirüs taraması", category: "Antivirüs", platforms: ["linux", "windows"],
        hint: D.SCHEDULE_HINT,
        run: devices => D.open(ankamon.ui.devices.Platforms.only("Antivirüs taraması…", devices)),
        schedule: { matches: req => !!req && req.type === "av_scan", form: (box, req) => D.scheduleForm(box, req) }
      }];
    }
  }
});

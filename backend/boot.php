<?php
/*
 * SPDX-FileCopyrightText: 2026 Özgür Koca <ozgurkoca@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

declare(strict_types=1);

use Ankamon\Core\JobTypes;
use Ankamon\Core\Request;
use AnkamonExt\Antivirus\AntivirusApi;

// "av_scan" görev türü (çekirdek genel kancası Core\JobTypes): elle /api/jobs ve Sistem ▸ Zamanlanmış görevler aynı
// doğrulamadan geçer (AntivirusApi::spec — eklenti pasifse 403). Görev cihazda bir şey çalıştırmaz: worker
// (eklentinin worker/job_types.py) hedefleri antivirüs kuyruğuna ekler. Eski çekirdekte kanca yoksa tür kaydedilmez.
if (class_exists(JobTypes::class)) {
    JobTypes::add('av_scan', static function (Request $request, array $user): array {
        $spec = AntivirusApi::spec($request);
        $what = $spec['kind'] === 'full' ? 'tam' : implode(', ', $spec['paths']);
        return ['antivirus.scan', 'Antivirüs taraması: ' . $what, $spec, true];
    }, 'Antivirüs taraması');
    // «Antivirüs imzalarını güncelle» — cihazsız sunucu görevi (kullanıcı isteği 2026-12-10: gömülü güncelleme kuralları
    // zamanlanmış görevlere ayrıldı; eskiden antivirüs süreci imzaları kendiliğinden 4 saatte bir güncelliyordu). Varsayılan
    // zamanlama göç 002 (4 saatte bir). Harici araç güncellemesidir: yalnız sistem sahibi (ankamon) görür ve çalıştırır
    // (owner_only — çekirdek Core\ExternalToolUpdates). Worker tarafı worker/job_types.py SERVER_JOB_TYPES.
    JobTypes::add('av_signatures_update', static fn(): array => ['antivirus.scan', 'Antivirüs imzalarını güncelle', [], false],
        'Antivirüs imzalarını güncelle', ['server' => true, 'owner_only' => true, 'hint' => 'Antivirüs eklentisinin '
            . 'kullandığı ClamAV imza veritabanını resmî ClamAV dağıtım ağından günceller (Sağlık ▸ Antivirüs sekmesindeki '
            . '«İmzaları güncelle» ile aynı iş). Yeni imzalar Ankamon\'daki taramada hemen, cihazlardaki taramada bir sonraki '
            . 'taramada kullanılır. İndirme başarısız olursa eldeki imzalar aynen kalır; imzalar eskirse Sağlık\'ta uyarı '
            . 'çıkar. Görev cihazlarda değil Ankamon sunucusunda çalışır (hedef seçilmez); eklenti kapalıyken bir şey yapmaz. '
            . 'Varsayılan olarak 4 saatte bir çalışır.']);
}

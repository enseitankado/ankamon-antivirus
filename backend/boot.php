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
}

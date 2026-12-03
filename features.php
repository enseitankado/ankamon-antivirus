<?php
/*
 * SPDX-FileCopyrightText: 2026 Özgür Koca <ozgurkoca@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

declare(strict_types=1);

// Antivirüs yetkileri (çekirdek features kataloğuyla birleşir; Kullanıcılar penceresinden verilir, rotalarda erişim düzeyi).
return [
    'antivirus' => 'Antivirüs: tarama durumlarını ve bulguları görme (Sağlık ▸ Antivirüs) — bulgular cihazdaki dosya yollarını (kişisel veri) içerir',
    'antivirus.scan' => 'Antivirüs taraması başlatma, duraklatma, iptal, kaynak kademesi; imza güncelleme; motoru cihazdan kaldırma',
    'antivirus.quarantine' => 'Antivirüs bulgularına karar verme: karantinaya alma, geri yükleme, yok sayma; tarama kaydını silme',
];

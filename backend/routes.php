<?php
/*
 * SPDX-FileCopyrightText: 2026 Özgür Koca <ozgurkoca@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

declare(strict_types=1);

use AnkamonExt\Antivirus\AntivirusApi;

// Sağlık ▸ Antivirüs (bkz. AntivirusApi). Biçim çekirdek config/routes.php ile aynı: [METHOD, yol, [sınıf, metot], erişim].
// Görme "antivirus", tarama "antivirus.scan", karar/silme "antivirus.quarantine", ayarlar ve referans cihaz yalnız yönetici.
// Her işleyici önce eklentinin etkin olduğunu denetler (AntivirusApi::ensureEnabled); cihaz kimliği taşıyan uçlar varlık
// grubu kapsamını kendisi denetler (AssetGroupScope::requireDevice[s], MANAGE) — çekirdek yalnız device_ids/device_id'yi görür.
return [
    ['GET',    '/api/antivirus',             [AntivirusApi::class, 'index'],     'antivirus'],
    ['GET',    '/api/antivirus/active',      [AntivirusApi::class, 'active'],    'antivirus'],
    ['POST',   '/api/antivirus/scans',       [AntivirusApi::class, 'create'],    'antivirus.scan'],
    ['GET',    '/api/antivirus/scans/{id}',  [AntivirusApi::class, 'show'],      'antivirus'],
    ['POST',   '/api/antivirus/scans/{id}/control', [AntivirusApi::class, 'control'], 'antivirus.scan'],
    ['DELETE', '/api/antivirus/scans/{id}',  [AntivirusApi::class, 'delete'],    'antivirus.quarantine'],
    ['POST',   '/api/antivirus/findings/{id}', [AntivirusApi::class, 'decide'],  'antivirus.quarantine'],
    ['GET',    '/api/antivirus/findings/{id}/devices', [AntivirusApi::class, 'devices'], 'antivirus'],
    ['POST',   '/api/antivirus/update',      [AntivirusApi::class, 'updateSignatures'], 'antivirus.scan'],
    ['POST',   '/api/antivirus/uninstall',   [AntivirusApi::class, 'uninstall'], 'antivirus.scan'],
    ['PUT',    '/api/antivirus/settings',    [AntivirusApi::class, 'saveSettings'], 'admin'],
    ['POST',   '/api/antivirus/reference',   [AntivirusApi::class, 'reference'], 'admin'],
];

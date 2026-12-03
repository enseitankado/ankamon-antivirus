<?php
/*
 * SPDX-FileCopyrightText: 2026 Özgür Koca <ozgurkoca@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

declare(strict_types=1);

// Alt yetki → üst yetki (çekirdek feature_deps ile birleşir).
return [
    'antivirus' => 'devices',
    'antivirus.scan' => 'antivirus',
    'antivirus.quarantine' => 'antivirus',
];

-- SPDX-FileCopyrightText: 2026 Özgür Koca <ozgurkoca@gmail.com>
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Antivirüs imzalarını (ClamAV freshclam) güncelleyen zamanlanmış görev (kullanıcı isteği 2026-12-10: Ankamon'a gömülü harici
-- araç güncelleme kuralları ayrılıp zamanlanmış görev olarak eklenir, yalnız ankamon hesabı görür ve değiştirir). Eskiden
-- antivirüs süreci imzaları açılıştan 5 sn sonra ve sonra 4 saatte bir (+0–30 dk rastgele) kendiliğinden güncelliyordu; bu
-- kural kaldırıldı (worker/ankamon_antivirus/__main__.py update_loop), tek tetikleyici bu görev ve sekmedeki «İmzaları güncelle».
-- Varsayılan aynı: 4 saatte bir. Dakika kurulum başına rastgele seçilir (bütün kurulumlar ClamAV dağıtım ağına aynı anda
-- gitmesin — eski rastgele gecikmenin yerine). run_requested: eski davranıştaki açılış güncellemesinin karşılığı, görev bir kez
-- hemen de çalışır. Görev cihazsızdır (target_mode none); kullanıcı kapatabilir, aralığını değiştirebilir ya da silebilir (göç
-- bir kez çalışır, silinen geri gelmez). Aynı türden bir zamanlama zaten varsa yenisi eklenmez.
INSERT INTO user_schedules (name, enabled, job_type, job_title, job_params, job_request, target_mode, device_ids, repeat,
                            run_at, interval_minutes, run_requested)
SELECT 'Antivirüs imzalarını güncelle', true, 'av_signatures_update', 'Antivirüs imzalarını güncelle', '{}'::jsonb,
       '{"type": "av_signatures_update"}'::jsonb, 'none', '{}', 'interval',
       date_trunc('hour', now()) + interval '1 hour' + floor(random() * 60) * interval '1 minute', 4 * 60, true
WHERE NOT EXISTS (SELECT 1 FROM user_schedules WHERE job_type = 'av_signatures_update');

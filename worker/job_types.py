# SPDX-FileCopyrightText: 2026 Özgür Koca <ozgurkoca@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Eklentinin görev türleri (çekirdek runner kancası: ext/<ad>/worker/job_types.py JOB_TYPES = {tür: fn(conn, job, hedef) → sonuç}).

av_scan (zamanlanmış görev ya da /api/jobs): cihazda bir şey çalıştırmaz, hedefi antivirüs kuyruğuna (av_scans) ekler;
taramayı antivirüs süreci yürütür. Sonuç: {status, rc, output}.

av_signatures_update (SERVER_JOB_TYPES; cihazsız sunucu görevi): Sistem ▸ Zamanlanmış görevler ▸ «Antivirüs imzalarını
güncelle» (kullanıcı isteği 2026-12-10: gömülü güncelleme kuralları zamanlanmış görevlere ayrıldı; varsayılan 4 saatte bir,
göç 002; harici araç güncellemesi olduğundan yalnız ankamon hesabı görür — backend/boot.php owner_only). Görev antivirüs
sürecine NOTIFY ankamon_antivirus 'update' gönderir (sekmedeki «İmzaları güncelle» ile aynı yol; freshclam o süreçte, imza
dizininin sahibi olan hesapla çalışır) ve sonucu av_engine_state'ten bekler.
"""

import time

from ankamon.ext import setting as ext_setting
from ankamon_antivirus import store

_SIG_WAIT = 45 * 60      # freshclam zaman aşımı 30 dk + motor hazırlığı
_RENOTIFY = 30           # süreç henüz dinlemiyorsa (yeni açılış) istek yinelenir


def av_scan(conn, job, target) -> dict:
    # Zamanlanmış görev eklenti kapalıyken de tetiklenebilir (iş, kayıtlı isteğinden açılır): kuyruğa eklenmez.
    if ext_setting(conn, "antivirus", "enabled", True) is False:
        return {"status": "failed", "rc": None, "output": "Antivirüs eklentisi devre dışı (Sistem ▸ Eklentiler)."}
    prm = job["params"] or {}
    sid, why = store.enqueue(conn, target["device_id"], prm.get("kind", "full"), list(prm.get("paths") or []), int(prm.get("level", 2)),
                             prm.get("engine", "auto"), bool(prm.get("off_lesson")), f"iş-{job['id']}", None, job["username"] or "Ankamon")
    if sid:
        return {"status": "ok", "rc": 0, "output": f"Tarama #{sid} sıraya alındı (Sağlık ▸ Antivirüs)."}
    return {"status": "failed", "rc": None, "output": why}


def av_signatures_update(conn, job, say) -> str:
    """İmza güncellemesini antivirüs sürecinden ister ve bitmesini bekler. Döner: özet; güncelleme hatalıysa RuntimeError."""
    if ext_setting(conn, "antivirus", "enabled", True) is False:
        say("info", "Antivirüs eklentisi devre dışı; imzalar güncellenmedi.")
        return "Antivirüs eklentisi devre dışı (Sistem ▸ Eklentiler); imzalar güncellenmedi"
    q = "SELECT update_running, update_error, sig_checked_at, sig_version FROM av_engine_state WHERE id = 1"
    first = conn.execute(q).fetchone() or {}
    before_at, before_ver = first.get("sig_checked_at"), first.get("sig_version") or ""
    say("info", "İmza güncellemesi antivirüs hizmetinden istendi (ClamAV freshclam)…")
    deadline = time.monotonic() + _SIG_WAIT
    sent = None
    while time.monotonic() < deadline:
        row = conn.execute(q).fetchone() or {}
        if row.get("sig_checked_at") is not None and row.get("sig_checked_at") != before_at and not row.get("update_running"):
            if row.get("update_error"):
                raise RuntimeError(row["update_error"])
            ver = row.get("sig_version") or ""
            summary = (f"İmzalar güncellendi: {before_ver or 'yok'} → {ver}" if ver != before_ver
                       else f"İmzalar güncel ({ver or 'sürüm bilinmiyor'})")
            say("ok", summary)
            return summary
        if not row.get("update_running") and (sent is None or time.monotonic() - sent >= _RENOTIFY):
            conn.execute("SELECT pg_notify('ankamon_antivirus', 'update')")
            sent = time.monotonic()
        time.sleep(3)
    raise RuntimeError("Antivirüs hizmeti 45 dakikada yanıt vermedi; imzalar güncellenemedi")


JOB_TYPES = {"av_scan": av_scan}

SERVER_JOB_TYPES = {"av_signatures_update": av_signatures_update}

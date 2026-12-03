# SPDX-FileCopyrightText: 2026 Özgür Koca <ozgurkoca@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Eklentinin görev türleri (çekirdek runner kancası: ext/<ad>/worker/job_types.py JOB_TYPES = {tür: fn(conn, job, hedef) → sonuç}).

av_scan (zamanlanmış görev ya da /api/jobs): cihazda bir şey çalıştırmaz, hedefi antivirüs kuyruğuna (av_scans) ekler;
taramayı antivirüs süreci yürütür. Sonuç: {status, rc, output}.
"""

from ankamon.ext import setting as ext_setting
from ankamon_antivirus import store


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


JOB_TYPES = {"av_scan": av_scan}

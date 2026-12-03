#!/bin/sh
# SPDX-FileCopyrightText: 2026 Özgür Koca <ozgurkoca@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

# Antivirüs süreci (ankamon-antivirus; supervisord programı eklentinin supervisor.conf'unda): motor hazırlığı (ClamAV ilk
# açılışta indirilir — bkz. worker/ankamon_antivirus/provision.py), tarama kuyruğu, imza güncelleme (freshclam), istendiğinde
# açılan merkezi motor (clamd) ve cihazlardaki taramaların izlenmesi.
set -eu

. /opt/ankamon/services/wait-db.sh

# Motorun yetkisiz hesabı: imaj onu taşımaz, her açılışta yoksa açılır. Kimlik numarası önceki açılıştakinden farklı
# olabileceğinden imza dosyalarının sahibi bu hesaba çevrilir (freshclam onları DatabaseOwner olarak yazar).
id ankamonav >/dev/null 2>&1 || adduser -S -D -H -h /nonexistent -s /sbin/nologin ankamonav
for d in /data/ext/antivirus/db /data/antivirus/db; do
    if [ -d "$d" ]; then chown -R ankamonav "$d"; fi
done

export PG_HOST=127.0.0.1 PG_PORT=5432 PG_DB=ankamon PG_USER=ankamon PG_PASSWORD="$POSTGRES_PASSWORD"
export PYTHONUNBUFFERED=1
# SSH etkinlik kaydı bu sürecin komut çıktısını yakalamaz: akış dosya içeriği ve kullanıcı dosya yolları taşır.
export ANKAMON_SSH_NOCAPTURE=1
export PYTHONPATH=/opt/ankamon/worker:/opt/ankamon/ext/antivirus/worker

cd /opt/ankamon/worker
exec nice -n 10 python3 -m ankamon_antivirus

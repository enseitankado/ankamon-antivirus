# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Ankamon — Ağ Varlıkları İzleme ve Yönetim Merkezi
# Copyright (C) 2026 Özgür Koca <ozgurkoca@gmail.com>
# https://github.com/enseitankado/ankamon
#
# Bu program özgür yazılımdır: Free Software Foundation tarafından yayımlanan
# GNU Affero Genel Kamu Lisansı'nın 3. sürümü ya da (tercihinize bağlı olarak)
# daha sonraki herhangi bir sürümü koşulları altında yeniden dağıtabilir ve/veya
# değiştirebilirsiniz.
#
# Bu program yararlı olması umuduyla dağıtılmaktadır, ancak HİÇBİR GARANTİSİ
# YOKTUR; satılabilirlik veya belirli bir amaca uygunluk garantisi dahi
# verilmez. Ayrıntılar için GNU Affero Genel Kamu Lisansı'na bakınız.
#
# Bu programla birlikte GNU Affero Genel Kamu Lisansı'nın bir kopyasını (LICENSE
# dosyası) almış olmalısınız. Almadıysanız <https://www.gnu.org/licenses/>
# adresine bakınız.
#
# Bu dosyadan (sınıf, işlev ya da işlev içi kod bloğu dahil) alınan her türlü
# parça da AGPL-3.0-or-later ile lisanslıdır: parçayı kullanan türev eser aynı
# lisansla yayımlanmalı, bu telif/atıf bildirimi ve değişiklik notu
# korunmalıdır; değiştirilmiş sürüm ağ üzerinden hizmet olarak sunulursa
# kullanıcılarına kaynak kodu sunulmalıdır (AGPLv3 madde 4, 5, 7(b) ve 13).

"""Zamanlanmış görev sözleşmesi (kullanıcı isteği 2026-12-04): eklenti geliştirilirken, özellik eklenip çıkarılırken Sistem ▸
Zamanlanmış görevler'deki antivirüs taraması (av_scan) tam çalışmaya devam etmeli. Zincir (bkz. frontend Extension.js
"ZAMANLANMIŞ GÖREV SÖZLEŞMESİ"): boot.php türü zamanlanabilir kaydeder → AntivirusApi::spec gövdeyi doğrular → worker
job_types.av_scan hedefi kuyruğa ekler → arayüzde Extension.__readyCommands schedule.matches/form + ScanDialog.scheduleForm.
Bu sınamalar zincirin bir halkası koparsa (ad/tür değişti, alan varsayılansız kaldı, kayıt silindi) düşer.

Çalıştırma: python3 -m unittest discover -s ext/antivirus/tests
"""

import importlib.util
import re
import sys
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


class ScheduleContractTest(unittest.TestCase):
    def test_backend_registers_schedulable_av_scan(self):
        boot = read("backend/boot.php")
        # Üçüncü değer (görev adı) türü Zamanlanmış görevler'de seçilebilir yapar (Core\JobTypes::schedulable).
        self.assertRegex(boot, r"JobTypes::add\(\s*'av_scan'\s*,[\s\S]+?,\s*'Antivirüs taraması'\s*\)\s*;")
        # Elle tarama ve zamanlanmış görev aynı doğrulamadan geçer.
        self.assertIn("AntivirusApi::spec($request)", boot)

    def test_spec_fields_have_defaults(self):
        api = read("backend/src/AntivirusApi.php")
        body = re.search(r"public static function spec\(Request \$request\): array\s*\{([\s\S]+?)\n    \}", api)
        self.assertIsNotNone(body, "AntivirusApi::spec bulunamadı")
        spec = body.group(1)
        # Eski kayıtlı zamanlamaların gövdesinde sonradan eklenen alan olmaz: her alan varsayılanla okunmalı.
        for key, default in (("kind", "'dir'"), ("paths", "[]"), ("level", "2"), ("engine", "'auto'"), ("off_lesson", "false")):
            self.assertRegex(spec, r"input\('%s',\s*%s\)" % (key, re.escape(default)), f"spec '{key}' varsayılansız okunuyor")
        returned = re.search(r"return \[([^\]]*'off_lesson'[^\]]*)\]", spec)
        self.assertIsNotNone(returned)
        for key in ("kind", "paths", "level", "engine", "off_lesson"):
            self.assertIn(f"'{key}' =>", returned.group(1))

    def test_worker_handles_old_and_new_requests(self):
        enqueued = []
        ext_mod = types.ModuleType("ankamon.ext")
        ext_mod.setting = lambda conn, name, key, default: True
        store_mod = types.ModuleType("ankamon_antivirus.store")

        def enqueue(conn, device_id, kind, paths, level, engine, off_lesson, batch, created_by, created_by_name):
            enqueued.append((device_id, kind, paths, level, engine, off_lesson, batch, created_by_name))
            return 41, ""

        store_mod.enqueue = enqueue
        pkg = types.ModuleType("ankamon_antivirus")
        pkg.store = store_mod
        saved = {k: sys.modules.get(k) for k in ("ankamon", "ankamon.ext", "ankamon_antivirus", "ankamon_antivirus.store")}
        sys.modules.update({"ankamon": types.ModuleType("ankamon"), "ankamon.ext": ext_mod,
                            "ankamon_antivirus": pkg, "ankamon_antivirus.store": store_mod})
        try:
            spec = importlib.util.spec_from_file_location("av_job_types", ROOT / "worker" / "job_types.py")
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            self.assertIs(mod.JOB_TYPES.get("av_scan"), mod.av_scan)
            # Yeni gövde (spec'in bugün döndürdüğü) ve alanları eksik eski gövde ikisi de kuyruğa girer.
            new = {"kind": "dir", "paths": ["/home"], "level": 3, "engine": "central", "off_lesson": True}
            res = mod.av_scan(None, {"id": 7, "params": new, "username": "zamanlayıcı"}, {"device_id": 182})
            self.assertEqual(res["status"], "ok")
            res = mod.av_scan(None, {"id": 8, "params": {"kind": "full"}, "username": None}, {"device_id": 182})
            self.assertEqual(res["status"], "ok")
            self.assertEqual(enqueued[0], (182, "dir", ["/home"], 3, "central", True, "iş-7", "zamanlayıcı"))
            self.assertEqual(enqueued[1][1:6], ("full", [], 2, "auto", False))
        finally:
            for k, v in saved.items():
                if v is None:
                    sys.modules.pop(k, None)
                else:
                    sys.modules[k] = v

    def test_frontend_schedule_form(self):
        ext = read("frontend/source/class/ankamonext/antivirus/Extension.js")
        self.assertRegex(ext, r'req\.type\s*===\s*"av_scan"', "schedule.matches av_scan'ı tanımalı")
        self.assertIn("D.scheduleForm(box, req)", ext)
        self.assertIn("addReadyCommandSource", ext)
        dialog = read("frontend/source/class/ankamonext/antivirus/ScanDialog.js")
        form = re.search(r"scheduleForm\(box, req\) \{([\s\S]+?)\n    \},", dialog)
        self.assertIsNotNone(form, "ScanDialog.scheduleForm bulunamadı")
        values = re.search(r"values: \(\) => \(\{([\s\S]+?)\}\)", form.group(1))
        self.assertIsNotNone(values)
        for key in ('type: "av_scan"', "kind:", "level:", "off_lesson:", "paths:"):
            self.assertIn(key, values.group(1))

    def test_menu_in_files_and_manage(self):
        ext = read("frontend/source/class/ankamonext/antivirus/Extension.js")
        self.assertRegex(ext, r'\["Dosyalar",\s*"Yönet"\]', "Antivirüs taraması hem Dosyalar hem Yönet altında olmalı")


if __name__ == "__main__":
    unittest.main()

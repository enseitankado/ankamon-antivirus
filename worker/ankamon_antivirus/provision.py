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

"""ClamAV motorunun Ankamon'a kurulumu: Ankamon imajı ClamAV taşımaz, eklenti motoru ilk açılışta kendisi hazırlar.

Merkezi motor (clamd + freshclam): ClamAV'ın resmi imajından (Docker Hub; imzasız "_base", dizin özetiyle sabit), kendi
kitaplıkları ve yükleyicisiyle — amd64'te Alpine (musl) imajı, arm64'te Debian (glibc) imajı (ClamAV'ın Alpine imajı yalnız
amd64 için yayımlanıyor). Katmanlar kayıt deposunun HTTP arayüzünden indirilir; dizin, platform manifesti ve her katman
özetiyle doğrulanır. Gereken kitaplıklar ikililerin ELF bağımlılıklarından (DT_NEEDED) bulunur; libclamav'ın çalışırken
açtığı RAR kitaplıkları ayrıca alınır. Alpine deposundaki ClamAV (1.4.x) bilinen açıklar taşıdığından kullanılmaz.

Cihaz paketi (glibc, x86_64): ClamAV'ın resmi .deb'inden (özet sabit) yalnız clamd ve libclam* — dosyalar paket içinde zaten
küçültülmüş (strip) gelir. Paket ~9 MB; .deb (~105 MB) yalnız hazırlarken indirilir, saklanmaz.

Hazırlanan dizinler /data/ext/antivirus/engine altında; her biri geçici dizinde kurulur, hazır olunca adı değiştirilir (yarım
iş kullanılmaz). Sürüm yükseltme: VERSION, IMAGES ve DEB_SHA256 birlikte değişir (eski dizin yeni hazır olunca silinir).
Lisans: ClamAV GPL-2.0-only; libclamunrar UnRAR lisansı (RAR arşivlerini açmak serbest, RAR sıkıştırmasını üretmek yasak).
İkisi de ayrı program olarak çalışır (Ankamon onlara bağlanmaz).
"""

from __future__ import annotations

import glob
import hashlib
import io
import json
import logging
import os
import platform
import shutil
import ssl
import struct
import tarfile
import tempfile
import urllib.request

log = logging.getLogger("ankamon.antivirus.provision")

VERSION = "1.5.5"
# Sunucunun mimarisi → (Docker Hub deposu, çok mimarili dizinin özeti, dizindeki platform adı)
IMAGES = {
    "x86_64": ("clamav/clamav", "sha256:548d1393f9623108e24867107d0efe13ff29b9bff6a2a52efe7d9541f8d10a2b", "amd64"),
    "aarch64": ("clamav/clamav-debian", "sha256:ef1f3c00021476174e1218ee50b19b5b5c958296525d5e63fc053c9381fff0da", "arm64"),
}
DEB_URL = f"https://github.com/Cisco-Talos/clamav/releases/download/clamav-{VERSION}/clamav-{VERSION}.linux.x86_64.deb"
DEB_SHA256 = "fff17fb1f8917d1ea1308c9736dabe376077458aba000a5dadcce7193a8c538c"
MEB_CA = "/opt/ankamon/certs/meb-ca.crt"
LICENSE_TEXT = (f"ClamAV {VERSION} — GPL-2.0-only, https://www.clamav.net (kaynak: https://github.com/Cisco-Talos/clamav).\n"
                "libclamunrar: UnRAR lisansı (RAR arşivlerini açmak için serbest; RAR sıkıştırmasını yeniden üretmek yasak).\n")

_ACCEPT = ", ".join(["application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json",
                     "application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json"])


class ProvisionError(Exception):
    """Motor hazırlanamadı (Türkçe; Sağlık ▸ Antivirüs'te görünür)."""


def _ctx() -> ssl.SSLContext:
    # MEB filtresi HTTPS'i kendi sertifikasıyla keser: sistem köklerine MEB kökü eklenir (bkz. çekirdek executor/tools.py).
    ctx = ssl.create_default_context()
    if os.path.exists(MEB_CA):
        ctx.load_verify_locations(MEB_CA)
        # Filtrenin sertifikalarında «Authority Key Identifier» yok; Python 3.13+ varsayılan VERIFY_X509_STRICT bunları
        # reddeder. Zincir doğrulaması sürer (bkz. çekirdek ankamon.meb_tls).
        ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
    return ctx


def _open(url: str, headers: dict | None = None, timeout: int = 120):
    return urllib.request.urlopen(urllib.request.Request(url, headers=headers or {}), context=_ctx(), timeout=timeout)


def _download(url: str, digest_hex: str, dest: str, headers: dict | None = None, attempts: int = 12) -> None:
    """Akışla indirir; bağlantı takılır ya da koparsa kaldığı yerden sürdürür (HTTP Range; MEB ağında büyük katmanlar
    yarıda takılabiliyor). sha256 tutmazsa siler ve hata verir."""
    h = hashlib.sha256()
    have = 0
    last: Exception | None = None
    with open(dest, "wb") as out:
        for _ in range(attempts):
            hdr = dict(headers or {})
            if have:
                hdr["Range"] = f"bytes={have}-"
            try:
                with _open(url, hdr, timeout=60) as r:
                    if have and r.status != 206:      # sunucu sürdürmeyi desteklemiyor: baştan
                        out.seek(0)
                        out.truncate()
                        h, have = hashlib.sha256(), 0
                    for chunk in iter(lambda: r.read(1 << 20), b""):
                        h.update(chunk)
                        out.write(chunk)
                        have += len(chunk)
                last = None
                break
            except OSError as e:
                last = e
                log.info("indirme kesildi (%s, %d MB alındı), sürdürülüyor: %s", url.split("/")[2], have >> 20, e)
    if last is not None:
        raise ProvisionError(f"indirilemedi ({url.split('/')[2]}): {last}") from last
    if h.hexdigest() != digest_hex:
        os.unlink(dest)
        raise ProvisionError(f"indirilen dosyanın özeti tutmuyor ({os.path.basename(url)[:60]})")


# ---- ELF bağımlılıkları -------------------------------------------------------------------------------------------

def elf_info(path: str) -> tuple[list[str], str]:
    """(DT_NEEDED adları, PT_INTERP yolu) — ELF değilse ([], "")."""
    with open(path, "rb") as f:
        data = f.read()
    if data[:4] != b"\x7fELF":
        return [], ""
    is64, end = data[4] == 2, "<" if data[5] == 1 else ">"
    if is64:
        phoff = struct.unpack_from(end + "Q", data, 0x20)[0]
        phentsize, phnum = struct.unpack_from(end + "HH", data, 0x36)
    else:
        phoff = struct.unpack_from(end + "I", data, 0x1C)[0]
        phentsize, phnum = struct.unpack_from(end + "HH", data, 0x2A)
    loads, dyn, interp = [], None, ""
    for i in range(phnum):
        off = phoff + i * phentsize
        if is64:
            p_type, _flags, p_offset, p_vaddr, _pa, p_filesz = struct.unpack_from(end + "IIQQQQ", data, off)
        else:
            p_type, p_offset, p_vaddr, _pa, p_filesz = struct.unpack_from(end + "IIIII", data, off)
        if p_type == 1:
            loads.append((p_vaddr, p_offset, p_filesz))
        elif p_type == 2:
            dyn = (p_offset, p_filesz)
        elif p_type == 3:
            interp = data[p_offset:p_offset + p_filesz].split(b"\0")[0].decode()
    if not dyn:
        return [], interp
    size, fmt = (16, end + "qQ") if is64 else (8, end + "iI")
    tags = []
    for off in range(dyn[0], dyn[0] + dyn[1], size):
        tag, val = struct.unpack_from(fmt, data, off)
        if tag == 0:
            break
        tags.append((tag, val))
    strtab = next((v for t, v in tags if t == 5), None)
    base = None
    for vaddr, offset, sz in loads:
        if strtab is not None and vaddr <= strtab < vaddr + sz:
            base = strtab - vaddr + offset
            break
    if base is None:
        return [], interp
    names = []
    for t, v in tags:
        if t == 1:
            s = base + v
            names.append(data[s:data.index(b"\0", s)].decode())
    return names, interp


def _inroot(root: str, path: str) -> str:
    """root altında bir yolun bağlantıları izlenmiş gerçek hali (mutlak bağlantılar root'a göre)."""
    parts = [p for p in path.strip("/").split("/") if p]
    cur: list[str] = []
    hops = 0
    while parts:
        p = parts.pop(0)
        if p in ("", "."):
            continue
        if p == "..":
            cur = cur[:-1]
            continue
        cand = os.path.join(root, *cur, p)
        if os.path.islink(cand):
            hops += 1
            if hops > 40:
                raise ProvisionError(f"bağlantı döngüsü: {path}")
            target = os.readlink(cand)
            if target.startswith("/"):
                cur = []
            parts = [x for x in target.split("/") if x] + parts
            continue
        cur.append(p)
    return os.path.join(root, *cur)


def _lib_dirs(root: str) -> list[str]:
    dirs = ["lib", "usr/lib", "usr/local/lib"]
    for d in ("lib", "usr/lib"):
        real = _inroot(root, d)
        dirs += [os.path.relpath(p, root) for p in glob.glob(os.path.join(real, "*-linux-gnu*")) if os.path.isdir(p)]
    return dirs


def _find_lib(root: str, name: str) -> str | None:
    for d in _lib_dirs(root):
        real = _inroot(root, f"{d}/{name}")
        if os.path.isfile(real):
            return real
    return None


# ---- Merkezi motor ------------------------------------------------------------------------------------------------

_KEEP = ("lib/", "usr/lib/", "usr/local/lib/", "usr/sbin/clamd", "usr/bin/freshclam", "etc/clamav/certs/")


def _extract_layer(tar_path: str, root: str) -> None:
    """Katmanı root'a açar — yalnız gerekenler (kitaplık dizinleri, iki ikili, sertifikalar); silme işaretleri (.wh.) uygulanır."""
    with tarfile.open(tar_path) as t:
        for m in t:
            name = m.name
            while name.startswith("./"):
                name = name[2:]
            name = name.lstrip("/")
            if ".." in name.split("/"):
                continue
            base = os.path.basename(name)
            if base.startswith(".wh."):
                parent = _inroot(root, os.path.dirname(name)) if os.path.dirname(name) else root
                if base == ".wh..wh..opq":
                    if os.path.isdir(parent):
                        for x in os.listdir(parent):
                            p = os.path.join(parent, x)
                            shutil.rmtree(p, ignore_errors=True) if os.path.isdir(p) and not os.path.islink(p) else os.unlink(p)
                    continue
                victim = os.path.join(parent, base[4:])
                if os.path.islink(victim) or os.path.isfile(victim):
                    os.unlink(victim)
                elif os.path.isdir(victim):
                    shutil.rmtree(victim, ignore_errors=True)
                continue
            if not (name.startswith(_KEEP) or name in ("lib", "usr/lib", "usr", "etc", "etc/clamav", "usr/sbin", "usr/bin")):
                continue
            parent = _inroot(root, os.path.dirname(name)) if os.path.dirname(name) else root
            if not parent.startswith(root + os.sep) and parent != root:
                continue
            os.makedirs(parent, exist_ok=True)
            dest = os.path.join(parent, os.path.basename(name))
            if m.isdir():
                if not os.path.lexists(dest):
                    os.makedirs(dest)
                continue
            if os.path.lexists(dest):
                if os.path.isdir(dest) and not os.path.islink(dest):
                    shutil.rmtree(dest)
                else:
                    os.unlink(dest)
            if m.issym():
                os.symlink(m.linkname, dest)
            elif m.islnk():
                src = _inroot(root, m.linkname)
                if os.path.isfile(src):
                    shutil.copy2(src, dest)
            elif m.isfile():
                with t.extractfile(m) as src, open(dest, "wb") as out:
                    shutil.copyfileobj(src, out)
                os.chmod(dest, (m.mode & 0o755) | 0o600)


def _registry_layers(repo: str, index_digest: str, arch: str, work: str) -> list[str]:
    """Dizin → platform manifesti → katmanlar (her biri özetle doğrulanmış dosya)."""
    try:
        with _open(f"https://auth.docker.io/token?service=registry.docker.io&scope=repository:{repo}:pull") as r:
            token = json.load(r)["token"]
    except (OSError, ValueError, KeyError) as e:
        raise ProvisionError(f"Docker Hub'a bağlanılamadı: {e}") from e
    auth = {"Authorization": "Bearer " + token}

    def manifest(digest: str) -> dict:
        try:
            with _open(f"https://registry-1.docker.io/v2/{repo}/manifests/{digest}", {**auth, "Accept": _ACCEPT}) as r:
                body = r.read()
        except OSError as e:
            raise ProvisionError(f"imaj tanımı alınamadı: {e}") from e
        if "sha256:" + hashlib.sha256(body).hexdigest() != digest:
            raise ProvisionError("imaj tanımının özeti tutmuyor")
        return json.loads(body)

    index = manifest(index_digest)
    if "manifests" in index:
        pick = next((m for m in index["manifests"] if (m.get("platform") or {}).get("architecture") == arch
                     and (m.get("platform") or {}).get("os") == "linux"), None)
        if not pick:
            raise ProvisionError(f"imajda {arch} yok")
        index = manifest(pick["digest"])
    paths = []
    for i, layer in enumerate(index.get("layers") or []):
        dest = os.path.join(work, f"layer{i}.tar")
        _download(f"https://registry-1.docker.io/v2/{repo}/blobs/{layer['digest']}", layer["digest"].split(":", 1)[1], dest, auth)
        paths.append(dest)
    if not paths:
        raise ProvisionError("imajda katman yok")
    return paths


def collect_central(root: str, out: str) -> None:
    """Açılmış imaj kökünden (root) out/{bin,lib,certs}: clamd, freshclam, kitaplıkları ve yükleyicisi (bkz. engine._loader)."""
    bins = {b: _inroot(root, p) for b, p in (("clamd", "usr/sbin/clamd"), ("freshclam", "usr/bin/freshclam"))}
    if not all(os.path.isfile(p) for p in bins.values()):
        raise ProvisionError("imajda clamd/freshclam bulunamadı")
    for d in ("bin", "lib", "certs"):
        os.makedirs(os.path.join(out, d), exist_ok=True)
    for name, path in bins.items():
        shutil.copy2(path, os.path.join(out, "bin", name))
    # Bağımlılıklar: ikililerden ve libclamav'ın açtığı RAR kitaplıklarından başlayarak DT_NEEDED zinciri.
    todo: list[tuple[str, str]] = [(p, "") for p in bins.values()]
    for pattern in ("libclamunrar.so.*", "libclamunrar_iface.so.*"):
        for d in _lib_dirs(root):
            todo += [(p, os.path.basename(p)) for p in glob.glob(os.path.join(root, d, pattern))]
    interp, seen, copied = "", set(), set()
    while todo:
        path, name = todo.pop()
        real = _inroot(root, os.path.relpath(path, root))
        # Kitaplık, aranan adıyla (soname) kopyalanır; RAR kitaplıkları dizindeki her adıyla (libclamav sürümlü adla açar).
        if name and name not in copied:
            shutil.copy2(real, os.path.join(out, "lib", name))
            copied.add(name)
        if real in seen:
            continue
        seen.add(real)
        needed, ip = elf_info(real)
        interp = interp or ip
        for n in needed:
            found = _find_lib(root, n)
            if not found:
                raise ProvisionError(f"kitaplık bulunamadı: {n}")
            todo.append((found, n))
    if not interp:
        raise ProvisionError("yükleyici (PT_INTERP) bulunamadı")
    shutil.copy2(_inroot(root, interp), os.path.join(out, "lib", os.path.basename(interp)))
    certs = glob.glob(os.path.join(_inroot(root, "etc/clamav/certs"), "*"))
    if not certs:
        raise ProvisionError("imajda ClamAV sertifikaları yok")
    for c in certs:
        shutil.copy2(c, os.path.join(out, "certs", os.path.basename(c)))
    with open(os.path.join(out, "LISANS.txt"), "w", encoding="utf-8") as f:
        f.write(LICENSE_TEXT)


def build_central(out: str, machine: str | None = None) -> None:
    machine = machine or platform.machine()
    if machine not in IMAGES:
        raise ProvisionError(f"bu sunucu mimarisi ({machine}) için ClamAV imajı yok")
    repo, digest, arch = IMAGES[machine]
    with tempfile.TemporaryDirectory(dir=os.path.dirname(out)) as work:
        root = os.path.join(work, "root")
        os.makedirs(root)
        for layer in _registry_layers(repo, digest, arch, work):
            _extract_layer(layer, root)
            os.unlink(layer)
        collect_central(root, out)


# ---- Cihaz paketi -------------------------------------------------------------------------------------------------

def _ar_members(path: str) -> dict[str, tuple[int, int]]:
    """ar arşivinin üyeleri: ad → (başlangıç, boyut)."""
    out = {}
    with open(path, "rb") as f:
        if f.read(8) != b"!<arch>\n":
            raise ProvisionError(".deb arşivi bozuk")
        pos = 8
        while True:
            head = f.read(60)
            if len(head) < 60:
                break
            name, size = head[:16].decode().strip().rstrip("/"), int(head[48:58].decode().strip())
            out[name] = (pos + 60, size)
            pos += 60 + size + (size & 1)
            f.seek(pos)
    return out


class _Slice(io.RawIOBase):
    """Dosyanın bir bölümü (ar üyesi) — tarfile'a akış olarak verilir."""

    def __init__(self, f, start: int, size: int):
        self.f, self.left = f, size
        f.seek(start)

    def readable(self) -> bool:
        return True

    def readinto(self, b) -> int:
        n = min(len(b), self.left)
        data = self.f.read(n)
        b[:len(data)] = data
        self.left -= len(data)
        return len(data)


def pack_device(deb: str, out: str) -> dict:
    """.deb'den out/device-bundle.tar.gz + device-bundle.json ({version, sha256, size, arch})."""
    members = _ar_members(deb)
    data = next((k for k in members if k.startswith("data.tar")), None)
    if not data:
        raise ProvisionError(".deb içinde data.tar yok")
    with tempfile.TemporaryDirectory(dir=out) as work:
        pkg = os.path.join(work, "p")
        os.makedirs(os.path.join(pkg, "lib"))
        os.makedirs(os.path.join(pkg, "certs"))
        mode = "r|xz" if data.endswith(".xz") else "r|gz"
        with open(deb, "rb") as f, tarfile.open(fileobj=io.BufferedReader(_Slice(f, *members[data])), mode=mode) as t:
            for m in t:
                name = m.name
                while name.startswith("./"):
                    name = name[2:]
                if name == "usr/local/sbin/clamd":
                    dest = os.path.join(pkg, "clamd")
                elif name.startswith("usr/local/lib/libclam") and ".so" in name:
                    dest = os.path.join(pkg, "lib", os.path.basename(name))
                elif name.startswith("usr/local/etc/certs/") and m.isfile():
                    dest = os.path.join(pkg, "certs", os.path.basename(name))
                else:
                    continue
                if m.issym():
                    os.symlink(m.linkname, dest)
                elif m.isfile():
                    with t.extractfile(m) as src, open(dest, "wb") as o:
                        shutil.copyfileobj(src, o)
                    os.chmod(dest, 0o755 if dest.endswith("/clamd") else 0o644)
        if not os.path.exists(os.path.join(pkg, "clamd")) or not glob.glob(os.path.join(pkg, "lib", "libclamav.so*")):
            raise ProvisionError(".deb içinde clamd ya da libclamav yok")
        with open(os.path.join(pkg, "LISANS.txt"), "w", encoding="utf-8") as f:
            f.write(LICENSE_TEXT)
        bundle = os.path.join(out, "device-bundle.tar.gz")

        def norm(ti: tarfile.TarInfo) -> tarfile.TarInfo:
            ti.uid = ti.gid = 0
            ti.uname = ti.gname = ""
            ti.mtime = 0
            return ti
        with tarfile.open(bundle, "w:gz") as tgz:
            tgz.add(pkg, arcname=".", recursive=False, filter=norm)
            for top in sorted(os.listdir(pkg)):
                full = os.path.join(pkg, top)
                tgz.add(full, arcname="./" + top, recursive=False, filter=norm)
                if os.path.isdir(full) and not os.path.islink(full):
                    for sub in sorted(os.listdir(full)):
                        tgz.add(os.path.join(full, sub), arcname=f"./{top}/{sub}", filter=norm)
    h = hashlib.sha256()
    with open(bundle, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    info = {"version": VERSION, "sha256": h.hexdigest(), "size": os.path.getsize(bundle), "arch": "x86_64"}
    with open(os.path.join(out, "device-bundle.json"), "w", encoding="utf-8") as f:
        json.dump(info, f)
    return info


def build_device(out: str) -> dict:
    os.makedirs(out, exist_ok=True)
    deb = os.path.join(out, "c.deb")
    try:
        _download(DEB_URL, DEB_SHA256, deb)
        return pack_device(deb, out)
    finally:
        if os.path.exists(deb):
            os.unlink(deb)


# ---- Hazırlık -----------------------------------------------------------------------------------------------------

def _ready(path: str) -> dict:
    try:
        with open(os.path.join(path, "ready.json"), encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _install(target: str, builder, stamp: dict) -> None:
    """Geçici dizinde kur, hazırsa eskisinin yerine koy (aynı dosya sisteminde ad değişimi)."""
    parent = os.path.dirname(target)
    os.makedirs(parent, exist_ok=True)
    for stale in glob.glob(target + ".yeni-*") + glob.glob(target + ".eski-*"):
        shutil.rmtree(stale, ignore_errors=True)
    tmp = tempfile.mkdtemp(prefix=os.path.basename(target) + ".yeni-", dir=parent)
    try:
        builder(tmp)
        with open(os.path.join(tmp, "ready.json"), "w", encoding="utf-8") as f:
            json.dump(stamp, f)
        # Motor yetkisiz hesapla (ankamonav) çalışır: dosyalar herkesçe okunur, ikililer çalıştırılır.
        for root, _dirs, files in os.walk(tmp):
            os.chmod(root, 0o755)
            for name in files:
                p = os.path.join(root, name)
                if not os.path.islink(p):
                    os.chmod(p, (os.stat(p).st_mode & 0o755) | 0o644)
        old = None
        if os.path.exists(target):
            old = target + ".eski-" + os.path.basename(tmp).rsplit("-", 1)[-1]
            os.rename(target, old)
        os.rename(tmp, target)
        if old:
            shutil.rmtree(old, ignore_errors=True)
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise


def ensure(central_dir: str, device_dir: str) -> str:
    """Eksik ya da eski sürüm motoru hazırlar. Döner: "" ya da hata metni (Türkçe)."""
    errors = []
    machine = platform.machine()
    stamp = {"version": VERSION, "source": IMAGES.get(machine, ("", "", ""))[1]}
    if _ready(central_dir) != stamp:
        log.info("merkezi motor hazırlanıyor (ClamAV %s, %s)", VERSION, machine)
        try:
            _install(central_dir, lambda d: build_central(d, machine), stamp)
            log.info("merkezi motor hazır")
        except (ProvisionError, OSError, tarfile.TarError, ValueError) as e:
            log.warning("merkezi motor hazırlanamadı: %s", e)
            errors.append(f"merkezi motor hazırlanamadı: {e}")
    dstamp = {"version": VERSION, "source": DEB_SHA256}
    if _ready(device_dir) != dstamp:
        log.info("cihaz motor paketi hazırlanıyor (ClamAV %s)", VERSION)
        try:
            _install(device_dir, build_device, dstamp)
            log.info("cihaz motor paketi hazır")
        except (ProvisionError, OSError, tarfile.TarError, ValueError) as e:
            log.warning("cihaz motor paketi hazırlanamadı: %s", e)
            errors.append(f"cihaz paketi hazırlanamadı: {e}")
    return "; ".join(errors)[:400]

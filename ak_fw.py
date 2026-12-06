#!/usr/bin/env python3
"""Fetch Astell&Kern firmware from the official update server and turn it into the standard OTA zip.

The update server only serves the CURRENT build of each model:
    https://www.iriverplus.com/update/firmware/<model>/usr/firmware.inf  ->  url_name = .../update.hex
`update.hex` is the A/B OTA zip, encrypted in 16 KiB chunks with AES-128-ECB; the key is
"<PROJECT>KOR" padded with '_' to 16 bytes, PROJECT = ro.boot.project_name of the model. The last
partial chunk is stored in plain. The player itself "decrypts" by running AES *encryption*.

Commands:
  list [model ...]                     current build of each model on the server
  get <model ...> [--extract] [--out DIR]
                                       download update.hex (resumable, md5 checked), write the OTA zip
                                       <MODEL>_<build>.zip; --extract also dumps payload.bin partitions
  decrypt <update.hex> [out.zip] [--project NAME]
  ci --state versions.json             GitHub Actions: publish every new build to a release
"""
import argparse
import configparser
import datetime
import hashlib
import json
import os
import string
import subprocess
import sys
import urllib.error
import urllib.request
import zipfile

INF_URL = "https://www.iriverplus.com/update/firmware/%s/%s/firmware.inf"
UA = "Dalvik/2.1.0 (Linux; U; Android 10)"
CHUNK = 0x4000

# model on the server -> ro.boot.project_name used for the key (checked against the live packages)
MODELS = {
    "sp3000": "sp3000", "sp3000t": "sp3000r", "sp3000m": "sp3000m", "sp4000": "sp4000",
    "sp4000t": "sp4000t", "se300": "se300b", "kann_ultra": "kann_ultra",
    "pd5": "pd5", "pd10": "ps10", "pd20": "pd20", "ps10": "ps10",
}


# ---------------------------------------------------------------- server
def http_get(url, timeout=60, headers=None):
    req = urllib.request.Request(url, headers={"User-Agent": UA, **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def read_inf(model, lang="usr"):
    try:
        raw = http_get(INF_URL % (model.lower(), lang)).decode("utf-8-sig", "replace")
    except urllib.error.HTTPError:
        return None
    cp = configparser.ConfigParser(strict=False, interpolation=None)
    cp.read_string(raw)
    for sec in cp.sections():
        if sec.upper() != "INI_VERSION":
            info = dict(cp[sec])
            info["_raw"] = raw
            info["build"] = info.get("version", "?").split(".")[-1]
            return info
    return None


def download(url, dst, size=None, md5=None, quiet=False):
    """Resumable download through dst.part; checks size and md5 when known."""
    part = dst + ".part"
    have = os.path.getsize(part) if os.path.exists(part) else 0
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    if have:
        req.add_header("Range", f"bytes={have}-")
    with urllib.request.urlopen(req, timeout=120) as r:
        resumed = have and r.status == 206
        total = size or ((have if resumed else 0) + int(r.headers.get("Content-Length", 0)))
        done, last = (have if resumed else 0), -1
        with open(part, "ab" if resumed else "wb") as f:
            while True:
                buf = r.read(1 << 20)
                if not buf:
                    break
                f.write(buf)
                done += len(buf)
                pct = int(done * 100 / total) if total else 0
                if not quiet and pct != last and (sys.stdout.isatty() or pct % 10 == 0):
                    print(f"\r  {pct:3d}%  {done >> 20} / {total >> 20} MiB", end="" if sys.stdout.isatty() else "\n", flush=True)
                    last = pct
    if sys.stdout.isatty():
        print()
    if size and os.path.getsize(part) != size:
        raise RuntimeError(f"size {os.path.getsize(part)} != {size}; run again to resume")
    if md5 and file_hash(part, "md5") != md5.lower():
        os.remove(part)
        raise RuntimeError("md5 mismatch; partial file removed")
    os.replace(part, dst)


def file_hash(path, algo):
    h = hashlib.new(algo)
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


# ---------------------------------------------------------------- crypto
def make_key(project):
    return ("%sKOR" % project.upper()).ljust(16, "_").encode()[:16]


def _aes(key):
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    return Cipher(algorithms.AES(key), modes.ECB()).encryptor()


def find_project(head16, model=None):
    """Return the project name whose key turns the first block into a zip header."""
    cands = []
    if model:
        m = model.lower()
        cands += [MODELS.get(m, m), m, m.replace("_", "")] + [m + c for c in string.ascii_lowercase]
    cands += list(MODELS.values())
    for c in dict.fromkeys(cands):
        if _aes(make_key(c)).update(head16)[:4] == b"PK\x03\x04":
            return c
    return None


def decrypt(hex_path, zip_path, project=None, model=None):
    with open(hex_path, "rb") as f:
        head = f.read(16)
    if head[:4] == b"PK\x03\x04":
        raise RuntimeError("already a plain zip")
    project = project or find_project(head, model)
    if not project:
        raise RuntimeError("no known key fits; pass --project <ro.boot.project_name>")
    op, size, done = _aes(make_key(project)), os.path.getsize(hex_path), 0
    with open(hex_path, "rb") as fi, open(zip_path + ".part", "wb") as fo:
        for buf in iter(lambda: fi.read(CHUNK), b""):
            fo.write(op.update(buf) if done + len(buf) < size else buf)   # last chunk is plain
            done += len(buf)
    os.replace(zip_path + ".part", zip_path)
    return project, ota_metadata(zip_path)


def ota_metadata(zip_path):
    with zipfile.ZipFile(zip_path) as z:
        raw = z.read("META-INF/com/android/metadata").decode(errors="replace")
    return dict(l.split("=", 1) for l in raw.splitlines() if "=" in l)


# ---------------------------------------------------------------- OTA signature
CERT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "certs")


def _der_to_pem(der):
    import base64
    b = base64.b64encode(der).decode()
    return "-----BEGIN CERTIFICATE-----\n" + "\n".join(b[i:i + 64] for i in range(0, len(b), 64)) + "\n-----END CERTIFICATE-----\n"


def _cert_der(blob):
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import Encoding
    try:
        c = x509.load_pem_x509_certificate(blob)
    except ValueError:
        c = x509.load_der_x509_certificate(blob)
    return c.public_bytes(Encoding.DER)


def trusted_certs():
    out = {}
    if os.path.isdir(CERT_DIR):
        for f in sorted(os.listdir(CERT_DIR)):
            if f.endswith(".pem"):
                der = _cert_der(open(os.path.join(CERT_DIR, f), "rb").read())
                out[hashlib.sha256(der).hexdigest()] = der
    return out


def verify_ota(zip_path, trusted):
    """Check the whole-file signature of a signapk-signed OTA zip (the check recovery/update_engine
    do). Returns the sha256 of the signing certificate; raises if the signature is bad or the signer
    is not one of `trusted` (dict sha256 -> DER)."""
    import tempfile
    size = os.path.getsize(zip_path)
    with open(zip_path, "rb") as f:
        f.seek(size - 6)
        footer = f.read(6)
        if footer[2:4] != b"\xff\xff":
            raise RuntimeError("zip carries no whole-file signature")
        sig_start = footer[0] | footer[1] << 8
        comment_size = footer[4] | footer[5] << 8
        f.seek(size - sig_start)
        sig = f.read(sig_start - 6)
    signed_len = size - comment_size - 2
    with zipfile.ZipFile(zip_path) as z:
        ota_cert = _cert_der(z.read("META-INF/com/android/otacert"))
    with tempfile.TemporaryDirectory() as td:
        sp, cp, dp = (os.path.join(td, n) for n in ("sig.der", "certs.pem", "signed.bin"))
        open(sp, "wb").write(sig)
        open(cp, "w").write("".join(_der_to_pem(d) for d in (trusted or {"": ota_cert}).values()))
        with open(zip_path, "rb") as fi, open(dp, "wb") as fo:
            left = signed_len
            while left:
                b = fi.read(min(left, 1 << 22))
                fo.write(b)
                left -= len(b)
        r = subprocess.run(["openssl", "cms", "-verify", "-binary", "-inform", "DER", "-in", sp, "-content", dp,
                            "-certfile", cp, "-nointern", "-noverify", "-out", os.devnull],
                           capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError("OTA signature check failed: " + (r.stderr.strip().splitlines() or ["?"])[-1])
        r = subprocess.run(["openssl", "pkcs7", "-inform", "DER", "-in", sp, "-print_certs"], capture_output=True, text=True)
    signer = None
    for pem in r.stdout.split("-----END CERTIFICATE-----"):
        if "BEGIN CERTIFICATE" in pem:
            der = _cert_der((pem[pem.index("-----BEGIN"):] + "-----END CERTIFICATE-----\n").encode())
            signer = hashlib.sha256(der).hexdigest()
    if signer is None:
        signer = hashlib.sha256(ota_cert).hexdigest()
    return signer


def trust_new_cert(zip_path):
    """Pin the otacert of a package that came from the official server."""
    with zipfile.ZipFile(zip_path) as z:
        der = _cert_der(z.read("META-INF/com/android/otacert"))
    h = hashlib.sha256(der).hexdigest()
    os.makedirs(CERT_DIR, exist_ok=True)
    p = os.path.join(CERT_DIR, h[:16] + ".pem")
    if not os.path.exists(p):
        open(p, "w", newline="\n").write(_der_to_pem(der))
        print(f"  pinned new signing certificate {h[:16]}")
    return {h: der}


def extract(zip_path, out_dir):
    """payload.bin -> img/*.img (needs payload-dumper / payload_dumper on PATH or $PAYLOAD_DUMPER)."""
    with zipfile.ZipFile(zip_path) as z:
        z.extract("payload.bin", out_dir)
    tool = os.environ.get("PAYLOAD_DUMPER", "payload-dumper")
    img = os.path.join(out_dir, "img")
    os.makedirs(img, exist_ok=True)
    subprocess.run([tool, "-o", img, os.path.join(out_dir, "payload.bin")], check=True)
    os.remove(os.path.join(out_dir, "payload.bin"))
    print("  images:", ", ".join(sorted(os.listdir(img))))


# ---------------------------------------------------------------- release notes
def notes_section(text, version=None):
    """Section [version] of a history_*.txt (first section when version is None)."""
    out, inside = [], False
    for line in text.lstrip("﻿").splitlines():
        if line.startswith("["):
            if inside:
                break
            inside = version is None or line.strip() == f"[{version}]"
            continue
        if inside and line.strip():
            out.append(line.rstrip())
    return "\n".join(out)


def fetch_notes(info, version=None):
    notes = {}
    for lang in ("en", "cn", "ja"):
        url = info.get(f"history_{lang}")
        if url:
            try:
                notes[lang] = notes_section(http_get(url).decode("utf-8-sig", "replace"), version)
            except urllib.error.URLError:
                pass
    return notes


def pretty_build(b):
    return f"{b[0]}.{b[1:3]}" if len(b) == 4 and b.isdigit() else b


def asset_name(model, build, archive=None):
    return f"{model.upper()}_{pretty_build(build)}_{build}.zip"


def label(model, build, archive=None):
    """Official version (1533 -> 1.53) for the tag. The 4th digit of A&K's build number is a rebuild
    counter; it is added to the tag only when two builds of the same version get archived."""
    v = pretty_build(build)
    others = [b for b in (archive or {}) if b != build and pretty_build(b) == v]
    return f"{v}-{build}" if others else v


# ---------------------------------------------------------------- state
def load_state(path):
    st = json.load(open(path, encoding="utf-8")) if os.path.exists(path) else {}
    st.setdefault("models", {})       # newest build seen on the server
    st.setdefault("archive", {})      # every published build: archive[model][build]
    for m, row in st["models"].items():          # older state files had no archive
        st["archive"].setdefault(m, {}).setdefault(row["build"], row)
    return st


def save_state(st, path):
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(st, f, indent=2, ensure_ascii=False, sort_keys=True)
        f.write("\n")
    write_readme_table(st)


# ---------------------------------------------------------------- commands
def cmd_list(models, lang):
    for m in models or MODELS:
        info = read_inf(m, lang)
        tag = "" if m in MODELS else "  (not archived)"
        if not info:
            print(f"{m:12s} -")
        else:
            print(f"{m:12s} {info.get('version', '?'):24s} {int(info.get('firmware_size', 0)) >> 20:5d} MiB{tag}")


def cmd_get(models, lang, out, do_extract):
    for m in models:
        info = read_inf(m, lang)
        if not info:
            print(f"{m}: not on the server")
            continue
        d = os.path.join(out, f"{m.lower()}_{info['build']}")
        os.makedirs(d, exist_ok=True)
        print(f"{m}: {info['version']} -> {d}")
        with open(os.path.join(d, "firmware.inf"), "w", encoding="utf-8", newline="") as f:
            f.write(info["_raw"])
        hexp, zipp = os.path.join(d, "update.hex"), os.path.join(d, asset_name(m, info["build"]))
        if not os.path.exists(zipp):
            if not os.path.exists(hexp):
                download(info["url_name"], hexp, int(info.get("firmware_size") or 0) or None, info.get("md5_checksum") or None)
            project, meta = decrypt(hexp, zipp, model=m)
            print(f"  key {project!r}: {meta.get('post-build')}")
            os.remove(hexp)
        if do_extract:
            extract(zipp, d)


def gh(*args, capture=False):
    return subprocess.run(["gh", *args], check=not capture, text=True, encoding="utf-8", capture_output=capture)


def today_utc():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d")


def cmd_ci(state_path, models, workdir):
    st = load_state(state_path)
    today = today_utc()
    rows = []
    os.makedirs(workdir, exist_ok=True)
    for m in models or list(MODELS):
        info = read_inf(m)
        if not info:
            print(f"::warning::{m}: not on the server")
            continue
        if info["build"] in st["archive"].get(m, {}):
            print(f"{m}: {info['version']} already published")
            st["models"].setdefault(m, st["archive"][m][info["build"]])
            continue
        print(f"::group::{m}: {info['version']}")
        arch = st["archive"].get(m, {})
        hexp, zipp = os.path.join(workdir, "update.hex"), os.path.join(workdir, asset_name(m, info["build"], arch))
        try:
            download(info["url_name"], hexp, int(info.get("firmware_size") or 0) or None,
                     info.get("md5_checksum") or None)
            project, meta = decrypt(hexp, zipp, model=m)
            os.remove(hexp)
            trusted = trusted_certs()
            try:
                cert = verify_ota(zipp, trusted)
            except RuntimeError:                       # first package of a new signer, straight from A&K
                cert = verify_ota(zipp, trust_new_cert(zipp))
            sha = file_hash(zipp, "sha256")
            size = os.path.getsize(zipp)
            tag = ensure_release(m, info["build"], arch)
            gh("release", "upload", tag, zipp, "--clobber")
        except Exception as e:                       # keep going with the other models
            print(f"::error::{m}: {e}")
            print("::endgroup::")
            continue
        finally:
            for p in (hexp, hexp + ".part", zipp):
                if os.path.exists(p):
                    os.remove(p)
        row = {"model": m, "version": info["version"], "build": info["build"], "asset": os.path.basename(zipp),
               "size": size, "sha256": sha, "project": project, "cert": cert[:16], "source": "server",
               "post_build": meta.get("post-build", ""), "release": tag}
        st["models"][m] = row
        st["archive"].setdefault(m, {})[info["build"]] = row
        rows.append(row)
        gh("release", "edit", tag, "--notes", release_body(dict(row, notes=fetch_notes(info))))
        print("::endgroup::")
    # keep the repository active (scheduled workflows of public repos stop after 60 idle days)
    last = st.get("last_check", "19700101")
    if rows or (datetime.datetime.strptime(today, "%Y%m%d") - datetime.datetime.strptime(last, "%Y%m%d")).days >= 30:
        st["last_check"] = today
    save_state(st, state_path)


def cmd_publish(model, files, state_path, project, dry_run):
    """Publish older packages (update.hex or decrypted OTA zip) that are no longer on the server."""
    model = model.lower()
    st = load_state(state_path)
    trusted = trusted_certs()
    if not trusted:
        raise SystemExit("no pinned certificate in certs/; run ci once first")
    info = read_inf(model) or {}
    histories = {}
    for lang in ("en", "cn", "ja"):
        if info.get(f"history_{lang}"):
            histories[lang] = http_get(info[f"history_{lang}"]).decode("utf-8-sig", "replace")
    work = os.path.join(os.path.dirname(os.path.abspath(state_path)), "work")
    os.makedirs(work, exist_ok=True)
    ready = []
    for src in files:
        with open(src, "rb") as f:
            is_zip = f.read(4) == b"PK\x03\x04"
        if is_zip:
            zipp, used = src, None
            meta = ota_metadata(src)
        else:
            zipp = os.path.join(work, os.path.basename(src) + ".zip")
            used, meta = decrypt(src, zipp, project=project, model=model)
        build = meta.get("post-build-incremental") or meta.get("post-build", "").split("/")[-1].split(":")[0]
        ver = pretty_build(build)
        print(f"{src}: build {build} ({meta.get('post-build')})")
        if build in st["archive"].get(model, {}):
            print(f"  {model} {build} already published in {st['archive'][model][build]['release']}, skipped")
            continue
        cert = verify_ota(zipp, trusted)           # raises unless signed by a pinned A&K certificate
        print(f"  signature OK, signer {cert[:16]}")
        if histories.get("en") and f"[{ver}]" not in histories["en"]:
            print(f"  warning: [{ver}] is not in the {model} release history - is the model right?")
        notes = {k: notes_section(v, ver) for k, v in histories.items()}
        name = asset_name(model, build, st["archive"].get(model))
        ready.append((zipp, name, {"model": model, "version": f"{model.upper()}.USR.{build}", "build": build,
                                   "asset": name, "size": os.path.getsize(zipp), "sha256": file_hash(zipp, "sha256"),
                                   "project": used or "", "cert": cert[:16], "source": "manual",
                                   "post_build": meta.get("post-build", ""), "notes": notes}))
    if not ready or dry_run:
        print("nothing to publish" if not ready else "dry run, nothing uploaded")
        return
    for zipp, name, row in ready:
        tag = ensure_release(model, row["build"], st["archive"].get(model), latest=False)
        up = os.path.join(work, name)
        if os.path.abspath(zipp) != os.path.abspath(up):
            import shutil
            shutil.copyfile(zipp, up)
        gh("release", "upload", tag, up, "--clobber")
        os.remove(up)
        row["release"] = tag
        st["archive"].setdefault(model, {})[row["build"]] = {k: v for k, v in row.items() if k != "notes"}
        gh("release", "edit", tag, "--notes", release_body(row, manual=True))
        print(f"published {tag}")
    save_state(st, state_path)
    print("commit versions.json + README.md")


def release_tag(model, build, archive=None):
    return f"{model.lower()}-{label(model, build, archive)}"


def release_title(model, build, archive=None):
    return f"{model.upper().replace('_', ' ')} {pretty_build(build)} ({build})"


def ensure_release(model, build, archive=None, latest=True):
    """One release per model and version: tag sp3000-1.53, title "SP3000 1.53 (1533)"."""
    tag = release_tag(model, build, archive)
    if gh("release", "view", tag, capture=True).returncode != 0:
        gh("release", "create", tag, "--title", release_title(model, build, archive), "--notes", "uploading ...",
           f"--latest={'true' if latest else 'false'}")
    return tag


def release_body(r, manual=False):
    out = [f"`{r['asset']}`", "", f"- build number: `{r['build']}` (`{r['post_build']}`)", f"- SHA-256: `{r['sha256']}`",
           f"- signing certificate: `{r['cert']}`", ""]
    for lang, title in (("en", "Release notes"), ("cn", "更新说明"), ("ja", "更新内容")):
        if r["notes"].get(lang):
            out += [f"**{title}**", r["notes"][lang], ""]
    if manual:
        out.append("Older builds that are no longer on the update server, added by hand. Every zip passed the "
                   "OTA whole-file signature check against the signing certificate of the official packages.")
    else:
        out.append("Decrypted from the official `update.hex`; the zip is the unmodified A/B OTA package "
                   "(signature intact).")
    out.append("Unofficial archive, not affiliated with Astell&Kern / Dreamus.")
    return "\n".join(out)


def write_readme_table(st, path=None):
    path = path or os.path.join(os.path.dirname(os.path.abspath(__file__)), "README.md")
    if not os.path.exists(path):
        return
    rows = ["| Model | Latest | Archived builds |", "|---|---|---|"]
    for m in MODELS:
        arch = st["archive"].get(m, {})
        latest = st["models"].get(m)
        cells = ", ".join(f"[{pretty_build(b)}](../../releases/tag/{arch[b]['release']})" for b in sorted(arch, reverse=True))
        rows.append(f"| {m.upper().replace('_', ' ')} | {pretty_build(latest['build']) if latest else '-'} | {cells or '-'} |")
    text = open(path, encoding="utf-8").read()
    a, b = "<!-- table:start -->", "<!-- table:end -->"
    if a in text and b in text:
        text = text.split(a)[0] + a + "\n" + "\n".join(rows) + "\n" + b + text.split(b, 1)[1]
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("list"); p.add_argument("models", nargs="*"); p.add_argument("--lang", default="usr")
    p = sub.add_parser("get"); p.add_argument("models", nargs="+"); p.add_argument("--lang", default="usr")
    p.add_argument("--out", default="."); p.add_argument("--extract", action="store_true")
    p = sub.add_parser("decrypt"); p.add_argument("hex"); p.add_argument("zip", nargs="?"); p.add_argument("--project")
    p = sub.add_parser("verify"); p.add_argument("zips", nargs="+")
    p = sub.add_parser("publish"); p.add_argument("model"); p.add_argument("files", nargs="+")
    p.add_argument("--state", default="versions.json"); p.add_argument("--project"); p.add_argument("--dry-run", action="store_true")
    p = sub.add_parser("ci"); p.add_argument("--state", default="versions.json"); p.add_argument("--workdir", default="work")
    p.add_argument("models", nargs="*")
    o = ap.parse_args()
    if o.cmd == "list":
        cmd_list(o.models, o.lang)
    elif o.cmd == "get":
        cmd_get(o.models, o.lang, o.out, o.extract)
    elif o.cmd == "decrypt":
        project, meta = decrypt(o.hex, o.zip or os.path.splitext(o.hex)[0] + ".zip", o.project)
        print(f"key {project!r}: {meta.get('post-build')}")
    elif o.cmd == "verify":
        for z in o.zips:
            try:
                print(z, "OK, signer", verify_ota(z, trusted_certs())[:16])
            except RuntimeError as e:
                print(z, "FAIL:", e)
    elif o.cmd == "publish":
        cmd_publish(o.model, o.files, o.state, o.project, o.dry_run)
    else:
        cmd_ci(o.state, o.models, o.workdir)


if __name__ == "__main__":
    main()

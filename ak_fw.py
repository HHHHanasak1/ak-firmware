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


def latest_notes(text):
    """First [x.yz] section of a history_*.txt."""
    out, started = [], False
    for line in text.lstrip("﻿").splitlines():
        if line.startswith("["):
            if started:
                break
            started = True
            continue
        if started and line.strip():
            out.append(line.rstrip())
    return "\n".join(out)


def fetch_notes(info):
    notes = {}
    for lang in ("en", "cn", "ja"):
        url = info.get(f"history_{lang}")
        if url:
            try:
                notes[lang] = latest_notes(http_get(url).decode("utf-8-sig", "replace"))
            except urllib.error.URLError:
                pass
    return notes


def pretty_version(info):
    b = info["build"]
    return f"{b[0]}.{b[1:3]}" if len(b) == 4 and b.isdigit() else b


def asset_name(model, info):
    return f"{model.upper()}_{pretty_version(info)}_{info['build']}.zip"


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
        hexp, zipp = os.path.join(d, "update.hex"), os.path.join(d, asset_name(m, info))
        if not os.path.exists(zipp):
            if not os.path.exists(hexp):
                download(info["url_name"], hexp, int(info.get("firmware_size") or 0) or None, info.get("md5_checksum") or None)
            project, meta = decrypt(hexp, zipp, model=m)
            print(f"  key {project!r}: {meta.get('post-build')}")
            os.remove(hexp)
        if do_extract:
            extract(zipp, d)


def gh(*args, capture=False):
    r = subprocess.run(["gh", *args], check=not capture, text=True, capture_output=capture)
    return r


def cmd_ci(state_path, models, workdir):
    state = json.load(open(state_path)) if os.path.exists(state_path) else {"models": {}}
    today = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d")
    tag, release_rows, changed = None, [], False
    os.makedirs(workdir, exist_ok=True)
    for m in models or list(MODELS):
        info = read_inf(m)
        if not info:
            print(f"::warning::{m}: not on the server")
            continue
        known = state["models"].get(m, {})
        if known.get("build") == info["build"]:
            print(f"{m}: {info['version']} already published")
            continue
        print(f"::group::{m}: {info['version']}")
        hexp, zipp = os.path.join(workdir, "update.hex"), os.path.join(workdir, asset_name(m, info))
        try:
            download(info["url_name"], hexp, int(info.get("firmware_size") or 0) or None,
                     info.get("md5_checksum") or None)
            project, meta = decrypt(hexp, zipp, model=m)
            os.remove(hexp)
            sha = file_hash(zipp, "sha256")
            if tag is None:
                tag = new_release(today)
            gh("release", "upload", tag, zipp, "--clobber")
        except Exception as e:                                   # keep going with the other models
            print(f"::error::{m}: {e}")
            print("::endgroup::")
            continue
        finally:
            for p in (hexp, hexp + ".part", zipp):
                if os.path.exists(p):
                    os.remove(p)
        notes = fetch_notes(info)
        row = {"model": m, "version": info["version"], "build": info["build"], "asset": os.path.basename(zipp),
               "size": int(info.get("firmware_size") or 0), "sha256": sha, "project": project,
               "post_build": meta.get("post-build", ""), "release": tag, "notes": notes}
        state["models"][m] = {k: v for k, v in row.items() if k != "notes"}
        release_rows.append(row)
        changed = True
        print("::endgroup::")
    if release_rows:
        gh("release", "edit", tag, "--notes", release_body(release_rows))
    # keep the repository active (scheduled workflows of public repos stop after 60 idle days)
    last = state.get("last_check", "19700101")
    if changed or (datetime.datetime.strptime(today, "%Y%m%d") - datetime.datetime.strptime(last, "%Y%m%d")).days >= 30:
        state["last_check"] = today
    with open(state_path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(state, f, indent=2, ensure_ascii=False, sort_keys=True)
        f.write("\n")
    write_readme_table(state)


def new_release(today):
    tag, n = today, 1
    while gh("release", "view", tag, capture=True).returncode == 0:
        n += 1
        tag = f"{today}-{n}"
    gh("release", "create", tag, "--title", tag, "--notes", "uploading ...")
    return tag


def release_body(rows):
    out = ["| Model | Version | File | SHA-256 |", "|---|---|---|---|"]
    for r in rows:
        out.append(f"| {r['model'].upper()} | {r['version']} | `{r['asset']}` | `{r['sha256']}` |")
    out.append("")
    for r in rows:
        out.append(f"### {r['model'].upper()} {r['version']}")
        out.append(f"`{r['post_build']}`")
        for lang, title in (("en", "Release notes"), ("cn", "更新说明"), ("ja", "更新内容")):
            if r["notes"].get(lang):
                out += ["", f"**{title}**", r["notes"][lang]]
        out.append("")
    out.append("Decrypted from the official `update.hex`; the zip is the unmodified A/B OTA package "
               "(signature intact). Unofficial archive, not affiliated with Astell&Kern / Dreamus.")
    return "\n".join(out)


def write_readme_table(state, path="README.md"):
    if not os.path.exists(path):
        return
    rows = ["| Model | Latest archived | Release |", "|---|---|---|"]
    for m in MODELS:
        s = state["models"].get(m)
        rows.append(f"| {m.upper()} | {s['version'] if s else '-'} | {('[' + s['release'] + '](../../releases/tag/' + s['release'] + ')') if s else '-'} |")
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
    else:
        cmd_ci(o.state, o.models, o.workdir)


if __name__ == "__main__":
    main()

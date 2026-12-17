#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Step 6 [Optional]: Batch download all remote offline level assets and push single-copy tar to device."""

import argparse
import concurrent.futures
import os
import tarfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

from .common import DEFAULT_PACKAGE, adb_cmd, find_adb, resolve_path, run_cmd


def _download_one(rel: str, url: str, out_dir: Path, retries: int = 3) -> tuple[str, int, str]:
    dst = out_dir / rel.replace("/", os.sep)
    if dst.is_file() and dst.stat().st_size > 0:
        return ("skip", dst.stat().st_size, rel)

    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.with_suffix(dst.suffix + ".part")
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "UnityPlayer/2021.3.45f2c1"})
            with urllib.request.urlopen(req, timeout=25) as resp:
                data = resp.read()
            tmp.write_bytes(data)
            os.replace(tmp, dst)
            return ("ok", len(data), rel)
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return ("404", 0, rel)
            time.sleep(0.3 * (attempt + 1))
        except Exception:
            time.sleep(0.3 * (attempt + 1))
    tmp.unlink(missing_ok=True)
    return ("err", 0, rel)


def run_step6(
    manifest_path: Path,
    out_dir: Path,
    workers: int = 24,
    push: bool = False,
    pkg: str = DEFAULT_PACKAGE,
    adb_exe: str | None = None,
    device: str | None = None,
) -> None:
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Offline manifest not found: {manifest_path}")

    items = []
    for line in manifest_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and "\t" in line:
            rel, url = line.split("\t", 1)
            items.append((rel, url))

    total = len(items)
    print(f"[step6:download] Downloading {total} level assets ({workers} threads) -> {out_dir}")
    ok_cnt = skip_cnt = err_cnt = notfound_cnt = total_bytes = 0
    lock = threading.Lock()
    t0 = time.time()

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        futs = [ex.submit(_download_one, rel, url, out_dir) for rel, url in items]
        for idx, fut in enumerate(concurrent.futures.as_completed(futs), 1):
            status, sz, _ = fut.result()
            with lock:
                if status == "ok":
                    ok_cnt += 1; total_bytes += sz
                elif status == "skip":
                    skip_cnt += 1; total_bytes += sz
                elif status == "404":
                    notfound_cnt += 1
                else:
                    err_cnt += 1
                if idx % 500 == 0 or idx == total:
                    print(
                        f"  [{idx}/{total}] ok={ok_cnt} skip={skip_cnt} 404={notfound_cnt} err={err_cnt} "
                        f"({total_bytes / 1048576:.1f} MB in {time.time() - t0:.1f}s)",
                        flush=True,
                    )

    if push:
        repo_dir = out_dir / "Repositorys"
        if not repo_dir.is_dir():
            raise FileNotFoundError(f"Repositorys directory not found under {out_dir}")
        tar_path = out_dir / "_offline_levels.tar"
        print(f"[step6:push] Packing {repo_dir} -> {tar_path}")
        with tarfile.open(tar_path, "w") as tf:
            tf.add(repo_dir, arcname="Repositorys")
        adb = find_adb(adb_exe)
        base_cmd = adb_cmd(adb, device)
        remote_tar = "/data/local/tmp/_offline_levels.tar"
        target_dir = f"/storage/emulated/0/Android/data/{pkg}/files"
        run_cmd(base_cmd + ["push", str(tar_path), remote_tar])
        run_cmd(base_cmd + ["shell", f"su -c 'mkdir -p {target_dir} && tar -xf {remote_tar} -C {target_dir} && rm -f {remote_tar}'"])
        tar_path.unlink(missing_ok=True)
        print("[step6:push] Extracted single-copy offline assets on device (GodmodeOverlay auto-marks them ready on next launch)")


def main() -> None:
    p = argparse.ArgumentParser(description="Step 6: Batch download offline level assets and optionally push to device")
    p.add_argument("--manifest", default="workspace/offline_levels/manifest.tsv")
    p.add_argument("--out-dir", default="workspace/offline_levels")
    p.add_argument("--workers", type=int, default=24)
    p.add_argument("--push", action="store_true")
    p.add_argument("--package", default=DEFAULT_PACKAGE)
    p.add_argument("--adb")
    p.add_argument("--device")
    args = p.parse_args()

    run_step6(
        manifest_path=resolve_path(args.manifest),
        out_dir=resolve_path(args.out_dir),
        workers=args.workers,
        push=args.push,
        pkg=args.package,
        adb_exe=args.adb,
        device=args.device,
    )


if __name__ == "__main__":
    main()

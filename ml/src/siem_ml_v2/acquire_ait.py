"""Acquire only the explicitly requested pinned AIT inputs without overwriting files."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import urllib.request
import zipfile

ZENODO = "https://zenodo.org/records/8263181/files/"
ANNOTATIONS = "https://raw.githubusercontent.com/ait-aecid/alert-data-set/ce927ddaeaa674f6909e1de676fa7dc293e393bd/alerts_csv/alerts_csv.zip"


def digest(path, algorithm="sha256"):
    state = hashlib.new(algorithm)
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024**2), b""):
            state.update(chunk)
    return state.hexdigest()


def download(url, path, expected=None, algorithm="sha256"):
    if path.exists():
        if expected and digest(path, algorithm) != expected:
            raise ValueError("existing file checksum mismatch: " + str(path))
        return
    partial = path.with_name(path.name + ".partial")
    print("Downloading " + url, flush=True)
    with urllib.request.urlopen(url, timeout=120) as source, partial.open("xb") as target:
        shutil.copyfileobj(source, target, length=1024**2)
    if expected and digest(partial, algorithm) != expected:
        raise ValueError("download checksum mismatch: " + str(partial))
    if path.exists():
        raise FileExistsError(path)
    partial.rename(path)
    print(f"Downloaded {path.name}: {path.stat().st_size} bytes", flush=True)


def acquire(root, registry):
    root = Path(root)
    spec = json.loads(Path(registry).read_text(encoding="utf-8"))["ait_ads_v1"]
    root.mkdir(parents=True, exist_ok=True)
    archives = root / ".downloads"
    archives.mkdir(exist_ok=True)
    download(ZENODO + "ait_ads.zip?download=1", archives / "ait_ads.zip", "43db6b1f0996e0024befd617706c50e9", "md5")
    download(ZENODO + "labels.csv?download=1", root / "labels.csv", spec["files"]["labels.csv"]["sha256"])
    download(ANNOTATIONS, archives / "alerts_csv.zip", spec["annotations"]["reference_archive_sha256"])
    expected = {name: info["sha256"] for name, info in spec["files"].items() if name != "labels.csv"}
    expected.update({info["path"]: info["sha256"] for info in spec["annotations"]["files"].values()})
    found = set()
    for archive in (archives / "ait_ads.zip", archives / "alerts_csv.zip"):
        with zipfile.ZipFile(archive) as source:
            for member in source.infolist():
                if member.is_dir():
                    continue
                # Known target names only; never trust an archive path for extraction.
                candidates = [name for name in expected if Path(name).name == Path(member.filename).name]
                if len(candidates) != 1:
                    raise ValueError("unexpected archive member: " + member.filename)
                name = candidates[0]
                if name in found:
                    raise ValueError("duplicate archive member: " + name)
                found.add(name)
                target = root / name
                target.parent.mkdir(exist_ok=True)
                if target.exists():
                    if digest(target) != expected[name]:
                        raise ValueError("existing dataset member mismatch: " + name)
                    continue
                with source.open(member) as data, target.open("xb") as out:
                    shutil.copyfileobj(data, out, length=1024**2)
                if digest(target) != expected[name]:
                    raise ValueError("extracted member checksum mismatch: " + name)
                print("Verified " + name, flush=True)
    if found != set(expected):
        raise ValueError("archive inventory mismatch")
    print("Verified all 25 pinned dataset files; original bytes preserved.", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default="datasets/public/AIT-ADS")
    parser.add_argument("--registry", default="ml/configs/datasets.json")
    args = parser.parse_args()
    acquire(args.root, args.registry)

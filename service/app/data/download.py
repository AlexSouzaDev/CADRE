"""
Dataset download helper.

Usage:
    python -m app.data.download --dataset all
    python -m app.data.download --dataset cicids2017
    python -m app.data.download --dataset unsw_nb15

Datasets are downloaded to service/data/<name>/ (gitignored).
Do NOT commit the data files.
"""
from __future__ import annotations

import hashlib
import sys
from pathlib import Path

import typer

DATA_DIR = Path(__file__).parent.parent.parent / "data"

# ── Dataset registry ─────────────────────────────────────────────────────────
# Each entry documents the download source and license.
# SHA256 checksums are for the primary CSV/archive — fill in after first download.
DATASETS: dict[str, dict] = {
    "cicids2017": {
        "description": "CIC-IDS2017 — labeled network flow CSV (CICFlowMeter)",
        "url": "https://www.unb.ca/cic/datasets/ids-2017.html",
        "direct_url": None,  # manual download required (UNB form)
        "instructions": (
            "1. Visit https://www.unb.ca/cic/datasets/ids-2017.html\n"
            "2. Register and download 'GeneratedLabelledFlows.zip' (~3 GB)\n"
            "3. Extract to service/data/cicids2017/\n"
            "   Expected files: Monday-WorkingHours.pcap_ISCX.csv, "
            "Tuesday-WorkingHours.pcap_ISCX.csv, ...\n"
            "4. Run: python -m app.data.download --verify cicids2017"
        ),
        "license": "Academic research. Cite: Sharafaldin, Lashkari & Ghorbani (2018), ICISSP.",
        "expected_files": [
            "Monday-WorkingHours.pcap_ISCX.csv",
            "Tuesday-WorkingHours.pcap_ISCX.csv",
            "Wednesday-workingHours.pcap_ISCX.csv",
            "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
            "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv",
            "Friday-WorkingHours-Morning.pcap_ISCX.csv",
            "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
            "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
        ],
        "sha256": {},  # populate after download: filename → sha256
    },
    "cicids2018": {
        "description": "CSE-CIC-IDS2018 — labeled flow CSV",
        "url": "https://www.unb.ca/cic/datasets/ids-2018.html",
        "direct_url": None,
        "instructions": (
            "1. Visit https://www.unb.ca/cic/datasets/ids-2018.html\n"
            "2. Download CSVs to service/data/cicids2018/"
        ),
        "license": "Academic research. Cite: Sharafaldin et al. (2018).",
        "expected_files": [],
        "sha256": {},
    },
    "unsw_nb15": {
        "description": "UNSW-NB15 — 49-feature network packet records",
        "url": "https://research.unsw.edu.au/projects/unsw-nb15-dataset",
        "direct_url": None,
        "instructions": (
            "1. Visit https://research.unsw.edu.au/projects/unsw-nb15-dataset\n"
            "2. Download UNSW-NB15_1.csv … UNSW-NB15_4.csv + UNSW_NB15_GT.csv\n"
            "3. Place in service/data/unsw_nb15/"
        ),
        "license": "Academic research. Cite: Moustafa & Slay (2015), MilCIS.",
        "expected_files": [
            "UNSW-NB15_1.csv",
            "UNSW-NB15_2.csv",
            "UNSW-NB15_3.csv",
            "UNSW-NB15_4.csv",
            "UNSW_NB15_GT.csv",
        ],
        "sha256": {},
    },
    "hdfs": {
        "description": "HDFS log sequences (optional host-log supplement)",
        "url": "https://github.com/logpai/loghub",
        "direct_url": "https://raw.githubusercontent.com/logpai/loghub/master/HDFS/HDFS_1/HDFS.log",
        "instructions": (
            "Run: python -m app.data.download --fetch hdfs\n"
            "Or download HDFS.log + anomaly_label.csv from the loghub repo."
        ),
        "license": "Apache 2.0. He et al. (2020), loghub.",
        "expected_files": ["HDFS.log", "anomaly_label.csv"],
        "sha256": {},
    },
}


app_cli = typer.Typer(help="Dataset download helper for Multi-Agent SIEM.")


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


@app_cli.command()
def info(dataset: str = typer.Argument("all")) -> None:
    """Show download instructions and license for a dataset."""
    targets = list(DATASETS.keys()) if dataset == "all" else [dataset]
    for name in targets:
        if name not in DATASETS:
            typer.echo(f"Unknown dataset: {name}. Options: {list(DATASETS)}")
            raise typer.Exit(1)
        d = DATASETS[name]
        typer.echo(f"\n{'='*60}")
        typer.echo(f"  {name.upper()} — {d['description']}")
        typer.echo(f"  License : {d['license']}")
        typer.echo(f"  URL     : {d['url']}")
        typer.echo(f"\n  Instructions:\n")
        for line in d["instructions"].split("\n"):
            typer.echo(f"    {line}")


@app_cli.command()
def verify(dataset: str = typer.Argument("all")) -> None:
    """Check that expected dataset files exist under service/data/."""
    targets = list(DATASETS.keys()) if dataset == "all" else [dataset]
    ok = True
    for name in targets:
        if name not in DATASETS:
            typer.echo(f"Unknown dataset: {name}")
            raise typer.Exit(1)
        d = DATASETS[name]
        dataset_dir = DATA_DIR / name
        typer.echo(f"\n[{name}] checking {dataset_dir}")
        for fname in d["expected_files"]:
            path = dataset_dir / fname
            if path.exists():
                sha = _sha256(path)
                expected = d["sha256"].get(fname, "")
                match = "OK" if (not expected or sha == expected) else "CHECKSUM MISMATCH"
                typer.echo(f"  ✓ {fname}  sha256:{sha[:12]}  {match}")
            else:
                typer.echo(f"  ✗ MISSING: {fname}")
                ok = False
    if not ok:
        typer.echo("\nSome files are missing. Run: python -m app.data.download info <name>")
        raise typer.Exit(1)
    typer.echo("\nAll expected files present.")


if __name__ == "__main__":
    app_cli()

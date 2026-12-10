from __future__ import annotations

import io
import json
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from kevtier import fetch
from kevtier.__main__ import main
from kevtier.errors import InputError

DATA = Path(__file__).parent / "data"
KEV_NEW = str(DATA / "kev-2026.12.10.json")
KEV_OLD = str(DATA / "kev-2026.12.09.json")
VR = str(DATA / "vulnrichment")
INV_NEW = str(DATA / "inventory-2026-12-10.csv")
INV_OLD = str(DATA / "inventory-2026-12-09.csv")


def _assess(*extra: str) -> list[str]:
    return ["assess", "--kev", KEV_NEW, "--vulnrichment", VR, "--inventory", INV_NEW, *extra]


def test_assess_markdown_exit_2_when_overdue(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(_assess("--as-of", "2026-12-10")) == 2
    out = capsys.readouterr().out
    assert out.startswith("# BOD 26-04 work queue")
    assert "| overdue | 2026-12-03 | -7 | 3 days & forensic triage | 9 | build-ci-01 |" in out


def test_assess_exit_0_when_nothing_overdue(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    inv = tmp_path / "one.csv"
    inv.write_text(
        "asset_id,cve,first_detected,publicly_exposed\nedge-apm-01,CVE-2026-145717,2026-12-09,yes\n",
        encoding="utf-8",
    )
    argv = ["assess", "--kev", KEV_NEW, "--inventory", str(inv), "--as-of", "2026-12-10"]
    assert main([*argv, "-f", "csv"]) == 0
    assert "kev_without_vulnrichment" in capsys.readouterr().out


def test_assess_json_to_file(tmp_path: Path) -> None:
    out = tmp_path / "q.json"
    assert main(_assess("--as-of", "2026-12-10", "-f", "json", "-o", str(out), "--unknown", "cisa")) == 2
    doc = json.loads(out.read_text(encoding="utf-8"))
    assert doc["unknown_policy"] == "cisa" and doc["kev_catalog_version"] == "2026.12.10"
    dev = next(f for f in doc["findings"] if f["asset_id"] == "dev-vm-44")
    assert dev["tier"] == "Fix on system upgrade" and dev["decisions"]["publicly_exposed"]["unknown"] is True


def test_assess_clock_latest(capsys: pytest.CaptureFixture[str]) -> None:
    main(_assess("--as-of", "2026-12-10", "-f", "csv", "--clock", "latest"))
    line = next(x for x in capsys.readouterr().out.splitlines() if ",build-ci-01," in x)
    assert line.startswith("open,2026-12-13,3,3 days & forensic triage,")


def test_assess_rejected_rows_exit_4(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    inv = tmp_path / "bad.csv"
    inv.write_text("asset_id,cve,first_detected\na,CVE-2026-0342,2026-13-01\n", encoding="utf-8")
    assert main(["assess", "--kev", KEV_NEW, "--inventory", str(inv), "--as-of", "2026-12-10"]) == 4
    assert "rejected bad.csv:2" in capsys.readouterr().err


def test_assess_hard_errors_exit_1(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["assess", "--kev", str(tmp_path / "none.json"), "--inventory", INV_NEW]) == 1
    assert "cannot read KEV catalog" in capsys.readouterr().err
    with pytest.raises(SystemExit):
        main(_assess("--as-of", "tomorrow"))


def test_diff_cli(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    argv = ["diff", "--old-kev", KEV_OLD, "--new-kev", KEV_NEW, "--vulnrichment", VR, "--as-of", "2026-12-10"]
    assert main([*argv, "--old-inventory", INV_OLD, "--new-inventory", INV_NEW]) == 2
    assert "Deadline moved in (2)" in capsys.readouterr().out
    assert main([*argv, "--inventory", INV_NEW, "-f", "json"]) == 2
    doc = json.loads(capsys.readouterr().out)
    kinds = {c["change"] for c in doc["changes"]}
    assert kinds == {"shortened", "unchanged"}
    assert main([*argv, "--inventory", INV_OLD, "-f", "csv"]) == 2
    assert capsys.readouterr().out.startswith("change,asset_id,cve,")
    assert main(["diff", "--old-kev", KEV_NEW, "--new-kev", KEV_NEW, "--inventory", INV_NEW]) == 0
    capsys.readouterr()
    assert main(["diff", "--old-kev", KEV_OLD, "--new-kev", KEV_NEW]) == 1


def test_table_and_triage(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["table"]) == 0
    md = capsys.readouterr().out
    assert "| 9 | No | Yes | Yes | Total control | 3 days & forensic triage |" in md
    assert len([ln for ln in md.splitlines() if ln.startswith("| ") and ln[2].isdigit()]) == 16
    assert main(["table", "-f", "json"]) == 0
    rows = json.loads(capsys.readouterr().out)
    assert len(rows) == 16 and rows[14]["timeline"] == "Fix on system upgrade"
    assert main(["triage"]) == 0
    assert "6. Escalation decision (48 to 72 hours)" in capsys.readouterr().out


class _Resp(io.BytesIO):
    def __enter__(self) -> _Resp:
        return self

    def __exit__(self, *a: object) -> None:
        self.close()


def _fake_opener(pages: dict[str, bytes]) -> Any:
    seen: list[str] = []

    def opener(req: urllib.request.Request, timeout: float) -> _Resp:
        url = req.full_url
        seen.append(url)
        assert req.get_header("User-agent", "").startswith("kev-tier/")
        if url not in pages:
            raise urllib.error.HTTPError(url, 404, "Not Found", None, None)  # type: ignore[arg-type]
        return _Resp(pages[url])

    opener.seen = seen  # type: ignore[attr-defined]
    return opener


def test_fetch_kev_and_vulnrichment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    rec = (DATA / "vulnrichment" / "2026" / "142xxx" / "CVE-2026-142748.json").read_bytes()
    pages = {
        fetch.FEED_URL: (DATA / "kev-2026.12.10.json").read_bytes(),
        f"{fetch.VULNRICHMENT_RAW}/2026/142xxx/CVE-2026-142748.json": rec,
    }
    opener = _fake_opener(pages)
    monkeypatch.setattr(fetch, "_default_open", opener)
    assert main(["fetch", "kev", "-o", str(tmp_path / "kev.json")]) == 0
    assert "2026.12.10" in capsys.readouterr().out
    assert (tmp_path / "kev.json").read_bytes() == pages[fetch.FEED_URL]
    assert (
        main(["fetch", "vulnrichment", "-o", str(tmp_path / "vr"), "CVE-2026-142748", "cve-2026-145717"]) == 0
    )
    out = capsys.readouterr().out
    assert "saved 1" in out and "not in Vulnrichment yet: CVE-2026-145717" in out
    assert (tmp_path / "vr" / "2026" / "142xxx" / "CVE-2026-142748.json").read_bytes() == rec
    assert main(["fetch", "vulnrichment", "-o", str(tmp_path / "vr2"), "--inventory", INV_NEW]) == 0
    assert len(opener.seen) == 3 + 9
    assert main(["fetch", "vulnrichment", "-o", str(tmp_path / "vr3")]) == 1


def test_fetch_never_overwrites_with_bad_data(tmp_path: Path) -> None:
    target = tmp_path / "kev.json"
    target.write_text("good", encoding="utf-8")
    with pytest.raises(InputError):
        fetch.fetch_kev(target, url="https://feed.example/kev.json", opener=_fake_opener({}))
    with pytest.raises(InputError):
        fetch.fetch_kev(
            target,
            url="https://feed.example/kev.json",
            opener=_fake_opener({"https://feed.example/kev.json": b"<html>maintenance</html>"}),
        )
    with pytest.raises(InputError):
        fetch.fetch_kev(
            target,
            url="https://feed.example/kev.json",
            opener=_fake_opener({"https://feed.example/kev.json": b'{"vulnerabilities": []}'}),
        )
    assert target.read_text(encoding="utf-8") == "good"
    assert list(tmp_path.iterdir()) == [target]


def test_fetch_http_errors(tmp_path: Path) -> None:
    def boom(req: urllib.request.Request, timeout: float) -> Any:
        raise urllib.error.HTTPError(req.full_url, 503, "busy", None, None)  # type: ignore[arg-type]

    def offline(req: urllib.request.Request, timeout: float) -> Any:
        raise urllib.error.URLError("no route")

    with pytest.raises(InputError, match="HTTP 503"):
        fetch.fetch_kev(tmp_path / "k.json", opener=boom)
    with pytest.raises(InputError, match="no route"):
        fetch.fetch_vulnrichment(["CVE-2026-0342"], tmp_path, opener=offline)


def test_fetch_size_cap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(fetch, "RECORD_MAX_BYTES", 10)
    url = f"{fetch.VULNRICHMENT_RAW}/2026/0xxx/CVE-2026-0342.json"
    with pytest.raises(InputError, match="larger than"):
        fetch.fetch_vulnrichment(["CVE-2026-0342"], tmp_path, opener=_fake_opener({url: b"x" * 50}))

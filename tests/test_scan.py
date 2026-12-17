from pathlib import Path
from cellsbom.scan import build_sbom


def test_meson_wrap_and_dependency(tmp_path: Path):
    (tmp_path / "subprojects").mkdir()
    (tmp_path / "subprojects" / "freeDiameter.wrap").write_text(
        "[wrap-git]\ndirectory = freeDiameter\nurl = https://github.com/open5gs/freeDiameter.git\nrevision = r1.5.0\n")
    (tmp_path / "meson.build").write_text("dep = dependency('libcurl', version: '>=7.52.1')\n")
    (tmp_path / "LICENSE").write_text("GNU AFFERO GENERAL PUBLIC LICENSE\nVersion 3\n")
    sbom = build_sbom(tmp_path, "demo")
    purls = {c["purl"] for c in sbom["components"]}
    assert "pkg:github/open5gs/freediameter@r1.5.0" in purls
    assert "pkg:generic/libcurl" in purls
    assert sbom["metadata"]["component"]["licenses"][0]["license"]["id"] == "AGPL-3.0"

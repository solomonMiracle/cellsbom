# cellsbom

**Software bills of materials (SBOMs) for open-source cellular network software.**

Open-source 5G cores and radio access software (Open5GS, free5GC, OpenAirInterface, srsRAN, Open RAN xApps and rApps) now run private, community and research networks. Unlike language ecosystems such as PyPI, crates.io or Maven, this telecom software has no curated source of origin, licence and vulnerability metadata. Operators cannot easily answer: *what is inside this network function, under which licences, and is any of it vulnerable?*

`cellsbom` is an early, deterministic tool that reads the build manifests these projects use and emits a [CycloneDX](https://cyclonedx.org/) SBOM with [Package URLs](https://github.com/package-url/purl-spec).

## Status

Early prototype (v0.1.0). It works on Open5GS today; see `examples/open5gs.cdx.json` (39 components found from Meson wraps, Meson `dependency()` calls, Debian build dependencies and Dockerfile base images, with the top-level licence detected as AGPL-3.0).

## What it reads

| Source | Example |
| --- | --- |
| Meson wrap files | `subprojects/freeDiameter.wrap` |
| Meson `dependency()` calls | `dependency('libnghttp2', version: '>=1.18.1')` |
| Debian `Build-Depends` | `debian/control` |
| Dockerfile base images | `FROM ubuntu:jammy` |
| Git submodules | `.gitmodules` |

No network access and no machine learning: the same input always gives the same output.

## Usage

```bash
python3 src/cellsbom/scan.py /path/to/open5gs --name open5gs -o open5gs.cdx.json
```

## Roadmap

1. Add CMake (OpenAirInterface, srsRAN) and Go module (free5GC) readers.
2. Read Helm charts and container images used to deploy Open RAN xApps and rApps.
3. Map components to known vulnerabilities through open data (OSV, VulnerableCode).
4. Publish curated, openly licensed SBOMs for the main open-source 5G cores and RAN stacks, and work with upstream maintainers to fix missing or wrong metadata.

## Licence

Apache-2.0. Maintained by VizionMinds Ltd (UK).

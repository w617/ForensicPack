<div align="center">
  <img src="docs/images/forensicpack.png" width="84" alt="ForensicPack logo">
  <h1>ForensicPack</h1>
  <p>Digital evidence packaging, integrity verification and secure delivery.</p>
  <p>Developed by <a href="https://github.com/w617">github.com/w617</a></p>
  <p>
    <a href="https://github.com/w617/ForensicPack/releases/latest"><img src="https://img.shields.io/github/v/release/w617/ForensicPack?label=release&color=155ecc" alt="Latest release"></a>
    <a href="LICENSE.txt"><img src="https://img.shields.io/badge/license-MIT-24806b" alt="MIT license"></a>
    <a href="https://github.com/w617/ForensicPack/actions/runs/53177223542"><img src="https://img.shields.io/badge/v2.6.0-native%20builds%20passed-24806b" alt="v2.6.0 native builds passed"></a>
  </p>
  <p><strong><a href="https://github.com/w617/ForensicPack/releases/download/v2.6.0/ForensicPack-v2.6.0-windows.zip">Download for Windows</a></strong> &nbsp;·&nbsp; <a href="https://github.com/w617/ForensicPack/releases/latest">Releases</a> &nbsp;·&nbsp; <a href="https://github.com/w617/ForensicPack/tree/v2.6.0">v2.6.0 source</a> &nbsp;·&nbsp; <a href="docs/README.md">Documentation</a></p>
</div>

[![ForensicPack v2.6.0 dashboard showing verified evidence, a failed recheck and system resources](docs/images/dashboard.png)](docs/images/dashboard.png)

<sub>ForensicPack v2.6.0 on Linux with synthetic evidence. <a href="docs/SCREENSHOTS.md">View the desktop gallery.</a></sub>

## Features

| Capability | Description |
| :-- | :-- |
| **Evidence packaging** | ZIP, 7z and TAR workflows, split archives, manifests, archive and member hashes. |
| **Drive Health Center** | Read-only source and destination checks, available SMART data, wear, temperature and drive history. |
| **Independent verification** | Archive structure and content checks, portable recipient verifier, signed manifests and custody records. |
| **Secure delivery** | SFTP, S3 and FTPS profiles, readback verification, resumable transfer and protected recovery. |
| **Storage and scheduling** | Watched folders, integrity scrubs, retention and tiering, recovery and optional lab coordination. |
| **Offline desktop** | Light and dark themes, searchable run history, system performance and local reports. |

### Development build

[Filesystems and exceptions](docs/FILESYSTEM_AND_EXCEPTIONS.md) · [Direct computer-to-computer transfer](docs/DIRECT_TRANSFER.md)

| Check evidence names before packaging | Investigate failures and retry a file |
| :-- | :-- |
| [![Filesystem Compatibility Center](docs/images/filesystem-compatibility.png)](docs/FILESYSTEM_AND_EXCEPTIONS.md#filesystems) | [![Error and Exception Center](docs/images/error-and-exception.png)](docs/FILESYSTEM_AND_EXCEPTIONS.md#exceptions) |

These desktop views use synthetic data. The published v2.6.0 download predates these additions.

## Workspace

| Packaging | Drive Health Center |
| :-- | :-- |
| [![Packaging workspace with the paths, archive settings and preview](docs/images/packaging.png)](docs/images/packaging.png) | [![Drive Health Center showing source and destination assessments](docs/images/drive-health.png)](docs/images/drive-health.png) |
| Review the planned operation and retain originals. | Review device warnings before processing. |
| **Verified transfers** | **Settings** |
| [![Transfer history and tested SFTP destination](docs/images/transfers.png)](docs/images/transfers.png) | [![Settings with the MIT license and developer link](docs/images/settings.png)](docs/images/settings.png) |
| Track delivery, readback and recovery. | Developer credit, theme and offline license. |

[View all 12 screenshots](docs/SCREENSHOTS.md)

## Get started

1. Download the [Windows ZIP](https://github.com/w617/ForensicPack/releases/download/v2.6.0/ForensicPack-v2.6.0-windows.zip), [SHA-256 checksum](https://github.com/w617/ForensicPack/releases/download/v2.6.0/ForensicPack-v2.6.0-windows.zip.sha256) and [signature](https://github.com/w617/ForensicPack/releases/download/v2.6.0/ForensicPack-v2.6.0-windows.zip.sha256.sig).
2. [Verify the download](https://github.com/w617/ForensicPack/blob/v2.6.0/docs/RELEASE_ARTIFACT_POLICY.md#verify-a-download) using an independently trusted release key. Extract the entire ZIP into a new folder.
3. Open the appropriate executable.

| Use | Executable |
| :-- | :-- |
| Standard user | `Portable\ForensicPackPortable.exe` |
| Administrator | `ForensicPack.exe` with its `_internal` folder |
| Independent verification | `ForensicPackVerifier\ForensicPackVerifier.exe` with its runtime folder |

Start with disposable data. Select a source and a separate destination, use member verification and SHA-256, and keep source deletion disabled. Reverify the archive independently before operational use.

## Documentation

| Operators | Developers |
| :-- | :-- |
| [Packaging and verification](https://github.com/w617/ForensicPack/blob/v2.6.0/docs/OPERATOR_GUIDE.md) | [Source and native builds](https://github.com/w617/ForensicPack/blob/v2.6.0/docs/DEVELOPMENT.md) |
| [Drive health](https://github.com/w617/ForensicPack/blob/v2.6.0/docs/OPERATOR_GUIDE.md#drive-health-center) | [Architecture](https://github.com/w617/ForensicPack/blob/v2.6.0/docs/ARCHITECTURE.md) |
| [Transfers and scheduling](https://github.com/w617/ForensicPack/blob/v2.6.0/docs/TRANSFERS_AND_SCHEDULING.md) | [Development branch](https://github.com/w617/ForensicPack/tree/dev/forensicpack-integrity) |
| [Lab coordination](https://github.com/w617/ForensicPack/blob/v2.6.0/docs/LAB_NETWORK.md) | [Progress tracker](https://github.com/w617/ForensicPack/blob/dev/forensicpack-integrity/FORENSICPACK_PROGRESS.md) |
| [Acceptance testing](https://github.com/w617/ForensicPack/blob/v2.6.0/docs/VALIDATION.md) | [Release notes](https://github.com/w617/ForensicPack/blob/v2.6.0/RELEASE_NOTES.md) · [Changelog](https://github.com/w617/ForensicPack/blob/v2.6.0/CHANGELOG.md) |

## Build and validation

The v2.6.0 [Windows release build](https://github.com/w617/ForensicPack/actions/runs/53177135688) passed 760 tests. [Development builds](https://github.com/w617/ForensicPack/actions/runs/53177223542) passed on Windows, macOS and Linux, including 189 desktop tests. The public Windows download has a verified detached checksum signature and CycloneDX SBOM. macOS and Linux bundles are development artifacts.

To run the released source, check out the matching tag and use Python 3.10+ with Tk.

```sh
git clone --branch v2.6.0 https://github.com/w617/ForensicPack.git
cd ForensicPack
python -m pip install -r src/requirements-dev.txt -r src/requirements-codecs.txt
python src/forensicpack.py validate-installation
python src/forensicpack.py gui
```

ForensicPack creates logical evidence packages. Format-specific metadata limits, unavailable drive telemetry and physical write protection must be assessed in your own environment. Review the [validation guide](https://github.com/w617/ForensicPack/blob/v2.6.0/docs/VALIDATION.md) before using live evidence. The Windows release does not include Authenticode signing.

---

[MIT License](LICENSE.txt) · [github.com/w617](https://github.com/w617)

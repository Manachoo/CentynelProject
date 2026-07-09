"""Detect and install external security tools for Centynel.

This module uses only Python's standard library so it can run before any
optional dependencies (graphify, semgrep, ...) are installed. It is
responsible for:

* detecting whether the Python deps (graphify, semgrep) are importable;
* detecting whether the external SAST binaries (gitleaks, trivy) are on PATH;
* downloading the Windows/macOS/Linux release archives of gitleaks and
  trivy into ``.centynel/bin/`` and printing instructions for adding that
  directory to PATH permanently.
"""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import sys
import tempfile
import urllib.request
import zipfile
from pathlib import Path
from typing import Optional

# Pinned release versions for the external Go binaries.
GITLEAKS_VERSION = "8.30.1"
TRIVY_VERSION = "0.72.0"


def get_bin_dir() -> Path:
    """Return the ``.centynel/bin/`` directory, creating it if needed.

    This is the location where downloaded SAST binaries (gitleaks.exe,
    trivy.exe, ...) are placed so the user only has to add the directory to
    PATH once.
    """
    bin_dir = Path(".centynel/bin")
    bin_dir.mkdir(parents=True, exist_ok=True)
    return bin_dir


def is_on_path(tool: str) -> bool:
    """Return ``True`` if *tool* is executable from the current PATH."""
    return shutil.which(tool) is not None


def check_python_deps() -> dict:
    """Check whether graphify and semgrep are importable.

    Returns:
        ``{"graphify": bool, "semgrep": bool}``.
    """
    results: dict = {}
    for name in ("graphify", "semgrep"):
        try:
            __import__(name)
            results[name] = True
        except ImportError:
            results[name] = False
    return results


def check_external_tools() -> dict:
    """Check whether gitleaks and trivy are available on PATH.

    Returns:
        ``{"gitleaks": bool, "trivy": bool}``.
    """
    return {
        "gitleaks": is_on_path("gitleaks"),
        "trivy": is_on_path("trivy"),
    }


def download_binary(url: str, dest: Path) -> bool:
    """Download *url* to *dest* and return ``True`` on success.

    If *dest* ends with ``.zip`` the archive is extracted in place: the
    returned ``dest`` path points at the extracted directory rather than
    the archive. Callers should treat the ``dest`` they passed as the
    download location; this helper always writes the raw archive to
    ``dest`` and returns success/failure of the file transfer only.

    Returns ``False`` on any network or I/O error.
    """
    try:
        # urlretrieve writes the file to dest on the local filesystem.
        urllib.request.urlretrieve(url, str(dest))
        return True
    except Exception as exc:  # noqa: BLE001 — surface a clean bool to callers
        _print_error(f"No se pudo descargar {url}\n  → {exc}")
        return False


def _print_error(msg: str) -> None:
    """Print an error line to stderr (best-effort, no extra deps)."""
    print(msg, file=sys.stderr)


def _extract_zip_member(archive: Path, member_name: str, dest_dir: Path) -> Optional[Path]:
    """Extract *member_name* from *archive* into *dest_dir*.

    Returns the path to the extracted file, or ``None`` on failure.
    """
    try:
        with zipfile.ZipFile(archive) as zf:
            # Resolve the actual member name (some archives nest the binary
            # under a top-level folder, e.g. trivy_0.62.3_windows-64bit/).
            names = zf.namelist()
            target = None
            for n in names:
                base = os.path.basename(n)
                if base.lower() == member_name.lower() and not n.endswith("/"):
                    target = n
                    break
            if target is None:
                _print_error(
                    f"No se encontró '{member_name}' dentro del archivo {archive.name}."
                )
                return None
            # Extract to a temp parent so we can then move the file into
            # dest_dir with the final (flat) name.
            with tempfile.TemporaryDirectory() as tmp:
                extracted = zf.extract(target, tmp)
                final_path = dest_dir / os.path.basename(target)
                shutil.copyfile(extracted, final_path)
            return final_path
    except Exception as exc:  # noqa: BLE001 — keep the install flow resilient
        _print_error(f"Error al descomprimir {archive}: {exc}")
        return None


def _platform_asset(tool: str) -> Optional[tuple[str, str]]:
    """Return ``(url, binary_name)`` for the current OS/arch, or ``None``.

    ``binary_name`` is the file inside the zip we want to pull out (e.g.
    ``gitleaks.exe`` on Windows, ``gitleaks`` elsewhere).
    """
    system = platform.system().lower()
    machine = platform.machine().lower()

    # Normalize common arch aliases.
    if machine in ("amd64", "x86_64"):
        arch = "amd64"
    elif machine in ("arm64", "aarch64"):
        arch = "arm64"
    else:
        arch = machine

    if tool == "gitleaks":
        v = GITLEAKS_VERSION
        if system == "windows" and arch == "amd64":
            url = f"https://github.com/gitleaks/gitleaks/releases/download/v{v}/gitleaks_{v}_windows_x64.zip"
            exe = "gitleaks.exe"
        elif system == "darwin" and arch == "arm64":
            url = f"https://github.com/gitleaks/gitleaks/releases/download/v{v}/gitleaks_{v}_darwin_arm64.tar.gz"
            exe = "gitleaks"
        elif system == "darwin" and arch == "amd64":
            url = f"https://github.com/gitleaks/gitleaks/releases/download/v{v}/gitleaks_{v}_darwin_x64.tar.gz"
            exe = "gitleaks"
        elif system == "linux" and arch == "amd64":
            url = f"https://github.com/gitleaks/gitleaks/releases/download/v{v}/gitleaks_{v}_linux_x64.tar.gz"
            exe = "gitleaks"
        else:
            return None
        return url, exe

    if tool == "trivy":
        v = TRIVY_VERSION
        if system == "windows" and arch == "amd64":
            url = f"https://github.com/aquasecurity/trivy/releases/download/v{v}/trivy_{v}_windows-64bit.zip"
            exe = "trivy.exe"
        elif system == "darwin" and arch == "arm64":
            url = f"https://github.com/aquasecurity/trivy/releases/download/v{v}/trivy_{v}_darwin-arm64.tar.gz"
            exe = "trivy"
        elif system == "darwin" and arch == "amd64":
            url = f"https://github.com/aquasecurity/trivy/releases/download/v{v}/trivy_{v}_darwin-amd64.tar.gz"
            exe = "trivy"
        elif system == "linux" and arch == "amd64":
            url = f"https://github.com/aquasecurity/trivy/releases/download/v{v}/trivy_{v}_Linux-64bit.tar.gz"
            exe = "trivy"
        else:
            return None
        return url, exe

    return None


def install_gitleaks() -> Optional[Path]:
    """Download and extract gitleaks into ``.centynel/bin/``.

    Returns the path to the extracted binary on success, or ``None`` on
    failure (network error, unknown platform, missing archive member).
    """
    asset = _platform_asset("gitleaks")
    if asset is None:
        _print_error(
            "No hay descarga automática de gitleaks para esta plataforma. "
            "Instalalo manualmente: https://github.com/gitleaks/gitleaks/releases"
        )
        return None

    url, exe = asset
    bin_dir = get_bin_dir()

    if url.endswith(".tar.gz"):
        ext = ".tar.gz"
    else:
        ext = ".zip"

    archive = bin_dir / f"gitleaks_{GITLEAKS_VERSION}{ext}"

    print(f"Descargando gitleaks {GITLEAKS_VERSION}...")
    if not download_binary(url, archive):
        return None

    if ext == ".tar.gz":
        import tarfile
        try:
            with tempfile.TemporaryDirectory() as tmp:
                with tarfile.open(archive, "r:gz") as tf:
                    tf.extractall(tmp)
                src = Path(tmp) / exe
                if not src.exists():
                    _print_error(f"No se encontró {exe} en el archivo descargado.")
                    return None
                dest = bin_dir / exe
                shutil.move(str(src), str(dest))
                _make_executable(dest)
                return dest
        except Exception as exc:  # noqa: BLE001
            _print_error(f"Error al extraer {archive}: {exc}")
            return None
        finally:
            archive.unlink(missing_ok=True)
    else:
        binary = _extract_zip_member(archive, exe, bin_dir)
        archive.unlink(missing_ok=True)
        if binary is None:
            return None
        return binary


def install_trivy() -> Optional[Path]:
    """Download and extract trivy into ``.centynel/bin/``.

    Returns the path to the extracted binary on success, or ``None`` on
    failure. Only the Windows zip is handled here; macOS/Linux tarballs
    are reported as manual-install on non-Windows platforms (see
    :func:`ensure_on_path` flow in the CLI).
    """
    asset = _platform_asset("trivy")
    if asset is None:
        _print_error(
            "No hay descarga automática de trivy para esta plataforma. "
            "Instalalo manualmente: https://github.com/aquasecurity/trivy/releases"
        )
        return None

    url, exe = asset
    system = platform.system().lower()
    if not url.endswith(".zip"):
        # tar.gz handling for mac/linux — keep parity but extract with tarfile.
        import tarfile

        bin_dir = get_bin_dir()
        archive = bin_dir / f"trivy_{TRIVY_VERSION}.tar.gz"
        print(f"Descargando trivy {TRIVY_VERSION}...")
        if not download_binary(url, archive):
            return None
        try:
            with tempfile.TemporaryDirectory() as tmp:
                with tarfile.open(archive, "r:gz") as tf:
                    tf.extractall(tmp)
                # Locate the trivy binary.
                final = None
                for root, _dirs, files in os.walk(tmp):
                    for f in files:
                        if f.lower() == "trivy":
                            final = bin_dir / "trivy"
                            shutil.copyfile(Path(root) / f, final)
                if final is None:
                    _print_error("No se encontró el binario 'trivy' en el tarball.")
                    return None
                _make_executable(final)
                archive.unlink(missing_ok=True)
                return final
        except Exception as exc:  # noqa: BLE001
            _print_error(f"Error al descomprimir trivy: {exc}")
            return None

    # Windows zip path.
    bin_dir = get_bin_dir()
    archive = bin_dir / f"trivy_{TRIVY_VERSION}.zip"
    print(f"Descargando trivy {TRIVY_VERSION}...")
    if not download_binary(url, archive):
        return None

    binary = _extract_zip_member(archive, exe, bin_dir)
    archive.unlink(missing_ok=True)
    if binary is None:
        return None
    return binary


def _make_executable(path: Path) -> None:
    """Add the executable bit on POSIX systems (no-op on Windows)."""
    if os.name == "posix":
        try:
            path.chmod(path.stat().st_mode | 0o755)
        except OSError:
            pass


def _prepend_to_path(abs_dir: str) -> None:
    """Prepend *abs_dir* to ``os.environ["PATH"]`` if not already present."""
    sep = os.pathsep
    current = os.environ.get("PATH", "")
    if abs_dir not in current.split(sep):
        os.environ["PATH"] = abs_dir + sep + current


def ensure_python_scripts_on_path() -> None:
    """Add the Python ``Scripts`` directory to the current session ``PATH``.

    Pip-installed CLI tools (e.g. ``semgrep``) are placed in this directory
    but it is often missing from ``PATH``, especially on Windows.
    """
    scripts = Path(sys.executable).parent / "Scripts" if os.name == "nt" else Path(sys.executable).parent
    if scripts.is_dir():
        _prepend_to_path(str(scripts.resolve()))


def ensure_on_path(bin_dir: Path, *, quiet: bool = False) -> None:
    """Add *bin_dir* to the current process ``PATH`` and print help.

    The change to ``PATH`` only affects the current process (and any
    subprocess the CLI may spawn afterwards). To make it permanent the
    user must run a shell command; we print the relevant one for their
    platform unless *quiet* is ``True`` (useful from commands that emit
    structured output such as ``centynel audit --format json``).

    Args:
        bin_dir: Directory to prepend to ``PATH``.
        quiet: When ``True``, only update ``os.environ["PATH"]`` without
            printing the permanent-PATH instructions.
    """
    abs_dir = str(bin_dir.resolve())
    _prepend_to_path(abs_dir)

    if quiet:
        return

    system = platform.system().lower()
    if system == "windows":
        print(
            f"Agregá {abs_dir} a tu PATH para usar gitleaks y trivy permanentemente:\n"
            f"  setx PATH \"%PATH%;{abs_dir}\""
        )
    else:
        print(
            f"Agregá {abs_dir} a tu PATH para usar gitleaks y trivy permanentemente:\n"
            f"  export PATH=\"{abs_dir}:$PATH\"  (agregalo a tu ~/.bashrc o ~/.zshrc)"
        )


def install_python_deps(deps: list[str]) -> bool:
    """Run ``pip install`` for the given Python packages.

    Returns ``True`` if pip reported success for every package.
    """
    if not deps:
        return True
    try:
        result = subprocess.run(
            [sys.executable, "-m", "pip", "install", "--quiet", *deps],
            check=False,
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            _print_error(result.stderr or result.stdout)
            return False
        return True
    except Exception as exc:  # noqa: BLE001
        _print_error(f"Error al ejecutar pip install: {exc}")
        return False
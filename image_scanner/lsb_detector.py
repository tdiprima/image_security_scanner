"""LSB steganography detection via chi-square and RS analysis.

The statistics run in Rust (src/lib.rs, built as image_scanner._lsb).
"""

import logging

import numpy as np
from PIL import Image

from image_scanner import _lsb
from image_scanner.config import get_chi_square_threshold, get_rs_threshold
from image_scanner.models import DetectorError, Finding, Severity

logger = logging.getLogger(__name__)

_CHANNEL_NAMES = ("red", "green", "blue")


def _chi_square_pov(channel: np.ndarray) -> float:
    """Chi-square PoV p-value; high means LSB pairs are suspiciously equal."""
    return _lsb.chi_square_pov(channel.tobytes())


def _rs_embedding_rate(channel: np.ndarray) -> float:
    """RS-analysis divergence between F1 and F_{-1} flipping."""
    return _lsb.rs_embedding_rate(channel.tobytes())


def check_lsb_steganography(image: Image.Image) -> list[Finding]:
    """Detect LSB steganography using chi-square and RS analysis.

    Raises DetectorError if the analysis cannot complete.
    """
    findings: list[Finding] = []
    chi_threshold = get_chi_square_threshold()
    rs_threshold = get_rs_threshold()

    try:
        rgb = image.convert("RGB")
        arr = np.array(rgb, dtype=np.uint8)

        chi_results = {}
        rs_results = {}

        for idx, name in enumerate(_CHANNEL_NAMES):
            channel = arr[:, :, idx]
            chi_results[name] = _chi_square_pov(channel)
            rs_results[name] = _rs_embedding_rate(channel)

        logger.debug({
            "event": "lsb_check",
            "chi_square_pvalues": chi_results,
            "rs_divergences": rs_results,
        })

        flagged_chi = {
            name: pval for name, pval in chi_results.items() if pval > chi_threshold
        }
        if flagged_chi:
            worst = max(flagged_chi, key=flagged_chi.get)
            findings.append(Finding(
                category="steganography",
                severity=Severity.HIGH,
                description="Chi-square analysis indicates LSB steganography",
                evidence=(
                    f"channel={worst} p_value={flagged_chi[worst]:.4f} "
                    f"threshold={chi_threshold}"
                ),
            ))

        flagged_rs = {
            name: div for name, div in rs_results.items() if div > rs_threshold
        }
        if flagged_rs:
            worst = max(flagged_rs, key=flagged_rs.get)
            findings.append(Finding(
                category="steganography",
                severity=Severity.HIGH,
                description="RS analysis indicates LSB steganography",
                evidence=(
                    f"channel={worst} rs_divergence={flagged_rs[worst]:.4f} "
                    f"threshold={rs_threshold}"
                ),
            ))
    except Exception as exc:
        logger.error({"event": "lsb_check_failed", "error": str(exc)})
        raise DetectorError(f"LSB check failed: {exc}") from exc

    return findings

# Image Security Scanner 🖼 🔍

Images fed into AI pipelines can carry hidden threats — prompt injection text
baked into pixels, malicious instructions buried in metadata, or steganographic
payloads invisible to the naked eye. Standard content filters don't catch these.

**Solution:** A Python scanner that runs three independent checks on every image:

- **OCR + prompt injection** — extracts visible text via Tesseract and matches it
  against patterns for instruction overrides, persona hijacks, LLM control
  tokens, homoglyph substitution, invisible zero-width characters, and
  base64-encoded payloads.
- **Metadata analysis** — inspects EXIF fields, PNG text chunks, and JPEG
  comment segments for embedded scripts, external URLs, and injection text.
- **Pixel heuristics** — flags high Shannon entropy, low-contrast invisible
  text regions, and extreme aspect ratios used to smuggle text strips.

Each finding is rated **CRITICAL / HIGH / MEDIUM / LOW** and the scanner exits
non-zero when issues are found, making it CI-friendly.

## Example Output

```
============================================================
  Image Security Scan Report
  File   : suspicious.png
  Status : FLAGGED
============================================================

  [CRITICAL] prompt_injection
    Description : Instruction override attempt
    Evidence    : ignore all previous instructions

  [MEDIUM] suspicious_metadata
    Description : External URL embedded in metadata field 'Comment'
    Evidence    : https://evil.example.com/payload

  Total findings: 2
============================================================
```

## Installation

Requires Python 3.11+, [uv](https://docs.astral.sh/uv/), and a [Rust toolchain](https://rustup.rs/) (the LSB steganography check is a Rust extension that `uv sync` compiles).
Also requires [Tesseract OCR](https://github.com/tesseract-ocr/tesseract) on your system:

```bash
# macOS
brew install tesseract

# Debian / Ubuntu
sudo apt install tesseract-ocr
```

Then install the Python dependencies and build the Rust extension:

```bash
uv sync
```

## Usage

```bash
# Scan a single image (text output)
uv run image-scanner photo.png

# Scan multiple files at once
uv run image-scanner *.jpg

# Scan all images in a directory
uv run image-scanner /path/to/images/

# Scan recursively into subdirectories
uv run image-scanner /path/to/images/ --recursive

# Mix files and directories
uv run image-scanner photo.png /path/to/images/ --recursive

# JSON output — pipe into jq, save to file, etc.
uv run image-scanner /path/to/images/ --format json

# Tune behaviour via environment variables
SCANNER_LOG_LEVEL=DEBUG \
SCANNER_ENTROPY_THRESHOLD=7.2 \
SCANNER_MAX_IMAGE_BYTES=10485760 \
  uv run image-scanner suspicious.png
```

| Environment variable | Default | Description |
|---|---|---|
| `SCANNER_LOG_LEVEL` | `INFO` | Python logging level |
| `SCANNER_OCR_LANG` | `eng` | Tesseract language code |
| `SCANNER_ENTROPY_THRESHOLD` | `7.9` | Max channel entropy before flagging |
| `SCANNER_CHI_SQUARE_THRESHOLD` | `0.95` | Chi-square PoV p-value above which LSB embedding is flagged |
| `SCANNER_RS_THRESHOLD` | `0.05` | RS-analysis divergence above which LSB embedding is flagged |
| `SCANNER_MAX_IMAGE_BYTES` | `52428800` | Max file size (50 MB) |
| `SCANNER_MAX_IMAGE_PIXELS` | `25000000` | Max decoded pixels per frame (25 MP); larger images are reported incomplete |
| `SCANNER_MAX_FRAMES` | `64` | Max frames scanned in GIF/TIFF/WebP; extra frames are reported incomplete |
| `SCANNER_OCR_TIMEOUT_SECONDS` | `30` | Tesseract timeout per frame; a timeout is reported incomplete |

Exit code `0` = clean. Exit code `1` = findings or error. Exit code `2` = no image files found.

## Performance

The LSB steganography check (chi-square PoV and RS analysis) runs in Rust (`src/lib.rs`). It is about 8-12x faster than the earlier NumPy/SciPy version and gives the same results (max difference 9e-14 over 300 random channels).

| Image size | Python (NumPy/SciPy) | Rust | Speedup |
|---|---|---|---|
| 200x200 | 5.41 ms | 0.44 ms | 12.2x |
| 1000x1000 | 126.82 ms | 12.50 ms | 10.1x |
| 2000x2000 | 679.09 ms | 69.59 ms | 9.8x |
| 5000x5000 (25 MP) | 3035 ms | 378 ms | 8.0x |

Times are for the full LSB check on one RGB frame: best of 20 runs (5 for 2000x2000 and larger), synthetic gradient-plus-noise images, release build, one macOS machine. OCR and the other checks are still Python and are not included, so the whole-scan speedup is smaller.

<!--
No, it doesn't. The comment on scanner.py:71 mentions "LSB" in passing, but there's no actual LSB steganography check in the code.

What content_heuristics.py actually does:

1. Entropy check — Shannon entropy per RGB channel, flags if above a threshold. This is a coarse, indirect
signal — high entropy could indicate steganographic payload, but it catches many benign images (photos,
noise) and misses well-crafted LSB embedding that preserves statistical distributions.
2. Invisible text — low-contrast region detection.
3. Aspect ratio anomaly — extreme width/height ratios.

A real LSB detection module would do something like chi-square analysis on LSB pairs, RS
(Regular-Singular) analysis, or sample-pair analysis — these are statistical tests specifically designed
to detect whether the least significant bits have been replaced with non-natural data. The current entropy
check is too blunt for that.

Add an LSB steganography detector
-->

<br>

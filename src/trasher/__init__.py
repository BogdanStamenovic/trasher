"""trasher: excavate deleted files from a disk or image by carving file signatures."""

from trasher.carve import Hit, OpenedSource, TrasherError, extract, open_source, scan
from trasher.signatures import SIGNATURES, Signature, lookup

__version__ = "0.1.0"

__all__ = [
    "SIGNATURES",
    "Hit",
    "OpenedSource",
    "Signature",
    "TrasherError",
    "__version__",
    "extract",
    "lookup",
    "open_source",
    "scan",
]

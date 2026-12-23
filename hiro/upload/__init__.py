"""Upload local audio and initialize an authenticated cloud library."""
from .service import UploadOptions, initialize_library, upload_files

__all__ = ["UploadOptions", "initialize_library", "upload_files", "compute_fingerprint"]


def compute_fingerprint(*args, **kwargs):
    """Generate a local acoustic fingerprint without account or network access."""
    from .fingerprint import compute_fingerprint as compute
    return compute(*args, **kwargs)

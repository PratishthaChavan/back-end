"""Avatar storage: validate real image content, re-encode, store under UPLOAD_DIR/avatars.

Security measures:
- Size limit enforced while reading (never trusts Content-Length).
- Declared content type must be an allowed image type, AND Pillow must decode the bytes as
  JPEG/PNG/WebP. The file extension is derived from the detected format, never the client name.
- Decompression-bomb protection via a pixel limit checked before decoding.
- Image is re-encoded (strips EXIF/GPS metadata and any appended payload) and downscaled.
- Random filenames; deletes are restricted to files inside the avatars directory.
"""
import logging
import uuid
from io import BytesIO
from pathlib import Path

from fastapi import UploadFile, status
from PIL import Image, ImageOps, UnidentifiedImageError
from starlette.concurrency import run_in_threadpool

from app.core.config import settings
from app.core.exceptions import AppError

logger = logging.getLogger(__name__)

AVATAR_SUBDIR = "avatars"
ALLOWED_CONTENT_TYPES = {"image/jpeg", "image/png", "image/webp"}
FORMAT_EXTENSIONS = {"JPEG": "jpg", "PNG": "png", "WEBP": "webp"}
MAX_PIXELS = 40_000_000  # ~ 8000 x 5000
AVATAR_MAX_SIDE = 512
CHUNK_SIZE = 64 * 1024

Image.MAX_IMAGE_PIXELS = MAX_PIXELS


def avatars_dir() -> Path:
    path = settings.upload_path / AVATAR_SUBDIR
    path.mkdir(parents=True, exist_ok=True)
    return path


def max_bytes() -> int:
    return settings.MAX_AVATAR_SIZE_MB * 1024 * 1024


async def read_upload(upload: UploadFile) -> bytes:
    if (upload.content_type or "").lower() not in ALLOWED_CONTENT_TYPES:
        raise AppError("Only JPG, PNG and WebP images are allowed", status.HTTP_415_UNSUPPORTED_MEDIA_TYPE)

    limit = max_bytes()
    buffer = bytearray()
    while chunk := await upload.read(CHUNK_SIZE):
        buffer.extend(chunk)
        if len(buffer) > limit:
            raise AppError(
                f"Image is too large (max {settings.MAX_AVATAR_SIZE_MB} MB)",
                status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            )
    if not buffer:
        raise AppError("The uploaded file is empty")
    return bytes(buffer)


def process_image(data: bytes) -> tuple[bytes, str]:
    """Validate and re-encode image bytes. Returns (new_bytes, extension). Runs in a thread."""
    invalid = AppError("The file is not a valid JPG, PNG or WebP image", status.HTTP_415_UNSUPPORTED_MEDIA_TYPE)
    try:
        with Image.open(BytesIO(data)) as probe:  # lazy: reads only the header
            fmt = probe.format
            if fmt not in FORMAT_EXTENSIONS:
                raise invalid
            if probe.width * probe.height > MAX_PIXELS:
                raise AppError("Image dimensions are too large")
            probe.verify()  # structural integrity check

        with Image.open(BytesIO(data)) as img:  # verify() invalidates the image; reopen to decode
            img = ImageOps.exif_transpose(img)  # respect camera orientation before metadata is dropped
            img.thumbnail((AVATAR_MAX_SIDE, AVATAR_MAX_SIDE))
            has_alpha = img.mode in ("RGBA", "LA") or (img.mode == "P" and "transparency" in img.info)
            if fmt == "JPEG" or not has_alpha:
                img = img.convert("RGB")
            else:
                img = img.convert("RGBA")

            out = BytesIO()
            save_options = {"JPEG": {"quality": 88, "optimize": True},
                            "WEBP": {"quality": 85},
                            "PNG": {"optimize": True}}[fmt]
            img.save(out, format=fmt, **save_options)  # no exif/icc passed -> metadata stripped
            return out.getvalue(), FORMAT_EXTENSIONS[fmt]
    except AppError:
        raise
    except (UnidentifiedImageError, Image.DecompressionBombError, OSError, SyntaxError, ValueError):
        raise invalid


def _write(path: Path, data: bytes) -> None:
    with open(path, "xb") as f:  # "x": never overwrite an existing file
        f.write(data)


async def save_avatar(user_id: int, upload: UploadFile) -> str:
    """Validate, process and store an uploaded avatar. Returns the path relative to UPLOAD_DIR."""
    data = await read_upload(upload)
    processed, ext = await run_in_threadpool(process_image, data)
    filename = f"{user_id}_{uuid.uuid4().hex}.{ext}"
    await run_in_threadpool(_write, avatars_dir() / filename, processed)
    return f"{AVATAR_SUBDIR}/{filename}"


def delete_avatar_file(relative_path: str | None) -> None:
    """Delete a stored avatar. Refuses any path outside the avatars directory. Never raises."""
    if not relative_path:
        return
    try:
        base = avatars_dir().resolve()
        target = (settings.upload_path / relative_path).resolve()
        if target.parent != base:
            logger.warning("Refusing to delete file outside avatars dir: %s", relative_path)
            return
        target.unlink(missing_ok=True)
    except OSError:
        logger.exception("Could not delete avatar file %s", relative_path)

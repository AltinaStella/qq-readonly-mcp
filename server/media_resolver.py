"""O(1) zero-glob local media path resolver for Windows QQNT (`nt_data/Pic`, `Emoji`, `File`)."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any

_COMMON_EXTS = (".jpg", ".png", ".gif", ".webp", ".jpeg", ".bmp")


def clean_ntos_path(raw_path: str, nt_data_dir: Path | None = None) -> str:
    """Normalize QQNT `::NTOSFull::` or `::NTOS::` prefixes into standard filesystem paths."""
    s = (raw_path or "").strip()
    if not s:
        return ""
    if s.startswith("::NTOSFull::"):
        s = s[len("::NTOSFull::") :].strip()
    elif s.startswith("::NTOS::"):
        rel = s[len("::NTOS::") :].strip().lstrip("\\/")
        if nt_data_dir is not None:
            s = str(nt_data_dir / rel)
        else:
            return ""
    return s


def _month_candidates(ts_sec: int) -> list[str]:
    """Return likely `YYYY-MM` folder names around `ts_sec` without directory traversal."""
    months: list[str] = []
    if ts_sec > 0:
        dt = datetime.fromtimestamp(ts_sec)
        y, m = dt.year, dt.month
        months.append(f"{y:04d}-{m:02d}")
        ny, nm = (y + 1, 1) if m == 12 else (y, m + 1)
        months.append(f"{ny:04d}-{nm:02d}")
        py, pm = (y - 1, 12) if m == 1 else (y, m - 1)
        months.append(f"{py:04d}-{pm:02d}")
    now_m = datetime.now().strftime("%Y-%m")
    if now_m not in months:
        months.append(now_m)
    return months


def _is_hex_md5(s: str) -> bool:
    return len(s) == 32 and all(c in "0123456789abcdef" for c in s)


def resolve_qqnt_image(
    nt_data_dir: Path | None,
    meta: dict[str, Any],
    ts_sec: int = 0,
    recent_pic_months: list[str] | None = None,
) -> dict[str, Any]:
    """Resolve an image entry decoded from `40800` to an existing local file (`Ori -> Thumb_720 -> Thumb_0`)."""
    md5 = str(meta.get("md5") or "").lower().strip()
    file_name = str(meta.get("file_name") or "").strip()
    if not md5 and file_name:
        stem = Path(file_name).stem.lower()
        if _is_hex_md5(stem):
            md5 = stem

    orig_ext = Path(file_name).suffix.lower() if file_name else ""
    exts: list[str] = [orig_ext] if orig_ext else []
    for ext in _COMMON_EXTS:
        if ext not in exts:
            exts.append(ext)

    out: dict[str, Any] = {
        "md5": md5,
        "file_name": file_name or (f"{md5}{exts[0]}" if md5 else ""),
        "width": int(meta.get("width") or 0),
        "height": int(meta.get("height") or 0),
        "file_size": int(meta.get("file_size") or 0),
        "local_path": "",
        "ori_path": "",
        "thumb_path": "",
        "variant": "not_cached",
    }

    # 1. Explicit NTOS path check
    for raw_key, vtype in (("explicit_path", "ori"), ("thumb_hint", "thumb")):
        cand_str = clean_ntos_path(str(meta.get(raw_key) or ""), nt_data_dir)
        if not cand_str:
            continue
        cp = Path(cand_str)
        if cp.is_file():
            norm = cp.as_posix()
            if vtype == "ori":
                out["ori_path"] = norm
                out["local_path"] = norm
                out["variant"] = "ori"
                return out
            if not out["thumb_path"]:
                out["thumb_path"] = norm

    if nt_data_dir is None or not md5:
        if out["thumb_path"]:
            out["local_path"] = out["thumb_path"]
            out["variant"] = "thumb"
        return out

    # 2. Month folders under nt_data/Pic in O(1)
    months = _month_candidates(ts_sec)
    if recent_pic_months:
        for rm in recent_pic_months:
            if rm not in months:
                months.append(rm)

    pic_root = nt_data_dir / "Pic"
    for ym in months:
        mdir = pic_root / ym
        if not mdir.is_dir():
            continue
        for sub in ("Ori", "OriTemp"):
            sdir = mdir / sub
            if not sdir.is_dir():
                continue
            for ext in exts:
                p = sdir / f"{md5}{ext}"
                if p.is_file():
                    norm = p.as_posix()
                    out["ori_path"] = norm
                    out["local_path"] = norm
                    out["variant"] = "ori"
                    return out

        for tsub in ("Thumb", "ThumbTemp"):
            tdir = mdir / tsub
            if not tdir.is_dir() or out["thumb_path"]:
                continue
            for suffix, vtag in (("_720", "thumb_720"), ("_0", "thumb_0"), ("", "thumb")):
                for ext in exts:
                    tp = tdir / f"{md5}{suffix}{ext}"
                    if tp.is_file():
                        out["thumb_path"] = tp.as_posix()
                        out["variant"] = vtag
                        break
                if out["thumb_path"]:
                    break
        if out["thumb_path"]:
            out["local_path"] = out["thumb_path"]
            return out

    # 3. Emoji folders (personal_emoji & emoji-recv) for custom stickers
    emoji_root = nt_data_dir / "Emoji"
    if emoji_root.is_dir():
        emoji_dirs = [emoji_root / "personal_emoji"] + [emoji_root / "emoji-recv" / ym for ym in months[:4]]
        for base_dir in emoji_dirs:
            if not base_dir.is_dir():
                continue
            for sub, vtag in (("Ori", "emoji_ori"), ("Thumb", "emoji_thumb")):
                sdir = base_dir / sub
                if not sdir.is_dir():
                    continue
                for suffix in ("", "_0", "_720"):
                    for ext in exts:
                        ep = sdir / f"{md5}{suffix}{ext}"
                        if ep.is_file():
                            norm = ep.as_posix()
                            out["local_path"] = norm
                            if sub == "Ori":
                                out["ori_path"] = norm
                            else:
                                out["thumb_path"] = norm
                            out["variant"] = vtag
                            return out

    if out["thumb_path"]:
        out["local_path"] = out["thumb_path"]
    return out

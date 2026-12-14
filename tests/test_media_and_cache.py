"""Synthetic unit tests for media resolution, per-DB WAL cache invalidation, and media filtering."""

from __future__ import annotations

import hashlib
import hmac as hmac_mod
import json
import os
import sqlite3
import struct
import sys
from datetime import datetime
from pathlib import Path

from Crypto.Cipher import AES

_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_ROOT / "server"))

from crypto_vfs import (  # noqa: E402
    HEADER_OFFSET,
    PAGE_SZ,
    RESERVE_SZ,
    SALT_SZ,
    discover_qqnt_db_dir,
    resolve_keys_cache_path,
)
from mcp_server import QQMCPServer  # noqa: E402
from media_resolver import clean_ntos_path, resolve_qqnt_image  # noqa: E402
from proto_40800 import decode_40800  # noqa: E402
from qq_store import QQReadonlyStore  # noqa: E402


def _enc_varint(v: int) -> bytes:
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _pb_varint(field: int, val: int) -> bytes:
    return _enc_varint((field << 3) | 0) + _enc_varint(val)


def _pb_bytes(field: int, val: bytes) -> bytes:
    return _enc_varint((field << 3) | 2) + _enc_varint(len(val)) + val


def _encrypt_db(plain_db: Path, out_db: Path, enc_key: bytes, salt: bytes) -> None:
    hmac_key = hashlib.pbkdf2_hmac("sha512", enc_key, bytes(b ^ 0x3A for b in salt), 2, dklen=32)
    raw = plain_db.read_bytes()
    assert len(raw) % PAGE_SZ == 0
    total_pages = len(raw) // PAGE_SZ
    out = bytearray(b"SQLite header 3\x00QQ_NT DB".ljust(HEADER_OFFSET, b"\x00"))
    for pgno in range(1, total_pages + 1):
        pg = bytearray(raw[(pgno - 1) * PAGE_SZ : pgno * PAGE_SZ])
        if pgno == 1:
            pg[20] = RESERVE_SZ
            content = bytes(pg[SALT_SZ : PAGE_SZ - RESERVE_SZ])
        else:
            content = bytes(pg[: PAGE_SZ - RESERVE_SZ])
        iv = hashlib.sha256(f"iv-{pgno}".encode()).digest()[:16]
        enc = AES.new(enc_key, AES.MODE_CBC, iv).encrypt(content)
        mac_tail = hmac_mod.new(hmac_key, enc + iv + struct.pack("<I", pgno), hashlib.sha1).digest()
        reserve = iv + mac_tail + (b"\x00" * 12)
        out.extend((salt + enc + reserve) if pgno == 1 else (enc + reserve))
    out_db.write_bytes(bytes(out))


def _make_plain_sqlite(path: Path, stmts: list[str]) -> None:
    if path.exists():
        path.unlink()
    conn = sqlite3.connect(str(path))
    conn.execute(f"PRAGMA page_size = {PAGE_SZ}")
    conn.execute("PRAGMA journal_mode = DELETE")
    conn.execute("CREATE TABLE _tmp_res(x INTEGER)")
    conn.execute("DROP TABLE _tmp_res")
    conn.commit()
    conn.close()
    raw = bytearray(path.read_bytes())
    raw[20] = RESERVE_SZ
    struct.pack_into(">H", raw, 105, PAGE_SZ - RESERVE_SZ)
    path.write_bytes(bytes(raw))
    conn = sqlite3.connect(str(path))
    for s in stmts:
        conn.execute(s)
    conn.commit()
    conn.close()


def _make_img_blob(
    *,
    md5_hex: str,
    file_name: str = "",
    width: int = 800,
    height: int = 600,
    file_size: int = 123456,
    explicit_path: str = "",
    thumb_hint: str = "",
    text: str = "",
) -> bytes:
    segs: list[bytes] = []
    if text:
        segs.append(_pb_bytes(40800, _pb_varint(45002, 1) + _pb_bytes(45101, text.encode())))
    img_fields = (
        _pb_varint(45002, 2)
        + _pb_bytes(45406, bytes.fromhex(md5_hex))
        + _pb_bytes(45402, (file_name or f"{md5_hex}.jpg").encode())
        + _pb_varint(45405, file_size)
        + _pb_varint(45411, width)
        + _pb_varint(45412, height)
    )
    if explicit_path:
        img_fields += _pb_bytes(45403, explicit_path.encode())
    if thumb_hint:
        img_fields += _pb_bytes(45954, thumb_hint.encode())
    segs.append(_pb_bytes(40800, img_fields))
    return b"".join(segs)


def test_proto_40800_decodes_media_without_path_pollution() -> None:
    md5 = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
    blob = _make_img_blob(
        md5_hex=md5,
        file_name="SAMPLE.png",
        width=1280,
        height=720,
        explicit_path=r"::NTOS::Pic\2026-12\Ori\sample.png",
        text="看图 ",
    )
    # Add system face (/惊讶), video file, and merged forward XML
    blob += _pb_bytes(40800, _pb_varint(45002, 6) + _pb_bytes(47602, "/惊讶".encode()))
    blob += _pb_bytes(
        40800,
        _pb_varint(45002, 5) + _pb_bytes(45402, b"clip.mp4") + _pb_varint(45405, 9999),
    )
    blob += _pb_bytes(
        40800,
        _pb_varint(45002, 99) + _pb_bytes(47901, b"<msg><title>Chat Log</title><summary>3 msgs</summary></msg>"),
    )

    dec = decode_40800(blob)
    assert "path=" not in dec["text"]
    assert "[图片#1 1280x720]" in dec["text"]
    assert "/惊讶" in dec["text"]
    assert "[视频:clip.mp4]" in dec["text"]
    assert "[合并转发: Chat Log | 3 msgs]" in dec["text"]
    assert len(dec["images"]) == 1
    assert dec["images"][0]["md5"] == md5
    assert dec["images"][0]["width"] == 1280
    assert len(dec["files"]) == 1
    assert dec["files"][0]["kind"] == "video"


def test_media_resolver_o1_paths_and_priority(tmp_path: Path) -> None:
    nt_data = tmp_path / "nt_data"
    ym = datetime.fromtimestamp(1760000000).strftime("%Y-%m")
    ori_dir = nt_data / "Pic" / ym / "Ori"
    thumb_tmp_dir = nt_data / "Pic" / ym / "ThumbTemp"
    emoji_dir = nt_data / "Emoji" / "emoji-recv" / ym / "Thumb"
    ori_dir.mkdir(parents=True)
    thumb_tmp_dir.mkdir(parents=True)
    emoji_dir.mkdir(parents=True)

    md5_ori = "11111111111111111111111111111111"
    (ori_dir / f"{md5_ori}.jpg").write_bytes(b"ori")
    res_ori = resolve_qqnt_image(nt_data, {"md5": md5_ori, "width": 800}, ts_sec=1760000000)
    assert res_ori["variant"] == "ori"
    assert res_ori["local_path"].endswith(f"{md5_ori}.jpg")
    assert "remote_url" not in res_ori

    md5_thumb = "22222222222222222222222222222222"
    (thumb_tmp_dir / f"{md5_thumb}_720.png").write_bytes(b"thumb")
    res_th = resolve_qqnt_image(nt_data, {"md5": md5_thumb, "file_name": f"{md5_thumb}.png"}, ts_sec=1760000000)
    assert res_th["variant"] == "thumb_720"
    assert res_th["local_path"].endswith(f"{md5_thumb}_720.png")

    md5_emo = "33333333333333333333333333333333"
    (emoji_dir / f"{md5_emo}_0.gif").write_bytes(b"gif")
    res_em = resolve_qqnt_image(nt_data, {"md5": md5_emo}, ts_sec=1760000000)
    assert res_em["variant"] == "emoji_thumb"
    assert res_em["local_path"].endswith(f"{md5_emo}_0.gif")

    assert clean_ntos_path(r"::NTOS::Pic\test.jpg", nt_data).endswith("test.jpg")


def test_per_uin_key_path_and_discovery(tmp_path: Path, monkeypatch) -> None:
    acc1 = tmp_path / "100001" / "nt_qq" / "nt_db"
    acc2 = tmp_path / "100002" / "nt_qq" / "nt_db"
    acc1.mkdir(parents=True)
    acc2.mkdir(parents=True)
    (acc1 / "nt_msg.db").write_bytes(b"x" * 100)
    (acc2 / "nt_msg.db").write_bytes(b"x" * 200)

    state_dir = tmp_path / "state"
    state_dir.mkdir()
    p_per_uin = resolve_keys_cache_path(acc1, state_dir)
    assert p_per_uin.name == "keys_100001.json"

    legacy = state_dir / "all_keys.json"
    legacy.write_text("{}", encoding="utf-8")
    assert resolve_keys_cache_path(acc1, state_dir) == legacy
    p_per_uin.write_text("{}", encoding="utf-8")
    assert resolve_keys_cache_path(acc1, state_dir) == p_per_uin

    monkeypatch.setenv("QQNT_UIN", "100001")
    monkeypatch.delenv("QQNT_DB_DIR", raising=False)
    # Explicit directory containing account dir works
    assert discover_qqnt_db_dir(str(tmp_path / "100001")) == acc1


def _build_synthetic_store_env(tmp_path: Path) -> tuple[Path, Path, dict[str, bytes]]:
    uin_root = tmp_path / "555666"
    db_dir = uin_root / "nt_qq" / "nt_db"
    nt_data = uin_root / "nt_qq" / "nt_data"
    state_dir = tmp_path / "state"
    db_dir.mkdir(parents=True)
    state_dir.mkdir()

    ym = "2026-12"
    pic_ori = nt_data / "Pic" / ym / "Ori"
    pic_ori.mkdir(parents=True)

    ts1 = int(datetime(2026, 12, 10, 12, 0, 0).timestamp())
    ts2 = int(datetime(2026, 12, 10, 12, 5, 0).timestamp())
    ts3 = int(datetime(2026, 12, 10, 12, 10, 0).timestamp())

    md5_big = "44444444444444444444444444444444"
    md5_small = "55555555555555555555555555555555"
    (pic_ori / f"{md5_big}.jpg").write_bytes(b"big-image")
    # Leave md5_small uncached on disk intentionally

    plain_msg = tmp_path / "plain_msg.db"
    _make_plain_sqlite(
        plain_msg,
        [
            'CREATE TABLE recent_contact_v3_table ("40010" INTEGER, "40020" TEXT, "40021" INTEGER, "40027" INTEGER, "40030" INTEGER, "40050" INTEGER, "40090" BLOB, "40093" BLOB, "40800" BLOB)',
            'CREATE TABLE c2c_msg_table ("40001" INTEGER PRIMARY KEY, "40011" INTEGER, "40013" INTEGER, "40020" TEXT, "40021" TEXT, "40027" INTEGER, "40030" TEXT, "40033" INTEGER, "40050" INTEGER, "40090" BLOB, "40093" BLOB, "40800" BLOB)',
            'CREATE TABLE group_msg_table ("40001" INTEGER PRIMARY KEY, "40003" INTEGER, "40011" INTEGER, "40013" INTEGER, "40020" TEXT, "40021" TEXT, "40027" INTEGER, "40030" TEXT, "40033" INTEGER, "40050" INTEGER, "40058" INTEGER, "40090" BLOB, "40093" BLOB, "40800" BLOB)',
            f"INSERT INTO recent_contact_v3_table VALUES (2, '90001', 90001, 90001, 90001, {ts3}, X'4731', X'4731', X'')",
            f"INSERT INTO group_msg_table VALUES (1, 1, 2, 0, 'u_alice', 'u_alice', 90001, '90001', 10001, {ts1}, {ts1}, X'', X'', X'')",
            f"INSERT INTO group_msg_table VALUES (2, 2, 2, 0, 'u_alice', 'u_alice', 90001, '90001', 10001, {ts2}, {ts2}, X'', X'', X'')",
            f"INSERT INTO group_msg_table VALUES (3, 3, 2, 0, 'u_alice', 'u_alice', 90001, '90001', 10001, {ts3}, {ts3}, X'', X'', X'')",
        ],
    )
    conn = sqlite3.connect(str(plain_msg))
    txt_blob = _pb_bytes(40800, _pb_varint(45002, 1) + _pb_bytes(45101, "纯文字消息".encode()))
    big_blob = _make_img_blob(md5_hex=md5_big, width=1024, height=768, text="大图")
    small_blob = _make_img_blob(md5_hex=md5_small, width=120, height=120, text="小表情")
    conn.execute('UPDATE group_msg_table SET "40800"=? WHERE "40001"=1', (txt_blob,))
    conn.execute('UPDATE group_msg_table SET "40800"=? WHERE "40001"=2', (big_blob,))
    conn.execute('UPDATE group_msg_table SET "40800"=? WHERE "40001"=3', (small_blob,))
    conn.commit()
    conn.close()

    plain_prof = tmp_path / "plain_prof.db"
    _make_plain_sqlite(
        plain_prof,
        [
            'CREATE TABLE profile_info_v6 ("1000" TEXT, "1002" INTEGER, "20002" BLOB, "20009" BLOB)',
            "INSERT INTO profile_info_v6 VALUES ('u_alice', 10001, X'416c696365', X'')",
        ],
    )

    plain_grp = tmp_path / "plain_grp.db"
    _make_plain_sqlite(
        plain_grp,
        [
            'CREATE TABLE group_list ("60001" INTEGER, "60007" BLOB)',
            'CREATE TABLE group_member3_fts ("60001" INTEGER, "1002" INTEGER, "1000" TEXT, "64003" BLOB, "20002" BLOB)',
            "INSERT INTO group_list VALUES (90001, X'5465737447726f7570')",
            "INSERT INTO group_member3_fts VALUES (90001, 10001, 'u_alice', X'436172644f6c64', X'416c696365')",
        ],
    )

    keys_meta: dict[str, dict[str, str]] = {}
    keys_raw: dict[str, bytes] = {}
    for db_name, src in (("nt_msg.db", plain_msg), ("profile_info.db", plain_prof), ("group_info.db", plain_grp)):
        ek = hashlib.sha256(db_name.encode()).digest()
        sl = hashlib.md5(db_name.encode()).digest()
        _encrypt_db(src, db_dir / db_name, ek, sl)
        keys_meta[db_name] = {"enc_key": ek.hex(), "salt": sl.hex()}
        keys_raw[db_name] = ek

    (state_dir / "keys_555666.json").write_text(json.dumps(keys_meta), encoding="utf-8")
    return db_dir, state_dir, keys_raw


def test_media_query_and_per_db_wal_cache_invalidation(tmp_path: Path) -> None:
    db_dir, state_dir, keys_raw = _build_synthetic_store_env(tmp_path)
    store = QQReadonlyStore(data_dir=state_dir, db_dir=str(db_dir))
    try:
        # 1. Native media query filters
        res_all_media = store.query_messages(chats=["90001"], media_only=True, limit=10)
        assert res_all_media["returned"] == 2
        res_big = store.query_messages(chats=["90001"], min_image_width=400, only_cached_images=True, limit=10)
        assert res_big["returned"] == 1
        msg = res_big["messages"][0]
        assert msg["images"][0]["variant"] == "ori"
        assert msg["images"][0]["local_path"].endswith("44444444444444444444444444444444.jpg")

        # 2. Verify sidecar index path supports the exact same media filters
        store.build_sender_index(rebuild=True)
        res_idx = store.query_messages(senders=["10001"], min_image_width=400, only_cached_images=True, limit=10)
        assert res_idx["strategy"] == "sidecar_index"
        assert res_idx["returned"] == 1

        # 3. Verify independent WAL invalidation for group_map AND group_cards
        vfs, mconn, pconn, gconn, _ = store._open_dbs()
        assert store._load_group_map(gconn)["90001"] == "TestGroup"
        assert store._load_group_cards(gconn, group_code="90001")["10001"] == "CardOld"
        store._close_dbs(vfs, mconn, pconn, gconn)

        # Update group_info.db directly (group name + member card) while nt_msg.db stays untouched
        plain_grp2 = tmp_path / "plain_grp2.db"
        _make_plain_sqlite(
            plain_grp2,
            [
                'CREATE TABLE group_list ("60001" INTEGER, "60007" BLOB)',
                'CREATE TABLE group_member3_fts ("60001" INTEGER, "1002" INTEGER, "1000" TEXT, "64003" BLOB, "20002" BLOB)',
                "INSERT INTO group_list VALUES (90001, X'52656e616d656447726f7570')",
                "INSERT INTO group_member3_fts VALUES (90001, 10001, 'u_alice', X'436172644e6577', X'416c696365')",
            ],
        )
        _encrypt_db(plain_grp2, db_dir / "group_info.db", keys_raw["group_info.db"], hashlib.md5(b"group_info.db").digest())

        vfs2, mconn2, pconn2, gconn2, _ = store._open_dbs()
        assert store._load_group_map(gconn2)["90001"] == "RenamedGroup"
        assert store._load_group_cards(gconn2, group_code="90001")["10001"] == "CardNew"
        store._close_dbs(vfs2, mconn2, pconn2, gconn2)

        # 4. Verify MCP JSON-RPC schema and tool call passthrough
        srv = QQMCPServer(data_dir=state_dir, db_dir=str(db_dir))
        try:
            init_resp = srv.handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
            assert init_resp["result"]["serverInfo"]["version"] == "0.2.0"
            call_resp = srv.handle_request(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "qq_query_messages",
                        "arguments": {"chats": ["90001"], "min_image_width": 400, "only_cached_images": True},
                    },
                }
            )
            payload = json.loads(call_resp["result"]["content"][0]["text"])
            assert payload["data"]["returned"] == 1
        finally:
            if srv._store is not None:
                srv._store.close()
    finally:
        store.close()

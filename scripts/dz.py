#!/usr/bin/env python3
"""MARE DropZone command-line client."""

import argparse
import json
import os
from pathlib import Path
import sys

import httpx


def config():
    base = os.environ.get("DROPZONE_URL", "").rstrip("/")
    token = os.environ.get("DROPZONE_TOKEN", "")
    if not base:
        raise SystemExit("DROPZONE_URL is not set")
    return base, token


def client(require_token=True):
    base, token = config()
    headers = {}
    if require_token:
        if not token:
            raise SystemExit("DROPZONE_TOKEN is not set")
        headers["Authorization"] = f"Bearer {token}"
    return base, httpx.Client(headers=headers, timeout=None, follow_redirects=True)


def show_json(response):
    try:
        payload = response.json()
    except Exception:
        response.raise_for_status()
        print(response.text)
        return
    if response.is_error:
        print(json.dumps(payload, indent=2), file=sys.stderr)
        raise SystemExit(1)
    print(json.dumps(payload, indent=2, default=str))


def cmd_health(_args):
    base, c = client(require_token=False)
    with c:
        show_json(c.get(f"{base}/api/v1/health"))


def cmd_upload(args):
    path = Path(args.path)
    base, c = client()
    with path.open("rb") as fh, c:
        response = c.post(
            f"{base}/api/v1/files",
            files={"sample": (path.name, fh, "application/octet-stream")},
        )
        show_json(response)


def cmd_files(args):
    base, c = client()
    with c:
        show_json(c.get(f"{base}/api/v1/files", params={"q": args.query, "limit": args.limit}))


def cmd_info(args):
    base, c = client()
    with c:
        show_json(c.get(f"{base}/api/v1/files/{args.identifier}"))


def cmd_download(args):
    base, c = client()
    with c:
        info = c.get(f"{base}/api/v1/files/{args.identifier}")
        if info.is_error:
            show_json(info)
        meta = info.json()
        output = Path(args.output or (meta["original_filename"] + ".zip" if meta.get("is_archived") else meta["original_filename"]))
        with c.stream("GET", f"{base}/api/v1/files/{args.identifier}/download") as response:
            response.raise_for_status()
            with output.open("wb") as fh:
                for chunk in response.iter_bytes():
                    fh.write(chunk)
        print(output)
        if meta.get("is_archived") and meta.get("archive_password"):
            print(f"Archive password: {meta['archive_password']}")


def cmd_delete(args):
    base, c = client()
    with c:
        show_json(c.delete(f"{base}/api/v1/files/{args.identifier}"))


def cmd_paste(args):
    if args.path == "-":
        content = sys.stdin.read()
        default_title = "stdin"
    else:
        path = Path(args.path)
        content = path.read_text(encoding="utf-8")
        default_title = path.name
    base, c = client()
    with c:
        show_json(c.post(f"{base}/api/v1/pastes", json={
            "title": args.title or default_title,
            "syntax": args.syntax,
            "content": content,
        }))


def cmd_pastes(args):
    base, c = client()
    with c:
        show_json(c.get(f"{base}/api/v1/pastes", params={"q": args.query, "limit": args.limit}))


def cmd_paste_get(args):
    base, c = client()
    with c:
        if args.raw:
            response = c.get(f"{base}/api/v1/pastes/{args.paste_id}/raw")
            response.raise_for_status()
            print(response.text, end="")
        else:
            show_json(c.get(f"{base}/api/v1/pastes/{args.paste_id}"))


def cmd_paste_delete(args):
    base, c = client()
    with c:
        show_json(c.delete(f"{base}/api/v1/pastes/{args.paste_id}"))


def build_parser():
    parser = argparse.ArgumentParser(prog="dz", description="MARE DropZone CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("health")
    p.set_defaults(func=cmd_health)

    p = sub.add_parser("upload")
    p.add_argument("path")
    p.set_defaults(func=cmd_upload)

    p = sub.add_parser("files")
    p.add_argument("--query", "-q", default="")
    p.add_argument("--limit", type=int, default=100)
    p.set_defaults(func=cmd_files)

    p = sub.add_parser("info")
    p.add_argument("identifier", help="file UUID, MD5, SHA-1, or SHA-256")
    p.set_defaults(func=cmd_info)

    p = sub.add_parser("download")
    p.add_argument("identifier", help="file UUID, MD5, SHA-1, or SHA-256")
    p.add_argument("--output", "-o")
    p.set_defaults(func=cmd_download)

    p = sub.add_parser("delete")
    p.add_argument("identifier")
    p.set_defaults(func=cmd_delete)

    p = sub.add_parser("paste")
    p.add_argument("path", help="UTF-8 text file or - for stdin")
    p.add_argument("--title")
    p.add_argument("--syntax", default="text")
    p.set_defaults(func=cmd_paste)

    p = sub.add_parser("pastes")
    p.add_argument("--query", "-q", default="")
    p.add_argument("--limit", type=int, default=100)
    p.set_defaults(func=cmd_pastes)

    p = sub.add_parser("paste-get")
    p.add_argument("paste_id")
    p.add_argument("--raw", action="store_true")
    p.set_defaults(func=cmd_paste_get)

    p = sub.add_parser("paste-delete")
    p.add_argument("paste_id")
    p.set_defaults(func=cmd_paste_delete)
    return parser


def main():
    args = build_parser().parse_args()
    try:
        args.func(args)
    except httpx.HTTPStatusError as exc:
        try:
            print(json.dumps(exc.response.json(), indent=2), file=sys.stderr)
        except Exception:
            print(str(exc), file=sys.stderr)
        raise SystemExit(1)


if __name__ == "__main__":
    main()

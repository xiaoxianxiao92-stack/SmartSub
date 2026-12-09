#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Download Mihomo reliably, using the Actions token for GitHub API asset access."""
import argparse
import gzip
import json
import os
import shutil
import stat
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
import zipfile

API_URL = 'https://api.github.com/repos/MetaCubeX/mihomo/releases'
TOKEN = os.getenv('GITHUB_TOKEN') or os.getenv('GH_TOKEN')


def _request(url, accept='application/vnd.github+json'):
    headers = {'User-Agent': 'SmartSub-Mihomo-downloader/1.0', 'Accept': accept}
    if TOKEN:
        headers['Authorization'] = f'Bearer {TOKEN}'
    return urllib.request.Request(url, headers=headers)


def _open_with_retry(url, accept='application/vnd.github+json'):
    last_error = None
    for attempt in range(5):
        try:
            return urllib.request.urlopen(_request(url, accept), timeout=60)
        except urllib.error.HTTPError as exc:
            last_error = exc
            # GitHub's primary/secondary rate limits may clear after Retry-After.
            wait = int(exc.headers.get('Retry-After', '0') or 0)
            if exc.code not in (403, 429, 500, 502, 503, 504):
                raise
            time.sleep(min(wait if wait else 2 ** attempt, 30))
        except (urllib.error.URLError, TimeoutError) as exc:
            last_error = exc
            time.sleep(min(2 ** attempt, 20))
    raise SystemExit(f'Mihomo download failed after retries: {last_error}')


def _download_json(url):
    with _open_with_retry(url) as resp:
        return json.loads(resp.read().decode('utf-8'))


def _download_file(url, path, asset_api_url=None):
    # Prefer the release asset API with octet-stream + token; fall back to CDN URL.
    candidates = [asset_api_url, url] if asset_api_url else [url]
    last_error = None
    for candidate in candidates:
        try:
            with _open_with_retry(candidate, 'application/octet-stream') as resp, open(path, 'wb') as f:
                shutil.copyfileobj(resp, f)
            if os.path.getsize(path) > 0:
                return
        except Exception as exc:
            last_error = exc
            if os.path.exists(path):
                os.remove(path)
    raise SystemExit(f'Could not download release asset via API/CDN: {last_error}')


def _pick_asset(release, keyword):
    for asset in release.get('assets', []):
        name = asset.get('name', '')
        if keyword in name and 'linux' in name and 'amd64' in name:
            return asset.get('browser_download_url'), asset.get('url')
    return None, None


def _find_binary(root):
    for dirpath, _, filenames in os.walk(root):
        for name in filenames:
            if name in ('mihomo', 'clash'):
                return os.path.join(dirpath, name)
    return None


def _extract_archive(archive_path, dest_dir):
    if archive_path.endswith(('.tar.gz', '.tgz')):
        with tarfile.open(archive_path, 'r:gz') as tar:
            tar.extractall(dest_dir)
    elif archive_path.endswith('.zip'):
        with zipfile.ZipFile(archive_path, 'r') as zf:
            zf.extractall(dest_dir)
    elif archive_path.endswith('.gz'):
        with gzip.open(archive_path, 'rb') as src, open(os.path.join(dest_dir, 'mihomo'), 'wb') as dst:
            shutil.copyfileobj(src, dst)


def _default_cache_dir():
    return os.path.join(os.path.expanduser('~'), '.cache', 'smartsub')


def _cache_path(cache_dir, version, arch):
    os.makedirs(cache_dir, exist_ok=True)
    return os.path.join(cache_dir, f'mihomo-{version}-{arch}')


def main():
    parser = argparse.ArgumentParser(description='Download Mihomo binary')
    parser.add_argument('--output', default='mihomo')
    parser.add_argument('--version', default='latest')
    parser.add_argument('--arch', default='linux-amd64')
    parser.add_argument('--cache-dir', default=None)
    args = parser.parse_args()

    output = os.path.abspath(args.output)
    if os.path.exists(output):
        print(output)
        return

    cache_dir = args.cache_dir or os.getenv('SMARTSUB_CACHE_DIR') or _default_cache_dir()
    cache_path = _cache_path(cache_dir, args.version, args.arch)
    if os.path.exists(cache_path):
        os.makedirs(os.path.dirname(output), exist_ok=True)
        shutil.copyfile(cache_path, output)
        os.chmod(output, os.stat(output).st_mode | stat.S_IEXEC)
        print(output)
        return

    release = _download_json(f'{API_URL}/latest') if args.version == 'latest' else next(
        (item for item in _download_json(API_URL) if item.get('tag_name') == args.version), None)
    if not release:
        raise SystemExit(f'Cannot find Mihomo release: {args.version}')

    url, asset_api_url = _pick_asset(release, args.arch)
    if not url:
        raise SystemExit(f'Cannot find asset for {args.arch}')

    with tempfile.TemporaryDirectory() as tmpdir:
        archive_name = os.path.basename(url)
        archive_path = os.path.join(tmpdir, archive_name)
        _download_file(url, archive_path, asset_api_url)
        if archive_name.endswith(('.tar.gz', '.tgz', '.zip', '.gz')):
            _extract_archive(archive_path, tmpdir)
            binary = _find_binary(tmpdir)
            if not binary:
                raise SystemExit('Mihomo binary not found in archive')
        else:
            binary = archive_path

        os.makedirs(os.path.dirname(output), exist_ok=True)
        shutil.copyfile(binary, output)
        os.chmod(output, os.stat(output).st_mode | stat.S_IEXEC)
        try:
            shutil.copyfile(output, cache_path)
            os.chmod(cache_path, os.stat(cache_path).st_mode | stat.S_IEXEC)
        except OSError:
            pass
    print(output)


if __name__ == '__main__':
    main()

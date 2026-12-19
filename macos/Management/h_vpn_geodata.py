"""Versioned geodata downloads. Never changes a running router or system assets."""
from __future__ import annotations

from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import threading
import time

from engines import _read_regular, private_write
from subscription_catalog import fetch_subscription_bytes
from h_vpn_store import BASE as GEO_SOURCE_BASE
from h_vpn_store import HvpnError, private_json

FILES = ('geoip.dat', 'geosite.dat')
MAX_FILE = 100 * 1024 * 1024
RETRY_SECONDS = 15 * 60
VERSION = re.compile(r'[a-f0-9]{64}\Z')


class GeoDataUpdater:
    def __init__(self, root, directory, *, downloader=None, validator=None, clock=None):
        self.root, self.directory = Path(root), Path(directory)
        self.downloader = downloader or (lambda url: fetch_subscription_bytes(url, max_body=MAX_FILE, timeout=45))
        self.validator = validator or self._validate
        self.clock = clock or time.time
        self.lock = threading.RLock()
        self.updating = False
        self.write_failed = False
        self.metadata = {}
        try:
            raw = json.loads(_read_regular(self.directory / 'status.json', 65536))
            if isinstance(raw, dict):
                for name in ('checkedAt', 'updatedAt', 'attemptedAt', 'failedAt'):
                    value = raw.get(name)
                    if type(value) is int and 0 < value < 10**14:
                        self.metadata[name] = value
                if VERSION.fullmatch(str(raw.get('version', ''))) and self._valid_files(raw.get('files')):
                    self.metadata.update(version=raw['version'], files={name: {key: value[key] for key in ('sha256', 'size')}
                                                                        for name, value in raw['files'].items()})
                if raw.get('error') in {'download', 'validation', 'storage'}:
                    self.metadata['error'] = raw['error']
        except (OSError, ValueError):
            pass

    @staticmethod
    def _valid_files(files):
        return isinstance(files, dict) and set(files) == set(FILES) and all(
            isinstance(value, dict) and VERSION.fullmatch(str(value.get('sha256', '')))
            and type(value.get('size')) is int and 0 < value['size'] <= MAX_FILE for value in files.values())

    def _now(self):
        return round(self.clock() * 1000)

    def _next(self, hours):
        checked, attempted = self.metadata.get('checkedAt', 0), self.metadata.get('attemptedAt', 0)
        if self.metadata.get('error') and attempted >= checked:
            return max(attempted, self.metadata.get('failedAt', 0)) + min(RETRY_SECONDS, hours * 3600) * 1000
        return checked + hours * 3600 * 1000 if checked else 0

    def due(self, hours):
        with self.lock:
            return not self.updating and self._now() >= self._next(hours)

    def current(self):
        with self.lock:
            version = self.metadata.get('version')
            if not version:
                return None
            folder = self.directory / 'versions' / version
            return {'version': version, 'directory': str(folder),
                    'files': {name: value['sha256'] for name, value in self.metadata['files'].items()}}

    def snapshot(self, hours, *, active_version=None, service_ready=None):
        with self.lock:
            return {**deepcopy(self.metadata), 'updating': self.updating, 'writeFailed': self.write_failed,
                    'nextCheckAt': self._next(hours) or None, 'intervalHours': hours,
                    'activeVersion': active_version,
                    'pending': bool(self.metadata.get('version') and self.metadata['version'] != active_version),
                    'serviceReady': service_ready}

    def _save(self):
        try:
            private_json(self.directory / 'status.json', self.metadata)
            self.write_failed = False
        except OSError:
            self.write_failed = True
            raise

    def refresh(self, catalog, *, pinned_versions=()):
        with self.lock:
            if self.updating:
                raise HvpnError('Обновление GeoIP/GeoSite уже выполняется')
            self.updating = True
            self.metadata['attemptedAt'] = self._now()
            previous = deepcopy(self.metadata)
        stage = None
        error_code = 'storage'
        try:
            versions = self.directory / 'versions'
            versions.mkdir(parents=True, exist_ok=True, mode=0o700)
            os.chmod(self.directory, 0o700)
            os.chmod(versions, 0o700)
            stage = Path(tempfile.mkdtemp(prefix='stage-', dir=versions))
            files = {}
            for name in FILES:
                error_code = 'download'
                data = self.downloader(GEO_SOURCE_BASE + name)
                if not isinstance(data, bytes) or not 0 < len(data) <= MAX_FILE:
                    raise ValueError('invalid download')
                error_code = 'storage'
                private_write(stage / name, data)
                files[name] = {'sha256': hashlib.sha256(data).hexdigest(), 'size': len(data)}
            error_code = 'validation'
            self.validator(stage, catalog)
            version = hashlib.sha256(''.join(files[name]['sha256'] for name in FILES).encode()).hexdigest()
            target = versions / version
            error_code = 'storage'
            if target.exists():
                # Reuse an unchanged immutable version only after verifying it.
                if target.is_symlink() or any(hashlib.sha256(_read_regular(target / name, MAX_FILE)).hexdigest()
                                              != files[name]['sha256'] for name in FILES):
                    raise ValueError('invalid cached version')
            else:
                stage.rename(target)
                stage = None
            changed = previous.get('version') != version
            with self.lock:
                self.metadata = {'version': version, 'files': files, 'checkedAt': self._now(),
                                 'attemptedAt': self.metadata['attemptedAt'],
                                 'updatedAt': self._now() if changed else previous.get('updatedAt', self._now())}
                self._save()
            keep = {version, previous.get('version'), *pinned_versions}
            for folder in versions.iterdir():
                if VERSION.fullmatch(folder.name) and folder.name not in keep and not folder.is_symlink():
                    shutil.rmtree(folder, ignore_errors=True)
            return {'fileCount': 2, 'changedCount': sum(previous.get('files', {}).get(name, {}).get('sha256') != files[name]['sha256'] for name in FILES)}
        except Exception:
            with self.lock:
                self.metadata = {**previous, 'failedAt': self._now(), 'error': error_code}
                try:
                    self._save()
                except OSError:
                    pass
            messages = {'download': 'Не удалось загрузить GeoIP/GeoSite по HTTPS. Сохранены прежние базы.',
                        'validation': 'Xray отклонил новые GeoIP/GeoSite. Сохранены прежние базы.',
                        'storage': 'Не удалось сохранить GeoIP/GeoSite. Сохранены прежние базы.'}
            raise HvpnError(messages[error_code]) from None
        finally:
            if stage is not None:
                shutil.rmtree(stage, ignore_errors=True)
            with self.lock:
                self.updating = False

    def _validate(self, folder, catalog):
        executable = str(self.root / 'xray')
        if not executable:
            raise ValueError('missing validator')
        categories = {'geoip:ru', 'geosite:category-ru'}
        for entry in catalog:
            if entry.get('kind') in {'geoip', 'geosite'} and entry.get('sourceUrl', '') in {
                    '', GEO_SOURCE_BASE + entry['kind'] + '.dat'}:
                categories.add(entry['kind'] + ':' + entry['code'])
        rules = [{'type': 'field', 'outboundTag': 'validation',
                  'ip' if category.startswith('geoip:') else 'domain': [category]} for category in sorted(categories)]
        path = folder / 'validate.json'
        private_write(path, json.dumps({'log': {'loglevel': 'none'}, 'inbounds': [],
            'outbounds': [{'protocol': 'blackhole', 'tag': 'validation'}], 'routing': {'rules': rules}}).encode())
        try:
            result = subprocess.run([executable, 'run', '-test', '-config', str(path)],
                env={'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'XRAY_LOCATION_ASSET': str(folder)},
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=45, check=False)
            if result.returncode:
                raise ValueError('invalid geodata')
        finally:
            path.unlink(missing_ok=True)

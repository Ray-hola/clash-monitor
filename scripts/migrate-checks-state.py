#!/usr/bin/python3
"""Copy only this app's old diagnostic preferences; leave all WebKit stores intact."""
import json
import os
import pathlib
import sqlite3
import tempfile

KEYS = ('cfc-checks-page', 'cfc-checks-theme', 'cfc-checks-results')


def migrate(home):
    folder = home / 'Library/Application Support/ClashForClaude'
    target = folder / 'checks-state.json'
    if target.exists():
        return
    store = home / 'Library/WebKit/local.clashforclaude.checks/WebsiteData/Default'
    values = {}
    if store.exists():
        for path in sorted(store.rglob('localstorage.sqlite3'), key=lambda p: p.stat().st_mtime):
            try:
                with sqlite3.connect(path.as_uri() + '?mode=ro', uri=True) as db:
                    for key, value in db.execute('SELECT key,value FROM ItemTable WHERE key IN (?,?,?)', KEYS):
                        if isinstance(value, bytes):
                            value = value.decode('utf-16-le')
                        if isinstance(value, str):
                            values[key] = value
            except (OSError, sqlite3.Error, UnicodeError):
                continue
    encoded = json.dumps(values, ensure_ascii=False).encode()
    if not values or len(encoded) > 1048576:
        return
    folder.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix='.checks-migrate-', dir=folder)
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(encoded)
            f.flush()
            os.fsync(f.fileno())
        try:
            os.link(name, target)  # Never replace a newer cache created by the running app.
        except FileExistsError:
            pass
    finally:
        os.unlink(name)


if __name__ == '__main__':
    migrate(pathlib.Path.home())

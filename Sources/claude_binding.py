"""Opt-in binding of the Guixu Claude links. Never edit signed binary contents."""
import contextlib
import ctypes
import json
import os
from pathlib import Path
import secrets


class Binding:
    def __init__(self, home, support):
        self.support = support
        self.record = support / 'claude-code-guixu.json'
        self.command = home / 'Applications/Clash Monitor.app/Contents/Resources/Claude Code.command'
        self.native = home / '.quixu/cli-packages/claude/node_modules/.bin/claude'
        self.package = self.native.parent.parent / '@anthropic-ai/claude-code/bin/claude.exe'
        self.npm_target = Path('../@anthropic-ai/claude-code/bin/claude.exe')
        managed = home / '.quixu/bin/claude'
        self.links = {managed: self.native, home / '.local/bin/claude': managed}

    def targets(self):
        links = dict(self.links)
        if self.native.is_symlink() and os.readlink(self.native) in (str(self.npm_target), str(self.command)):
            links[self.native] = self.npm_target
        return links

    def binary(self):
        if self.native.is_symlink() and os.readlink(self.native) == str(self.command):
            return self.package
        return self.native

    def requested(self):
        return os.path.lexists(self.record)

    def receipt(self):
        # Never take a destination path from a file. Only these two original
        # symlinks and the installed application are valid replacement targets.
        return {'version': 1, 'original': {str(k): str(v) for k, v in self.links.items()}}

    def check(self):
        if self.record.is_symlink() or not self.record.is_file() or self.record.stat().st_size > 4096:
            raise ValueError('Claude Code 接入记录异常')
        if json.loads(self.record.read_text()) != self.receipt():
            raise ValueError('Claude Code 接入记录与本机不匹配')

    def connected(self):
        links = self.targets()
        # The CLI package itself may be inside a group-only execution directory.
        # When the npm link is already known we need no access to its contents.
        if self.native not in links and self.package.is_file():
            return False
        return all(link.is_symlink() and os.readlink(link) == str(self.command) for link in links)

    def validate(self, restoring=False):
        for link, original in self.links.items():
            if not link.is_symlink() or os.readlink(link) not in (str(original), str(self.command)):
                raise ValueError('Claude Code 入口已变更，保留现有文件')
        if not restoring and not (self.command.is_file() and os.access(self.command, os.X_OK)):
            raise ValueError('找不到已安装的 Claude Code 保护入口')

    def schedule(self):
        self.validate()
        if self.requested():
            self.check()
            return
        if any(os.readlink(link) != str(original) for link, original in self.links.items()):
            raise ValueError('Claude Code 原始链接与预期不符')
        self.support.mkdir(parents=True, exist_ok=True, mode=0o700)
        with self.record.open('x') as stream:
            os.fchmod(stream.fileno(), 0o600)
            json.dump(self.receipt(), stream)

    @staticmethod
    def replace_link(link, old, new):
        # RENAME_SWAP lets us check the displaced link and undo a concurrent
        # change without deleting a newly installed file.
        temp = link.with_name('.clash-claude-' + secrets.token_hex(12))
        swap = ctypes.CDLL(None, use_errno=True).renamex_np
        swap.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint32]
        swap.restype = ctypes.c_int
        def exchange():
            if swap(os.fsencode(temp), os.fsencode(link), 2):
                raise OSError(ctypes.get_errno(), 'Claude Code 链接切换失败')
        temp.symlink_to(new)
        try:
            exchange()
        except OSError:
            temp.unlink()
            raise
        if not temp.is_symlink() or os.readlink(temp) != str(old):
            exchange()
            temp.unlink()
            raise ValueError('Claude Code 链接在接入期间发生变化')
        temp.unlink()

    def apply(self, restoring=False):
        self.check()
        self.validate(restoring)
        changed = []
        try:
            for link, original in self.targets().items():
                old, new = (self.command, original) if restoring else (original, self.command)
                if os.readlink(link) != str(new):
                    self.replace_link(link, old, new)
                    changed.append((link, old, new))
            if restoring:
                self.record.unlink()
        except (ValueError, OSError):
            for link, old, new in reversed(changed):
                with contextlib.suppress(ValueError, OSError):
                    self.replace_link(link, new, old)
            raise

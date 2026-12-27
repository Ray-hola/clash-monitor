"""First-run diagnostics. Only the missing user-owned CLI shortcut may be created."""
import contextlib
import http.client
import os
from pathlib import Path
import plistlib
import re
import socket
import stat
import subprocess
import sys
from xml.parsers.expat import ExpatError

HERE = Path(__file__).resolve().parent
if __name__ == '__main__':
    sys.path.insert(0, str(HERE))
import santa_policy
DAEMON = 'com.northpolesec.santa.daemon'
EXTENSIONS = ['/usr/bin/systemextensionsctl', 'list', 'com.apple.system_extension.endpoint_security']


def shortcut(home, resources, *, create=False):
    """Do not replace an existing command or traverse redirected writable directories."""
    command = resources / 'Claude Code.command'
    if resources != home / 'Applications/Clash Monitor.app/Contents/Resources':
        return 'location'
    try:
        if (command.resolve(strict=True) != command or not command.is_file()
                or not os.access(command, os.X_OK)):
            return 'invalid'
        with contextlib.ExitStack() as stack:
            flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
            parent = os.open(home, flags)
            stack.callback(os.close, parent)
            for name in ('.local', 'bin'):
                if create:
                    with contextlib.suppress(FileExistsError):
                        os.mkdir(name, mode=0o755, dir_fd=parent)
                parent = os.open(name, flags, dir_fd=parent)
                stack.callback(os.close, parent)
                info = os.fstat(parent)
                if info.st_uid != os.getuid() or info.st_mode & 0o022:
                    return 'conflict'
            if create:
                with contextlib.suppress(FileExistsError):
                    os.symlink(command, 'claude-guard', dir_fd=parent)
            if not stat.S_ISLNK(os.stat('claude-guard', dir_fd=parent, follow_symlinks=False).st_mode):
                return 'conflict'
            return 'ok' if os.readlink('claude-guard', dir_fd=parent) == str(command) else 'conflict'
    except FileNotFoundError:
        return 'missing'
    except OSError:
        return 'conflict'


def extension_state(text):
    # Ignore the network extension and rows in a pending uninstall state.
    rows = [line for line in text.splitlines()
            if re.search(r'\bZMCG7MLDV9\s+' + re.escape(DAEMON) + r'\s+\(', line)]
    if any(re.match(r'^\s*\*\s+\*\s+', row) and row.rstrip().endswith('[activated enabled]')
           for row in rows):
        return 'enabled'
    if any('waiting for user' in row or 'waiting for the user' in row or
           'activated disabled' in row for row in rows):
        return 'pending'
    return 'unknown'


def santa():
    if not santa_policy.CTL.is_file():
        return 'missing'
    try:
        santa_policy.validate_tool()
    except (ValueError, OSError, subprocess.SubprocessError):
        return 'untrusted'
    state = 'unknown'
    try:
        result = subprocess.run(EXTENSIONS, capture_output=True, text=True, timeout=3,
                                env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'})
        if result.returncode == 0:
            state = extension_state(result.stdout)
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    if state == 'pending':
        return 'extension'
    try:
        data = santa_policy.status()
        rules = data['rule_types']
        if rules['binary_rules'] or rules['cdhash_rules']:
            return 'conflict'
    except santa_policy.PolicyConflict:
        return 'conflict'
    except (ValueError, TypeError, AttributeError, KeyError, OSError, subprocess.SubprocessError):
        # A stopped daemon can have several causes. Do not claim a TCC denial.
        return 'service' if state == 'enabled' else 'unknown'
    return 'ready'


def proxy(core, managed):
    """Check the real controller, validated route and local listener. No remote requests."""
    try:
        with contextlib.closing(core.UnixController(core.clash_controller_path())) as connection:
            connection.request('GET', '/configs')
            response = connection.getresponse()
            if response.status != 200 or len(response.read(65537)) > 65536:
                return 'controller'
    except (OSError, ValueError, http.client.HTTPException):
        return 'controller'
    if not managed and not os.access('/usr/bin/ruby', os.X_OK):
        return 'ruby'
    try:
        core.inspect_entry()
    except (PermissionError, FileNotFoundError):
        return 'config'
    except (OSError, ValueError, TypeError, KeyError, AttributeError,
            http.client.HTTPException, subprocess.SubprocessError):
        return 'route'
    port = core.managed_mihomo.PORT if managed else core.UPSTREAM_PORT
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.4)
            sock.connect(('127.0.0.1', port))
    except OSError:
        return 'listener'
    return 'ok'


def components(resources):
    """Check co-installed helpers without launching them or reading user profiles."""
    contents = resources.parent
    if not os.access(contents / 'MacOS/cfc-checks', os.X_OK):
        return False
    if not all((resources / 'ChecksWeb' / name).is_file()
               for name in ('index.html', 'checks.css', 'checks.js', 'targets.json')):
        return False
    try:
        info = plistlib.loads((contents / 'Info.plist').read_bytes())
        for name, identifier, binary in (
            ('Clash Monitor Checks', 'local.clashforclaude.checks', 'ClashForClaudeChecks'),
            ('Claude Gateway', 'local.clashforclaude.claude-entry', 'ClaudeGateway'),
        ):
            helper = contents.parents[1] / (name + '.app') / 'Contents'
            data = plistlib.loads((helper / 'Info.plist').read_bytes())
            if (data['CFBundleIdentifier'] != identifier or data['CFBundleExecutable'] != binary
                    or not os.access(helper / 'MacOS' / binary, os.X_OK)
                    or any(data[key] != info[key] for key in ('CFBundleShortVersionString', 'CFBundleVersion'))):
                return False
    except (OSError, ValueError, KeyError, TypeError, plistlib.InvalidFileException, ExpatError):
        return False
    return True


def inspect(core, *, configure=False):
    managed = core.managed_mihomo.selected()
    home = core.HOME
    cli = shortcut(home, HERE, create=configure)
    return dict(proxy=proxy(core, managed), managed=managed, cli=cli, santa=santa(),
                enrolled=santa_policy.configured(os.getuid()),
                desktopManaged=os.path.lexists(core.SUPPORT / 'DesktopUpdates/current'),
                checks=core.native is not None and components(HERE))


if __name__ == '__main__':
    import json
    if sys.argv[1:] != ['--inspect']:
        raise SystemExit('Expected --inspect')
    import guard
    print(json.dumps(inspect(guard), sort_keys=True))

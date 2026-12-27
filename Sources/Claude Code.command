#!/usr/bin/python3 -I
"""Terminal client for the protected, non-root Claude Code launcher."""
import contextlib
import errno
import fcntl
import os
import pathlib
import pty
import select
import signal
import socket
import sys
import termios
import tty

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import claude_cli as cli


@contextlib.contextmanager
def terminal(channel):
    with contextlib.ExitStack() as cleanup:
        def on(sig, handler):
            cleanup.callback(signal.signal, sig, signal.signal(sig, handler))

        def forward(sig, frame):
            with contextlib.suppress(OSError):
                channel.send(bytes([sig]))

        for sig in cli.SIGNALS:
            on(sig, forward)
        fds = [0, 1, 2]
        if not os.isatty(0) or not any(os.isatty(fd) for fd in (1, 2)):
            yield fds, None
            return
        master, slave = pty.openpty()
        cleanup.callback(os.close, master)
        cleanup.callback(os.close, slave)
        attrs = termios.tcgetattr(0)
        termios.tcsetattr(slave, termios.TCSANOW, attrs)

        def resize(*_):
            size = fcntl.ioctl(0, termios.TIOCGWINSZ, bytes(8))
            fcntl.ioctl(master, termios.TIOCSWINSZ, size)

        resize()
        on(signal.SIGWINCH, resize)
        cleanup.callback(termios.tcsetattr, 0, termios.TCSANOW, attrs)
        tty.setraw(0, termios.TCSANOW)
        yield [slave if os.isatty(fd) else fd for fd in fds], master


def copy_chunk(source, target):
    try:
        data = memoryview(os.read(source, 16384))
    except OSError as error:
        if error.errno == errno.EIO:
            return False
        raise
    if not data:
        return False
    while data:
        data = data[os.write(target, data):]
    return True


def communicate(channel, args):
    with terminal(channel) as (fds, master):
        mask = os.umask(0o077)
        os.umask(mask)
        socket.send_fds(channel, [b'C'], fds)
        cli.send(channel, cwd=os.getcwd(), env=dict(os.environ), args=args, pty=master is not None, mask=mask)
        channel.settimeout(None)
        if master is not None:
            output = 1 if os.isatty(1) else 2
            while True:
                ready = select.select([0, master, channel], [], [])[0]
                # Darwin can close the PTY before waitpid reports the exit code.
                if master in ready and not copy_chunk(master, output):
                    break
                if channel in ready:
                    while select.select([master], [], [], 0)[0]:
                        if not copy_chunk(master, output):
                            break
                    break
                if 0 in ready and not copy_chunk(0, master):
                    raise cli.Refused('终端连接已关闭')
        result = cli.receive(channel)
        if 'error' in result:
            raise cli.Refused(result['error'])
        return result['exit']


def main(args):
    if os.path.basename(sys.argv[0]) == 'Claude Code.command':
        os.chdir(cli.HOME)
        os.environ['PWD'] = os.getcwd()
    with cli.panel(b'code-status') as panel:
        status = cli.receive(panel)
    if not status.get('ok'):
        raise cli.Refused(status.get('error') or cli.UNAVAILABLE)
    pid = status['pid']
    with socket.socket(socket.AF_UNIX) as channel:
        channel.settimeout(5)
        channel.connect(cli.endpoint(pid))
        cli.check_peer(channel, pid, protected=True)
        return communicate(channel, args)


if __name__ == '__main__':
    try:
        sys.exit(main(sys.argv[1:]))
    except (OSError, KeyError, ValueError, TypeError, cli.Refused) as exc:
        print('claude-guard ·', str(exc) if isinstance(exc, cli.Refused) else cli.UNAVAILABLE, file=sys.stderr)
        sys.exit(125)

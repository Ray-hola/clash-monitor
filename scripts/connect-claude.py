#!/usr/bin/python3 -I
"""Opt in to protecting the Guixu Claude command on the next manual app start."""
import argparse
import os
from pathlib import Path
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'Sources'))
from claude_binding import Binding
from claude_cli import HOME, SUPPORT, Refused, executable


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('operation', choices=['schedule', 'status', 'restore'])
    args = parser.parse_args()
    if os.geteuid() == 0:
        raise ValueError('请使用当前登录用户运行')
    binding = Binding(HOME, SUPPORT)
    if args.operation == 'restore':
        if binding.requested():
            binding.apply(restoring=True)
        print('已取消本机 Claude Code 接入，普通入口不会自动获得保护')
        return
    if args.operation == 'schedule':
        if not (binding.command.parent / 'claude_binding.py').is_file():
            raise ValueError('请先安装支持本机接入的 Clash Monitor')
        print('已验证 Anthropic 签名', executable('', source=binding.binary()))
        binding.schedule()
    if not binding.requested():
        print('未设置本机接入')
        return
    binding.check()
    binding.validate()
    print('本机命令已指向保护入口' if binding.connected() else '等待下次手动启动 Clash Monitor 时接入')
    print('原始链接记录', binding.record)


if __name__ == '__main__':
    try:
        main()
    except (OSError, Refused, ValueError) as error:
        sys.exit(str(error))

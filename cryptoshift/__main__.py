import argparse
import json
from pathlib import Path
from . import __version__
from .scanner import cli as scanner_cli
from .core import rotation_demo
from .policy import audit
from .tls import tls_demo, signature_demo
from .inspect import cert_inventory, ssh_inventory


def main():
    parser = argparse.ArgumentParser(description='CryptoShift dependency scanner and migration lab')
    parser.add_argument('--version', action='version', version=f'CryptoShift {__version__}')
    sub = parser.add_subparsers(dest='command', required=True)
    scanner_cli.add_commands(sub)
    for command in ('rotate', 'tls', 'sign'):
        sub.add_parser(command)
    for command in ('certs', 'ssh-key'):
        sub.add_parser(command).add_argument('public_file', type=Path)
    inv = sub.add_parser('audit')
    inv.add_argument('inventory', type=Path)
    args = parser.parse_args()
    if args.command in ('scan', 'rules'):
        parser.exit(scanner_cli.run(args))
    try:
        if args.command == 'audit':
            result = audit(json.loads(args.inventory.read_text(encoding='utf-8')))
        elif args.command in ('certs', 'ssh-key'):
            result = (cert_inventory if args.command == 'certs' else ssh_inventory)(args.public_file.read_bytes())
        else:
            result = {'rotate':rotation_demo,'tls':tls_demo,'sign':signature_demo}[args.command]()
    except Exception as exc:
        if args.command in ('audit', 'certs', 'ssh-key'):
            parser.exit(1, 'Could not inspect the supplied input.\n')
        parser.exit(1, f'Lab failed: {exc}\n')
    print(json.dumps(result, indent=2))

if __name__ == '__main__':
    main()

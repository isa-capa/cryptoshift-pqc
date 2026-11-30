import argparse
import json
from pathlib import Path
from .core import rotation_demo
from .policy import audit
from .tls import tls_demo, signature_demo
from .inspect import cert_inventory, ssh_inventory


def main():
    parser = argparse.ArgumentParser(description='Synthetic crypto migration lab')
    sub = parser.add_subparsers(dest='command', required=True)
    for command in ('rotate', 'tls', 'sign'):
        sub.add_parser(command)
    for command in ('certs', 'ssh-key'):
        sub.add_parser(command).add_argument('public_file', type=Path)
    inv = sub.add_parser('audit')
    inv.add_argument('inventory', type=Path)
    args = parser.parse_args()
    try:
        if args.command == 'audit':
            result = audit(json.loads(args.inventory.read_text(encoding='utf-8')))
        elif args.command in ('certs', 'ssh-key'):
            result = (cert_inventory if args.command == 'certs' else ssh_inventory)(args.public_file.read_bytes())
        else:
            result = {'rotate':rotation_demo,'tls':tls_demo,'sign':signature_demo}[args.command]()
    except Exception as exc:
        parser.exit(1, f'Lab failed: {exc}\n')
    print(json.dumps(result, indent=2))

if __name__ == '__main__':
    main()

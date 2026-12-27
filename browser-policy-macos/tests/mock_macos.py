#!/usr/bin/env python3
"""Stand-ins for the macOS tools the scripts call. Each command is a link to this file."""
import os
import plistlib
import sys

name, args = os.path.basename(sys.argv[0]), sys.argv[1:]
env = os.environ.get


def load(path):
    with open(path, 'rb') as f:
        return plistlib.load(f)


def plutil():
    path = args[-1]
    try:
        data = load(path)
        if args[0] == '-convert':
            sys.stdout.write(plistlib.dumps(data).decode())
        elif args[0] == '-extract':
            value = data[args[1]]
            print(str(value).lower() if isinstance(value, bool) else value)
        elif args[0] == '-replace':
            kind, value = args[2], args[3]
            data[args[1]] = {'-string': str, '-integer': int, '-bool': lambda v: v == 'true'}[kind](value)
            with open(path, 'wb') as f:
                plistlib.dump(data, f)
    except Exception as error:
        sys.exit(f'{path}: {error}')


if name == 'uname':
    print(env('MOCK_ARCH', 'arm64') if args == ['-m'] else env('MOCK_OS', 'Darwin'))
elif name == 'id':
    print(env('MOCK_UID', '0'))
elif name == 'sw_vers':
    print('27.2.1')
elif name == 'sysctl':
    print(env('MOCK_TRANSLATED', '0'))
elif name == 'profiles':
    print('MDM enrollment: ' + env('MOCK_MDM', 'No'))
elif name == 'defaults':
    try:
        print(load(args[1] + '.plist')[args[2]])
    except (OSError, KeyError) as error:
        sys.exit(str(error))
elif name == 'file':
    with open(args[1]) as f:
        print(f.read())
elif name == 'install':  # install -d -o OWNER -g GROUP -m MODE DIR...
    for path in args[7:]:
        os.makedirs(path, exist_ok=True)
        os.chmod(path, int(args[6], 8))
elif name == 'chown':
    with open(os.path.join(os.environ['POLICY_TEST_ROOT'], '.chown.log'), 'a') as f:
        f.write(' '.join(args) + '\n')
elif name == 'plutil':
    plutil()
elif name == 'pgrep':
    sys.exit(1)
# killall and mdfind do nothing

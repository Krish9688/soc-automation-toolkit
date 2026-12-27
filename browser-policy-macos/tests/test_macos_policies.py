#!/usr/bin/env python3
"""Offline tests for the macOS browser policy scripts.

Runs the real Bash scripts against a fake filesystem root (POLICY_TEST_ROOT) with
mocked macOS tools from tests/mock_macos.py. Proves script logic only; it does not
prove macOS cfprefsd/defaults behaviour or browser enforcement.
Run: python3 -m unittest -v tests/test_macos_policies.py
"""
import os
import plistlib
import shutil
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
DEPLOY = os.path.join(HERE, '..', 'macos-browser-policies.sh')
REVERT = os.path.join(HERE, '..', 'macos-browser-policies-revert.sh')
MP = 'Library/Managed Preferences'
FF = 'Library/Preferences/org.mozilla.firefox.plist'


TOOLS = ('uname', 'id', 'sw_vers', 'sysctl', 'profiles', 'defaults', 'file', 'install', 'chown',
         'plutil', 'pgrep', 'killall', 'mdfind')


class PolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mockbin = tempfile.mkdtemp()
        cls.addClassCleanup(shutil.rmtree, cls.mockbin)
        for tool in TOOLS:
            os.symlink(os.path.join(HERE, 'mock_macos.py'), os.path.join(cls.mockbin, tool))

    def setUp(self):
        self.root = tempfile.mkdtemp()
        os.makedirs(os.path.join(self.root, 'Applications'))
        os.makedirs(os.path.join(self.root, 'Library', 'Preferences'))  # always present on macOS
        open(os.path.join(self.root, '.policy-test-root'), 'w').close()  # scripts honour POLICY_TEST_ROOT only with this

    def tearDown(self):
        shutil.rmtree(self.root)

    # ---------- helpers ----------
    def run_script(self, script, *args, **env_over):
        env = dict(os.environ, POLICY_TEST_ROOT=self.root,
                   PATH=self.mockbin + ':' + os.environ['PATH'])
        env.update(env_over)
        r = subprocess.run(['bash', script, *args], env=env, capture_output=True, text=True)
        if r.returncode == 0:
            # Pilot 2026-12-01: successful runs printed spurious ERR-trap lines.
            self.assertNotIn('Unexpected failure', r.stdout + r.stderr)
        return r

    def add_app(self, bundle, version, desc='Mach-O universal binary with 2 architectures: [x86_64] [arm64]',
                where='Applications'):
        app = os.path.join(self.root, where, bundle)
        os.makedirs(os.path.join(app, 'Contents', 'MacOS'))
        with open(os.path.join(app, 'Contents', 'Info.plist'), 'wb') as f:
            plistlib.dump({'CFBundleShortVersionString': version, 'CFBundleExecutable': 'bin'}, f)
        with open(os.path.join(app, 'Contents', 'MacOS', 'bin'), 'w') as f:
            f.write(desc)
        return app

    def plist(self, rel):
        with open(os.path.join(self.root, rel), 'rb') as f:
            return plistlib.load(f)

    def write_plist(self, rel, data):
        path = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'wb') as f:
            plistlib.dump(data, f)

    def tree(self):
        out = {}
        for d, _, files in os.walk(self.root):
            for n in files:
                p = os.path.join(d, n)
                with open(p, 'rb') as f:
                    out[os.path.relpath(p, self.root)] = (f.read(), os.stat(p).st_mode)
        return out

    # ---------- preflight ----------
    def test_refuses_non_macos(self):
        r = self.run_script(DEPLOY, '--apply', MOCK_OS='Linux')
        self.assertEqual(r.returncode, 2)

    def test_apply_requires_root(self):
        r = self.run_script(DEPLOY, '--apply', MOCK_UID='501')
        self.assertEqual(r.returncode, 1)
        self.assertFalse(os.path.exists(os.path.join(self.root, MP)))

    def test_unknown_option(self):
        self.assertEqual(self.run_script(DEPLOY, '--aply').returncode, 64)

    def test_audit_is_read_only_and_works_without_root(self):
        self.add_app('Google Chrome.app', '158.0.8127.88')
        before = self.tree()
        r = self.run_script(DEPLOY, MOCK_UID='501')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('AllowedDomainsForApps = <unset> (target example.com)', r.stdout)
        self.assertIn('Audit only; nothing was changed', r.stdout)
        self.assertEqual(before, self.tree())

    # ---------- apply ----------
    def test_apply_writes_expected_policies_and_types(self):
        self.add_app('Google Chrome.app', '158.0.8127.88')
        self.add_app('Microsoft Edge.app', '158.0.4370.45')
        r = self.run_script(DEPLOY, '--apply')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        chrome = self.plist(f'{MP}/com.google.Chrome.plist')
        self.assertEqual(chrome, {
            'AllowedDomainsForApps': 'example.com',
            'RestrictSigninToPattern': '^[^@]+@example\\.com$',  # one literal backslash
            'BrowserSignin': 1,
            'BrowserGuestModeEnabled': False,
        })
        self.assertIs(type(chrome['BrowserSignin']), int)
        self.assertIs(chrome['BrowserGuestModeEnabled'], False)
        edge = self.plist(f'{MP}/com.microsoft.Edge.plist')
        self.assertIs(edge['NonMicrosoftAccountSignInEnabled'], False)
        for dom in ('com.brave.Browser', 'com.vivaldi.Vivaldi', 'company.thebrowser.dia'):
            self.assertEqual(self.plist(f'{MP}/{dom}.plist'), {'AllowedDomainsForApps': 'example.com'})
        self.assertEqual(self.plist(FF), {'EnterprisePoliciesEnabled': True,
                                          'AllowedDomainsForApps': 'example.com'})
        self.assertFalse(os.path.exists(os.path.join(self.root, MP, 'com.apple.Safari.plist')))
        self.assertIn('[SUCCESS]', r.stdout)
        self.assertTrue(os.path.exists(os.path.join(self.root, 'Library/Logs/SecurityTeam/browser-policy.log')))

    def test_edge_version_gate(self):
        self.add_app('Microsoft Edge.app', '149.0.1.2')
        r = self.run_script(DEPLOY, '--apply')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertNotIn('NonMicrosoftAccountSignInEnabled', self.plist(f'{MP}/com.microsoft.Edge.plist'))
        self.assertIn("detected Edge '149.0.1.2'", r.stdout)

    def test_edge_missing_skips_gated_policy(self):
        r = self.run_script(DEPLOY, '--apply')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertNotIn('NonMicrosoftAccountSignInEnabled', self.plist(f'{MP}/com.microsoft.Edge.plist'))

    def test_unsupported_browsers_warn_only(self):
        for b in ('Safari.app', 'Opera.app', 'Arc.app'):
            self.add_app(b, '1.0')
        r = self.run_script(DEPLOY, '--apply')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        for label in ('Safari', 'Opera', 'Arc'):
            self.assertIn(f'[WARN] {label} is installed but has no local managed policy', r.stdout)
        self.assertIn('Warnings: 3', r.stdout)
        for dom in ('com.apple.Safari', 'com.operasoftware.Opera', 'company.thebrowser.Browser'):
            self.assertFalse(os.path.exists(os.path.join(self.root, MP, dom + '.plist')))

    def test_detection_user_applications_and_arch(self):
        self.add_app('Brave Browser.app', '1.80.1', desc='Mach-O 64-bit executable arm64', where='Users/alex/Applications')
        self.add_app('Firefox.app', '146.0', desc='Mach-O 64-bit executable x86_64')
        r = self.run_script(DEPLOY, MOCK_ARCH='x86_64', MOCK_TRANSLATED='1')
        self.assertIn('Brave 1.80.1 at /Users/alex/Applications/Brave Browser.app (binary: arm64)', r.stdout)
        self.assertIn('Firefox 146.0 at /Applications/Firefox.app (binary: x86_64)', r.stdout)
        self.assertIn('CPU arm64 (this shell runs under Rosetta)', r.stdout)
        self.assertIn('Chrome not installed', r.stdout)

    def test_mdm_enrolled_warns(self):
        r = self.run_script(DEPLOY, MOCK_MDM='Yes')
        self.assertIn('MDM-enrolled', r.stdout)

    def test_preserves_unrelated_keys_and_files(self):
        self.write_plist(f'{MP}/com.google.Chrome.plist', {'HomepageLocation': 'https://intranet.example',
                                                         'BrowserSignin': 2})
        self.write_plist(f'{MP}/com.apple.other.plist', {'X': 1})
        other = os.path.join(self.root, MP, 'com.apple.other.plist')
        os.chmod(other, 0o600)
        before = open(other, 'rb').read()
        r = self.run_script(DEPLOY, '--apply')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        chrome = self.plist(f'{MP}/com.google.Chrome.plist')
        self.assertEqual(chrome['HomepageLocation'], 'https://intranet.example')
        self.assertEqual(chrome['BrowserSignin'], 1)
        self.assertEqual(open(other, 'rb').read(), before)
        self.assertEqual(os.stat(other).st_mode & 0o777, 0o600)
        self.assertNotIn('com.apple.other', open(os.path.join(self.root, '.chown.log')).read())

    def test_second_apply_keeps_original_baseline(self):
        self.write_plist(f'{MP}/com.google.Chrome.plist', {'BrowserSignin': 2})
        self.assertEqual(self.run_script(DEPLOY, '--apply').returncode, 0)
        r = self.run_script(DEPLOY, '--apply')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        base = 'Library/Application Support/SecurityTeam/BrowserPolicy/baseline'
        self.assertEqual(self.plist(f'{base}/Library_Managed_Preferences_com.google.Chrome.plist'),
                         {'BrowserSignin': 2})
        manifest = open(os.path.join(self.root, base, 'manifest')).read().splitlines()
        self.assertEqual(len(manifest), len(set(manifest)))
        self.assertEqual(len(manifest), 6)  # chrome, edge, brave, vivaldi, dia, firefox
        audit = self.run_script(DEPLOY)
        self.assertNotIn('(target', audit.stdout)

    # ---------- revert ----------
    def test_revert_preview_then_apply_restores_exactly(self):
        self.write_plist(f'{MP}/com.google.Chrome.plist', {'HomepageLocation': 'https://intranet.example'})
        original = self.plist(f'{MP}/com.google.Chrome.plist')
        self.assertEqual(self.run_script(DEPLOY, '--apply').returncode, 0)
        before = self.tree()
        p = self.run_script(REVERT)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn('Would restore /Library/Managed Preferences/com.google.Chrome.plist', p.stdout)
        self.assertEqual(before, self.tree())
        r = self.run_script(REVERT, '--apply')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.plist(f'{MP}/com.google.Chrome.plist'), original)
        for dom in ('com.microsoft.Edge', 'com.brave.Browser', 'com.vivaldi.Vivaldi', 'company.thebrowser.dia'):
            self.assertFalse(os.path.exists(os.path.join(self.root, MP, dom + '.plist')))
        self.assertFalse(os.path.exists(os.path.join(self.root, FF)))
        state = os.path.join(self.root, 'Library/Application Support/SecurityTeam/BrowserPolicy')
        self.assertFalse(os.path.exists(os.path.join(state, 'baseline')))
        self.assertTrue(any(n.startswith('reverted-') for n in os.listdir(state)))
        self.assertIn('Nothing to revert', self.run_script(REVERT, '--apply').stdout)

    def test_revert_skips_files_changed_after_deploy_unless_forced(self):
        self.assertEqual(self.run_script(DEPLOY, '--apply').returncode, 0)
        chrome = f'{MP}/com.google.Chrome.plist'
        data = self.plist(chrome)
        data['AddedLater'] = 'by admin'
        self.write_plist(chrome, data)
        r = self.run_script(REVERT, '--apply')
        self.assertEqual(r.returncode, 3, r.stdout + r.stderr)
        self.assertIn('changed after deployment', r.stdout)
        self.assertTrue(os.path.exists(os.path.join(self.root, chrome)))
        self.assertFalse(os.path.exists(os.path.join(self.root, MP, 'com.brave.Browser.plist')))
        f = self.run_script(REVERT, '--apply', '--force')
        self.assertEqual(f.returncode, 0, f.stdout + f.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.root, chrome)))

    def test_mdm_enrolled_refuses_apply_without_override(self):
        r = self.run_script(DEPLOY, '--apply', MOCK_MDM='Yes')
        self.assertEqual(r.returncode, 1)
        self.assertFalse(os.path.exists(os.path.join(self.root, MP, 'com.google.Chrome.plist')))
        self.assertEqual(self.run_script(DEPLOY, '--apply', '--allow-mdm', MOCK_MDM='Yes').returncode, 0)

    def test_user_owned_edge_does_not_gate_policy(self):
        self.add_app('Microsoft Edge.app', '999.0', where='Users/alex/Applications')
        r = self.run_script(DEPLOY, '--apply')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertNotIn('NonMicrosoftAccountSignInEnabled', self.plist(f'{MP}/com.microsoft.Edge.plist'))

    def test_bundle_executable_path_traversal_ignored(self):
        app = self.add_app('Firefox.app', '146.0')
        with open(os.path.join(app, 'Contents', 'Info.plist'), 'wb') as f:
            plistlib.dump({'CFBundleShortVersionString': '146.0', 'CFBundleExecutable': '../../../../etc/passwd'}, f)
        r = self.run_script(DEPLOY)
        self.assertIn('(binary: unknown)', r.stdout)

    def test_drift_between_deploys_is_not_lost_on_revert(self):
        self.assertEqual(self.run_script(DEPLOY, '--apply').returncode, 0)
        data = self.plist(FF)
        data['AdminAdded'] = 'keep me'
        self.write_plist(FF, data)
        r = self.run_script(DEPLOY, '--apply')
        self.assertIn('changed since the last deployment', r.stdout)
        rv = self.run_script(REVERT, '--apply')
        self.assertEqual(rv.returncode, 3, rv.stdout + rv.stderr)
        self.assertEqual(self.plist(FF)['AdminAdded'], 'keep me')

    def test_partial_revert_can_be_rerun(self):
        self.assertEqual(self.run_script(DEPLOY, '--apply').returncode, 0)
        chrome = f'{MP}/com.google.Chrome.plist'
        data = self.plist(chrome)
        data['AddedLater'] = 'x'
        self.write_plist(chrome, data)
        self.assertEqual(self.run_script(REVERT, '--apply').returncode, 3)
        again = self.run_script(REVERT)
        self.assertIn('Skipped: 1', again.stdout)
        self.assertEqual(self.run_script(REVERT, '--apply', '--force').returncode, 0)

    def test_revert_rejects_tampered_manifest(self):
        self.assertEqual(self.run_script(DEPLOY, '--apply').returncode, 0)
        target = os.path.join(self.root, 'etc_victim.plist')
        self.write_plist('etc_victim.plist', {'keep': 1})
        man = os.path.join(self.root, 'Library/Application Support/SecurityTeam/BrowserPolicy/baseline/manifest')
        with open(man, 'a') as f:
            f.write('absent|etc_victim|/etc_victim\n')
        r = self.run_script(REVERT, '--apply')
        self.assertEqual(r.returncode, 1)
        self.assertIn('unexpected path', r.stderr)
        self.assertTrue(os.path.exists(target))
        self.assertTrue(os.path.exists(os.path.join(self.root, MP, 'com.google.Chrome.plist')))  # nothing changed

    def test_extra_or_unknown_args_rejected(self):
        self.assertEqual(self.run_script(DEPLOY, '--apply', '--bogus').returncode, 64)
        self.assertEqual(self.run_script(REVERT, '--bogus').returncode, 64)

    def test_recovers_from_pilot_half_finished_deploy(self):
        # State seen on the Intel pilot Mac: manifest entry written, no file, no hash.
        base = os.path.join(self.root, 'Library/Application Support/SecurityTeam/BrowserPolicy/baseline')
        os.makedirs(base)
        with open(os.path.join(base, 'manifest'), 'w') as f:
            f.write('absent|Library_Managed_Preferences_com.google.Chrome|/Library/Managed Preferences/com.google.Chrome\n')
        p = self.run_script(REVERT)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn('was never written; nothing to undo', p.stdout)
        r = self.run_script(DEPLOY, '--apply')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.plist(f'{MP}/com.google.Chrome.plist')['AllowedDomainsForApps'], 'example.com')
        self.assertEqual(self.run_script(REVERT, '--apply').returncode, 0)
        self.assertFalse(os.path.exists(os.path.join(self.root, MP, 'com.google.Chrome.plist')))

    def test_revert_requires_root(self):
        self.assertEqual(self.run_script(REVERT, MOCK_UID='501').returncode, 1)

    def test_redeploy_after_revert_takes_fresh_baseline(self):
        self.assertEqual(self.run_script(DEPLOY, '--apply').returncode, 0)
        self.assertEqual(self.run_script(REVERT, '--apply').returncode, 0)
        self.write_plist(f'{MP}/com.google.Chrome.plist', {'NewOrig': True})
        self.assertEqual(self.run_script(DEPLOY, '--apply').returncode, 0)
        self.assertEqual(self.run_script(REVERT, '--apply').returncode, 0)
        self.assertEqual(self.plist(f'{MP}/com.google.Chrome.plist'), {'NewOrig': True})


if __name__ == '__main__':
    unittest.main()

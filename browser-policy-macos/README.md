# Browser policy for macOS

A Bash script that limits Google sign-in in browsers to one Google Workspace domain, and a second script that undoes it. [Read the case study](https://krishpatel-soc.vercel.app/work/browser-policy).

| File | What it does |
| --- | --- |
| `macos-browser-policies.sh` | Shows the current settings. With `--apply` it writes the policies. |
| `macos-browser-policies-revert.sh` | Shows what it would undo. With `--apply` it puts the old settings back. |
| `tests/` | 24 offline tests with stand-ins for the macOS tools. |

## Browsers

| Browser | Result |
| --- | --- |
| Chrome, Edge | Workspace domain, profile sign-in limited to the domain, guest mode off |
| Brave, Vivaldi, Dia, Firefox | Workspace domain |
| Safari, Opera, Arc | No local policy exists for this. The script finds them and warns. |

## Run

1. Set `ALLOWED_DOMAIN` and `ALLOWED_PATTERN` at the top of `macos-browser-policies.sh`. The script refuses `--apply` while they still say `example.com`.
2. Look first. This changes nothing:
   ```bash
   sudo bash macos-browser-policies.sh
   ```
3. Write the policies:
   ```bash
   sudo bash macos-browser-policies.sh --apply
   ```
4. Quit each browser with Cmd+Q, open it again, and check its policy page, for example `chrome://policy`.

To undo, run the first line to preview and the second to restore:

```bash
sudo bash macos-browser-policies-revert.sh
sudo bash macos-browser-policies-revert.sh --apply
```

The revert skips a file that someone else changed after the deployment and exits with code 3. Check that file, then use `--force` if restoring it is still right.

## Tests

```bash
python3 -m unittest tests/test_macos_policies.py
```

| Test | Result |
| --- | --- |
| Offline tests of this copy | 24 of 24 pass |
| Original script on an Intel Mac, macOS 15.8.3 | Every key was written and read back |
| Original script on an Apple silicon Mac, macOS 27.2.1 | The look-only run passed |
| Sign-in with a private account, and each browser's policy page, on a Mac | Not tested yet |

The first pilot showed that macOS 15 silently dropped `defaults write` into `/Library/Managed Preferences`. That is why the script writes with `plutil` and reads every value back.

## Limits

- If an MDM manages the Mac, use the MDM. The script stops there unless you add `--allow-mdm`.
- Apple does not support local files in `/Library/Managed Preferences` without an MDM.
- The policy covers Google services only. It does not block private accounts on other sites.
- A user with admin rights can remove the files.
- The preference domain for Vivaldi is not confirmed.

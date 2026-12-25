# v0.2.0 validation

Validated locally on 2026-12-25 using Python 3.14.4. Other supported Python versions are covered by CI.

## Automated checks

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -q
```

**93 tests passed.** The demo fixtures still give the results listed in the [V1.5 validation](validation-v1.5.md).

## Real OpenSSH 10.5 log

The `sshd` included with macOS ran as a normal user on 127.0.0.1 with a temporary configuration and temporary keys. The test logins were four connections with three wrong passwords each for an account that does not exist, one keyboard-interactive attempt, one login with an unknown key, and one login with an accepted key. The server log was read from the macOS unified log. Its timestamps were rewritten from `2026-12-25 03:26:15.1+0300` to ISO 8601 form (`T` separator); the messages were not changed.

| Line type | In the log | Parsed |
| --- | ---: | ---: |
| `Failed password` | 12 | 12 |
| `Failed publickey` | 1 | 1 |
| `Invalid user` | 5 | 5 |
| `Accepted publickey` | 1 | 1 |

All of these lines came from `sshd-session`. v0.2.0 raised one MEDIUM brute-force alert and one HIGH successful-login alert. The code before the fix parsed 0 of the 125 lines.

`PerSourcePenalties` was turned off for this test. Recent OpenSSH releases use it by default to refuse clients after repeated failures, so a real log may contain fewer failures per address.

## Real OpenSSH 9.6 log

`journalctl -o short-iso` output from an Ubuntu 24.04 virtual machine: 34 lines, 6 successful publickey logins, 6 parsed, no alerts.

## Not covered by real logs

- `keyboard-interactive` lines: the test server did not log a result line for its one attempt. Support is tested with synthetic lines only.
- `message repeated N times` lines: tested with synthetic lines only.
- `sshd-auth` appeared as a process name, but none of its lines were authentication results.
- No log from an internet-facing server or a real attack was used.

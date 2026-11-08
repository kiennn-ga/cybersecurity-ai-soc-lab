"""One RDP authentication attempt per fresh DC snapshot. No real password needed."""
import argparse
import datetime as dt
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess


def validate(state, mode, target, user, domain, now):
    if mode not in ('rdp-b1', 'rdp-lockout'):
        raise ValueError('Use rdp-b1 or rdp-lockout explicitly.')
    purpose, expected_user = ('B1', 'test_rdp_b1') if mode == 'rdp-b1' else ('B2', 'test_lockout')
    if state['SchemaVersion'] != 1 or state['Purpose'] != purpose:
        raise ValueError('Wrong snapshot schema/purpose.')
    if state['Account'] != expected_user or user != expected_user:
        raise ValueError('Only the dedicated account for this exercise is permitted.')
    if state['TargetIP'] != target or target != '192.168.53.20' or domain.lower() != 'lab.local' or state['Domain'] != 'lab.local':
        raise ValueError('Target/domain mismatch.')
    if state['Dedicated'] is not True or state['SingleDC'] is not True or state['Enabled'] is not True or state['LockedOut'] is not False or state['PasswordExpired'] is not False:
        raise ValueError('Account must be dedicated, enabled, unlocked, unexpired in the single-DC lab.')
    checked = dt.datetime.fromisoformat(state['CheckedAt'].replace('Z', '+00:00'))
    if not 0 <= (now - checked).total_seconds() <= 120:
        raise ValueError('DC snapshot expired (>120 seconds) or clock skew; re-export.')
    threshold, bad = state['Threshold'], state['MaxBadPwdCount']
    if type(threshold) is not int or type(bad) is not int or not 1 <= threshold <= 25 or bad < 0 or bad >= threshold:
        raise ValueError('Unsafe policy/count: supported threshold 1..25, count below threshold.')
    if mode == 'rdp-b1' and threshold - bad < 5:
        raise ValueError('B1 requires at least five remaining failures as a conservative margin.')
    if not re.fullmatch(r'[a-f0-9]{32}', state['StateId']):
        raise ValueError('Invalid StateId.')
    return 1 if purpose == 'B1' else min(50, 2 * threshold)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['rdp-b1', 'rdp-lockout'])
    parser.add_argument('state', type=Path)
    parser.add_argument('session', help='Keep the same session ID across all steps of the exercise')
    args = parser.parse_args()
    if not re.fullmatch(r'[A-Za-z0-9_-]{1,48}', args.session):
        parser.error('Invalid session ID')
    state = json.loads(args.state.read_text(encoding='utf-8-sig'))
    budget = validate(state, args.mode, os.environ['TARGET_IP'], os.environ['TARGET_USER'], os.environ['TARGET_DOMAIN'], dt.datetime.now(dt.timezone.utc))
    exe = shutil.which('nxc')
    if not exe:
        raise ValueError('nxc is not installed.')
    log_dir = Path(os.environ['LAB_LOG_DIR']) / 'rdp-steps'
    log_dir.mkdir(parents=True, exist_ok=True)
    # Reserve before network access; even a timeout consumes this snapshot.
    with (log_dir / ('used-' + state['StateId'])).open('x', encoding='utf-8') as f:
        f.write(args.session)
    ledger = log_dir / f'{args.mode}-{args.session}.jsonl'
    stop = log_dir / f'{args.mode}-{args.session}.stop'
    if stop.exists():
        raise ValueError('Session has a terminal result; inspect DC/events, do not retry.')
    lock = log_dir / f'{args.mode}-{args.session}.lock'
    with lock.open('x'):
        pass
    try:
        rows = ledger.read_text().splitlines() if ledger.exists() else []
        if len(rows) >= budget:
            raise ValueError('Session budget reached; stop and inspect DC/events. Do not reset session ID.')
        record = {'start_utc': dt.datetime.now(dt.timezone.utc).isoformat(), 'mode': args.mode,
                  'account': state['Account'], 'target': state['TargetIP'], 'state_id': state['StateId'],
                  'observed_bad_before': state['MaxBadPwdCount'], 'threshold': state['Threshold'],
                  'attempt': len(rows) + 1}
        with ledger.open('a', encoding='utf-8') as f:
            f.write(json.dumps(record) + '\n')
        # Synthetic incorrect candidate only in memory/argv, never a password file or evidence.
        candidate = secrets.token_urlsafe(40)
        print(f"START {record['start_utc']} account={state['Account']} target={state['TargetIP']} attempt={record['attempt']} evidence={ledger}")
        try:
            result = subprocess.run([exe, 'rdp', state['TargetIP'], '-d', state['Domain'], '-u', state['Account'],
                                     '-p=' + candidate, '-t', '1', '--rdp-timeout', '5'],
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30)
            output = result.stdout.decode('utf-8', errors='replace')
            codes = sorted(set(re.findall(r'STATUS_[A-Z0-9_]+', output)))
            outcome = ('UNEXPECTED_SUCCESS_STOP' if '[+]' in output else
                       'LOCKED_REPORTED_VERIFY_DC' if 'STATUS_ACCOUNT_LOCKED_OUT' in codes else
                       'ATTEMPT_FINISHED_VERIFY_DC_AND_EVENTS')
            summary = {'end_utc': dt.datetime.now(dt.timezone.utc).isoformat(), 'outcome': outcome,
                       'tool_exit_code': result.returncode, 'status_codes': codes}
        except subprocess.TimeoutExpired:
            summary = {'end_utc': dt.datetime.now(dt.timezone.utc).isoformat(), 'outcome': 'TIMEOUT_STOP_VERIFY_DC'}
        finally:
            candidate = None
        (log_dir / f"result-{state['StateId']}.json").write_text(json.dumps(summary, indent=2), encoding='utf-8')
        if summary['outcome'] != 'ATTEMPT_FINISHED_VERIFY_DC_AND_EVENTS':
            stop.write_text(summary['outcome'], encoding='utf-8')
        print('END ' + json.dumps(summary))
        print('STOP. Query DC state/events before another invocation; no automatic retry.')
    finally:
        lock.unlink()


if __name__ == '__main__':
    try:
        main()
    except (ValueError, KeyError, OSError) as exc:
        raise SystemExit(f'REFUSING/STOP: {exc}') from None

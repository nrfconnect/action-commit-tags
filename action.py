#!/usr/bin/env python3
# Copyright (c) 2020, 2023 Nordic Semiconductor ASA
#
# SPDX-License-Identifier: Apache-2.0

# standard library imports only here
from typing import Dict, List
from pathlib import Path
import argparse
import functools
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile

from github import Github, GithubException

# 3rd party imports go here, if any are added.

# Portability:
#
# - Python 3.6 or later on POSIX
# - Python 3.7 or later on Windows (some os.PathLike features didn't
#   make it into 3.6 for Windows)

PROG = 'commit-tags'

PARSER = argparse.ArgumentParser(
    prog=PROG,
    formatter_class=argparse.RawDescriptionHelpFormatter,
    description=f'''\
Runs the gitlint commit (sauce) tag checks in the provided path.
''')
PARSER.add_argument('-t', '--target', type=Path, required=True,
                    help='Target local repo path to run the check on')
PARSER.add_argument('-b', '--baserev', default=None, required=True,
                    help='Base revision to use, all the way to HEAD')
PARSER.add_argument('--pr', default=None, required=True,
                    help='<org>/<repo>/<pr num>')
PARSER.add_argument('--upstream', default=None, required=True,
                    help='Upstream <org>/<repo>[/<branch>] (any branch is '
                    'ignored, see UPSTREAM_BRANCHES)')
PARSER.add_argument('--quiet-subprocesses', action='store_true',
                    help='silence output related to running subprocesses')

# Upstream branches that a [nrf fromtree] commit may come from. Only heads
# are ever fetched (never pull requests or other refs), so that SHAs that only
# exist in GitHub's shared fork-network object storage cannot be matched.
UPSTREAM_BRANCHES = ('main', 'v*-branch')
# Local namespace the upstream branches are fetched into
UPSTREAM_REF_NS = 'nrf/ref'

ARGS = None                     # global arguments, see parse_args()

def stdout(msg):
    print(f'{PROG}: {msg}', file=sys.stdout)
    sys.stdout.flush()

die_switch = None

def die(s):
    print(f'\n\033[91mERROR: {s}\033[0m', file=sys.stdout)
    print(f'\nMore information about the process can ben found in: '
          f'\nOverall guide to PRs:'
          f'\nhttps://nordicsemi.atlassian.net/wiki/spaces/NCS/pages/108201225/Pull+Requests'
          f'\nCherry-picking commits:'
          f'\nhttps://nordicsemi.atlassian.net/wiki/spaces/NCS/pages/108201225/Pull+Requests#Pull-Requests-to-OSS-repository-forks'
          f'\nCommit (or sauce) tags:'
          f'\nhttps://nordicsemi.atlassian.net/wiki/spaces/NCS/pages/108201225/Pull+Requests#Commit-(or-sauce)-tags'
          f'\n')
    if die_switch:
        # Switch back
        stdout('die: switch')
        try_switch_back(die_switch)
    sys.exit(1)

def gh_pr_split(s):
    sl = s.split('/')
    if len(sl) != 3:
        raise RuntimeError(f"Invalid pr format: {s}")

    return sl[0], sl[1], sl[2]

def gh_upstream_split(s):
    # Accept <org>/<repo> or <org>/<repo>/<branch>, the branch being ignored
    sl = s.split('/')
    if len(sl) not in (2, 3):
        raise RuntimeError(f"Invalid upstream format: {s}")

    return sl[0], sl[1]

def parse_args():
    # Parse arguments into the ARGS global, validating them before
    # returning.

    global ARGS

    ARGS = PARSER.parse_args()
    
    stdout(f'target: {ARGS.target} baserev: {ARGS.baserev}')
    stdout(f'pr: {ARGS.pr} upstream: {ARGS.upstream}')

    if ARGS.target == Path('none'):
        die('--target is required')

    if ARGS.upstream == 'none':
        die('--upstream is required')

    if ARGS.baserev == 'none' and ARGS.pr == 'none':
            die('--baserev or --pr is required')

    if ARGS.baserev != 'none' and ARGS.pr != 'none':
            die('--baserev and --pr are mutually exclusive')

def ssplit(cmd):
    if isinstance(cmd, str):
        return shlex.split(cmd)

    return cmd

def runc(cmd, exit_on_cpe=True, **kwargs):
    # A shorthand for running a simple shell command.

    cwd = os.fspath(kwargs.get('cwd', os.getcwd()))

    if ARGS.quiet_subprocesses:
        kwargs['stdout'] = subprocess.DEVNULL
        kwargs['stderr'] = subprocess.DEVNULL
    else:
        stdout(f'running "{cmd}" in "{cwd}"')

    kwargs['check'] = True
    try:
        ret = subprocess.run(ssplit(cmd), **kwargs)
    except subprocess.CalledProcessError as e:
        if exit_on_cpe:
            die(f'Execution of {cmd} failed with {e.returncode}')
        else:
            raise

    return ret

def runc_out(cmd, exit_on_cpe=True, suppress_stderr=False, **kwargs):
    # A shorthand for running a simple shell command and getting its output.

    cwd = kwargs.get('cwd', os.getcwd())

    if ARGS.quiet_subprocesses or suppress_stderr:
        kwargs['stderr'] = subprocess.DEVNULL
    if not ARGS.quiet_subprocesses:
        stdout(f'running "{cmd}" in "{cwd}"')

    kwargs['check'] = True
    kwargs['universal_newlines'] = True
    kwargs['stdout'] = subprocess.PIPE

    try:
        cp = subprocess.run(ssplit(cmd), **kwargs)
    except subprocess.CalledProcessError as e:
        if exit_on_cpe:
            die(f'Execution of {cmd} failed with {e.returncode}')
        else:
            raise

    return cp.stdout.rstrip()

@functools.cache
def fetch_branches(repo, target):
    refspecs = [f'+refs/heads/{b}:refs/heads/{UPSTREAM_REF_NS}/{b}'
                for b in UPSTREAM_BRANCHES]
    runc(['git', '-C', str(target), 'fetch', repo.clone_url] + refspecs)

@functools.cache
def fetch_pr(repo, prn, target):
    pr = repo.get_pull(prn)
    if pr.is_merged():
        die(f'PR #{prn} is merged, please use [nrf fromtree] instead')
    if pr.state == 'closed':
        die(f'PR #{prn} is closed and not merged, please open a new PR')
    if pr.draft:
        die(f'PR #{prn} is a draft PR, please mark it as ready')

    revs = {}
    for rev in pr.get_reviews():
        if rev.state not in ('APPROVED', 'CHANGES_REQUESTED', 'DISMISSED'):
            continue
        reviewer = rev.user.login if rev.user else rev.id
        revs[reviewer] = rev.state
    if 'CHANGES_REQUESTED' in revs.values():
        die(f'PR #{prn} has requested changes, please resolve those')

    shas = [c.sha for c in pr.get_commits()]
    ref = f'nrf/pull/{prn}'
    runc(f'git -C {target} fetch {repo.clone_url} pull/{prn}/head:{ref}')

    stdout(f'PR #{prn} ref: {ref}')
    stdout(f'PR #{prn} shas: {shas}')
    return ref, shas

def merge_base(target, base, head):
    mb = runc_out(f'git -C {target} merge-base {base} {head}')
    stdout(f'merge base {mb}')
    return mb

@functools.cache
def get_commit_msg(target, sha):
    cm = runc_out(f'git -C {target} show -s --format=%B {sha}').split('\n')
    title = cm[0].lstrip().rstrip()
    body = '\n'.join(cm[1:])

    return title, body

@functools.cache
def get_patch_id(target, sha):
    patch = runc_out(['git', '-C', str(target), 'diff-tree', '--root',
                      '--no-commit-id', '--binary', '-p', sha])
    out = runc_out(['git', 'patch-id', '--stable'], input=patch)
    return out.split()[0] if out else None

def range_diff(target, s1, s2, stat=False):
    # Compare commit ranges (sha^! is a range for sha itself)
    stats = ' --stat' if stat else ''
    out = runc_out(f'git -C {target} range-diff --no-color{stats} {s1}^! {s2}^!')
    return out

def get_commit_diff(target, sha):
    # Get the diff of a commit (sha^! is a range for sha itself)
    diff = runc_out(f'git -C {target} diff {sha}^!').split('\n')

    return diff

def try_switch_back(target):
    # Use checkout instead of switch so returning to a detached HEAD succeeds.
    try:
        _ = runc_out(f'git -C {target} checkout -', exit_on_cpe=False,
                     suppress_stderr=True)
    except subprocess.CalledProcessError as e:
        pass

def select_upstream_sha(target, shas):
    # A commit that was itself cherry-picked (e.g. an upstream backport, or a
    # downstream commit backported to a release branch) carries several
    # references. Keep only the ones that exist and are reachable from an
    # allowed upstream branch, and return the last of them, or None.
    usha = None
    for m in shas:
        try:
            _ = runc_out(f'git -C {target} rev-parse --verify --quiet '
                         f'{m}^{{commit}}', exit_on_cpe=False,
                         suppress_stderr=True)
        except subprocess.CalledProcessError:
            continue
        contains = runc_out(f'git -C {target} for-each-ref --contains {m} '
                            f'--format=%(refname:lstrip=4) '
                            f'refs/heads/{UPSTREAM_REF_NS}/')
        if contains:
            usha = m
            stdout(f'fromtree: {m} found in upstream: '
                   f'{", ".join(contains.split())}')

    return usha

def select_fromlist_sha(target, sha, downstream_title, shas):
    # Match by exact commit title after stripping the sauce tag. If multiple
    # commits in the upstream PR share the same title, narrow candidates by
    # patch identity.
    matches = [candidate for candidate in shas
               if get_commit_msg(target, candidate)[0] == downstream_title]
    if len(matches) <= 1:
        return matches

    pid = get_patch_id(target, sha)
    if pid is not None:
        pid_matches = [candidate for candidate in matches
                       if get_patch_id(target, candidate) == pid]
        if pid_matches:
            return pid_matches

    return matches

def check_commit(urepo, target, sha, merge):
    stdout(f'--- Checking commit {sha}')
    title, body = get_commit_msg(target, sha)
    m = re.match(r'^(Revert\s+\")?\[nrf (mergeup|fromtree|fromlist|noup)\]\s+',
                 title)
    if not m:
        die(f'{sha}: Title does not contain a sauce tag '
            f'([nrf mergeup], [nrf fromtree], [nrf fromlist], [nrf noup])')
    revert = m.group(1)
    tag = m.group(2)
    if not tag:
        die(f'{sha}: Title does not contain a sauce tag '
            f'([nrf mergeup], [nrf fromtree], [nrf fromlist], [nrf noup])')
    
    if revert:
        if tag == 'mergeup':
            die('Mergeup commits cannot be reverted')
        regex = r'^This reverts commit \b([a-f0-9]{40})\b\.'
        match = re.search(regex, body, re.MULTILINE)
        if not match:
            die(f'{sha}: revert commit message missing reverted SHA')
        stdout(f'revert: {match.group(1)}')
        # The original commit will be reverted by the action
        usha = match.group(1)
    elif tag == 'mergeup':
        # Count the merges in this commit range (sha^! is a range for sha
        # itself)
        count = runc_out(f'git -C {target} rev-list --merges --count {sha}^!')
        if count != '1':
            die('mergeup used in a non-merge commit')
        if not re.match(r'^\[nrf mergeup\] Merge upstream up to commit \b([a-f0-9]{40})\b',
                         title):
            die(f'{sha}: Invalid mergeup commit title')

        # We cannot replay the mergeup commit
        return True
    elif tag == 'fromlist':
        regex = r'^Upstream PR #:\s+(\d+)\s*$'

        match = re.search(regex, body, re.MULTILINE)
        if not match:
            die(f'{sha}: fromlist commit missing an "Upstream PR #:" reference')
        
        upr = match.group(1)
        stdout(f'fromlist: {upr}')

        # Check and Fetch the upstream Pull Request
        ref, shas = fetch_pr(urepo, int(upr), target)

        downstream_title = title[m.end():]
        matches = select_fromlist_sha(target, sha, downstream_title, shas)
        if not matches:
            die(f'{sha}: unable to match any commit from upstream PR #{upr}')
        if len(matches) > 1:
            die(f'{sha}: multiple commits in upstream PR #{upr} match title '
                f'"{downstream_title}": {matches}')

        usha = matches[0]
        stdout(f'fromlist: Matched upstream PR commit {usha}')

    elif tag == 'fromtree':
        regex = r'^\(cherry picked from commit \b([a-f0-9]{40})\b\)'
        matches = re.findall(regex, body, re.MULTILINE)
        if not matches:
            die(f'{sha}: fromtree commit missing cherry-pick reference. '
                f'Please use "git cherry-pick -x" when cherry-picking')

        stdout(f'fromtree: {matches}')

        # Fetch the allowed upstream branches
        fetch_branches(urepo, target)

        usha = select_upstream_sha(target, matches)

        if not usha:
            die(f'{sha}: none of the commits referenced by the cherry-pick '
                f'lines {matches} is contained in an upstream branch '
                f'({", ".join(UPSTREAM_BRANCHES)}). Please check that the '
                f'commit is merged upstream')

    elif tag == 'noup':
        stdout('noup')
        # The SHA to replay is the noup commmit's
        usha = sha

    # Skip cherry-picking if a merge has been found
    if merge:
        stdout(f'merge: skipping cherry-pick of {sha}')
        return True

    if revert:
        cmd = 'revert --no-edit'
    else:
        cmd = 'cherry-pick'
    # Cherry-pick or revert the commit into the replay branch
    try:
        out = runc_out(f'git --no-advice -C {target} {cmd} {usha}', exit_on_cpe=False)
    except subprocess.CalledProcessError as e:
        # Make sure we abort the cherry-pick
        try:
            _ = runc_out(f'git --no-advice -C {target} {cmd} --abort',
                           exit_on_cpe=False)
        except subprocess.CalledProcessError as e:
            pass
        # Ignore it and exit forcefully
        if revert:
            die(f'Unable to revert commit {usha}.')
        else:
            hint = ''
            if tag == 'fromtree':
                hint = (f' Alternatively, if the commit has also been '
                        f'backported to another upstream branch '
                        f'({", ".join(UPSTREAM_BRANCHES)}), cherry-pick '
                        f'(with -x) that version instead, since it may '
                        f'differ due to conflict resolution.')
            die(f'Unable to cherry-pick commit {usha}. This means that the upstream '
                f'commit does not apply cleanly into the NCS fork. This can happen '
                f'if you modified an upstream commit in order to resolve conflicts, '
                f'but this is not allowed. Instead, revert any [nrf noup] commits that '
                f'may be causing the conflict and cherry-pick any additional prior '
                f'commits from upstream that may be needed in order to avoid a merge '
                f'conflict. Then you can re-apply the reverted [nrf noup] commits.{hint}')

    # Execute a diff between the replay branch and the sha to make sure the
    # commit has not been modified
    diff = runc_out(f'git -C {target} diff {sha}')

    if diff:
        die(f'SHA {sha} non-empty diff between fork and upstream. This likely '
            f'means that you modified an upstream commit when cherry-picking, '
            f'or an existing commit when reverting it.'
            f'This is not allowed. Full diff:\n{diff}')

    return False

def main():
    global die_switch

    parse_args()

    token = os.environ.get('GITHUB_TOKEN', None)

    gh = Github(token or None)

    dcommits = []
    dshas = []

    target = Path(ARGS.target).absolute()
    if not target.is_dir():
        die(f'target repo {target} does not exist; check path')

    org_str, repo_str = gh_upstream_split(ARGS.upstream)
    urepo = gh.get_repo(f'{org_str}/{repo_str}')

    if ARGS.pr != 'none':
        org_str, repo_str, pr_str = gh_pr_split(ARGS.pr)
        drepo = gh.get_repo(f'{org_str}/{repo_str}')
        prn = int(pr_str)
        dpr = drepo.get_pull(prn)
        baserev = merge_base(target, dpr.base.sha, dpr.head.sha)
        headrev = dpr.head.sha
        dcommits = [c for c in dpr.get_commits()]
        dshas = [c.sha for c in dcommits]
        stdout(f'{len(dshas)} commits found in PR')
    else:
        baserev = ARGS.baserev
        headrev = 'HEAD'
        prn = 0

    stdout(f'baserev: {baserev}')
    stdout(f'headrev: {headrev}')
    revs = runc_out(f'git -C {target} rev-list --first-parent {baserev}..{headrev}')
    revs = revs.splitlines()
    revs.reverse()
    stdout(f'{len(revs)} commits found with rev-list')

    # Prepare and switch to a replay branch
    replay = f'nrf/replay/{prn}'
    runc(f'git -C {target} switch -C {replay} {baserev}')
    die_switch = target

    merge = False
    count = 0
    for r in revs:
        merge = check_commit(urepo, target, r, merge)
        count += 1
        stdout(f'- Processed commit {count}')

    # Switch back to the previous branch
    stdout('main: switch')
    die_switch = None
    try_switch_back(target)

    if not merge and (dshas and dshas != revs):
        die(f'{dshas} is different from {revs}')

if __name__ == '__main__':
    main()

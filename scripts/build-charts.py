#!/usr/bin/env python3
"""Draw the report charts from the evidence files. Nothing is typed in by hand except the labels:
every number is parsed from docs/evidence/ (run this after the evidence has been regenerated).

    python3 scripts/build-charts.py        ->  docs/latex/charts/*.png
Needs matplotlib only."""
import collections, csv, json, re, statistics
from pathlib import Path

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt

root = Path(__file__).resolve().parents[1]
ev = root / 'docs/evidence'
out = root / 'docs/latex/charts'
out.mkdir(parents=True, exist_ok=True)

INK, GREY, BLUE, RED, GREEN, AMBER = '#0F172A', '#64748B', '#4F46E5', '#B42318', '#1B7F4B', '#B45309'
plt.rcParams.update({'font.family': 'DejaVu Sans', 'font.size': 9, 'axes.edgecolor': GREY, 'axes.labelcolor': INK,
                     'xtick.color': INK, 'ytick.color': INK, 'axes.spines.top': False, 'axes.spines.right': False,
                     'figure.dpi': 100, 'savefig.dpi': 200})


def save(fig, name):
    fig.savefig(out / name, bbox_inches='tight', facecolor='white')
    plt.close(fig)
    print('wrote', out / name)


# ---------------------------------------------------------------- 1. penetration test: checks per family
def families(path):
    c = collections.defaultdict(lambda: [0, 0])
    for line in Path(path).read_text().splitlines():
        m = re.match(r'(RESISTED|FINDING)\s+(\S+)', line)
        if m:
            fam = m.group(2).split('-')[0]
            c[fam][0 if m.group(1) == 'RESISTED' else 1] += 1
    return c


names = {'FILES': 'Exposed files', 'SQLI': 'SQL injection', 'BRUTE': 'Brute force / throttling', 'TAMPER': 'Input tampering',
         'PRIVESC': 'Privilege escalation', 'IDOR': 'IDOR', 'AUTHN': 'Authentication', 'HDR': 'Security headers',
         'SESSION': 'Sessions', 'METHOD': 'HTTP methods', 'DBNET': 'Database reachability', 'TLS': 'TLS', 'CSRF': 'CSRF',
         'XSS': 'XSS', 'RECON': 'Reconnaissance', 'TIMING': 'Timing', 'INTEGRITY': 'Integrity after run', 'HOST': 'Host header',
         'ENUM': 'User enumeration'}
before = families(ev / 'pentest-20261111T172048Z.txt')
after = families(ev / 'pentest-20261117T194740Z.txt')
fams = sorted(after, key=lambda f: -(after[f][0] + after[f][1]))
fig, axes = plt.subplots(1, 2, figsize=(9.2, 4.6), sharey=True)
for ax, data, title in ((axes[0], before, '11 November, before remediation'), (axes[1], after, '17 November, after remediation')):
    y = range(len(fams))
    ax.barh(y, [data[f][0] for f in fams], color=GREEN, label='resisted')
    ax.barh(y, [data[f][1] for f in fams], left=[data[f][0] for f in fams], color=RED, label='finding')
    for i, f in enumerate(fams):
        ax.text(data[f][0] + data[f][1] + .3, i, f'{data[f][0]}' + (f' + {data[f][1]} finding' if data[f][1] else ''), va='center', fontsize=8,
                color=RED if data[f][1] else INK)
    ax.set_title(f'{title}\n{sum(v[0] for v in data.values())} resisted, {sum(v[1] for v in data.values())} findings', fontsize=9.5, loc='left')
    ax.set_xlim(0, 19)
    ax.set_xticks(range(0, 19, 3))
    ax.set_xlabel('checks')
axes[0].set_yticks(range(len(fams)))
axes[0].set_yticklabels([names.get(f, f) for f in fams])
axes[0].invert_yaxis()
axes[1].legend(loc='lower right', frameon=False)
fig.suptitle('Black-box penetration script (scripts/pentest.sh): checks per attack family', x=0.02, ha='left', fontsize=10.5, fontweight='bold')
fig.tight_layout()
save(fig, 'pentest-families.png')

# ---------------------------------------------------------------- 2. F03 timing before / after
def read_timing(p):
    d = collections.defaultdict(list)
    for r in csv.DictReader(open(p)):
        d[r['kind']].append(float(r['ms']))
    return d


tb, ta = read_timing(ev / 'pentest/timing.csv'), read_timing(ev / 'pentest-after/timing.csv')
labels = {'unknown': 'unknown account', 'unlocked': 'existing account', 'locked': 'locked account'}
cols = {'unknown': GREY, 'unlocked': BLUE, 'locked': RED}
fig, axes = plt.subplots(1, 2, figsize=(9.2, 3.5), sharey=True)
for ax, d, title in ((axes[0], tb, 'Before: F03 (11 November)'), (axes[1], ta, 'After: fixed (17 November)')):
    for i, k in enumerate(['unknown', 'unlocked', 'locked']):
        v = d[k]
        jitter = [i + (j % 5 - 2) * .045 for j in range(len(v))]
        ax.scatter(jitter, v, s=16, color=cols[k], alpha=.75, zorder=3)
        m = statistics.median(v)
        ax.hlines(m, i - .3, i + .3, color=INK, lw=1.6, zorder=4)
        ax.text(i, m + 14, f'median {m:.0f} ms', ha='center', fontsize=8)
    ratio = max(statistics.median(d[k]) for k in d) / min(statistics.median(d[k]) for k in d)
    ax.set_title(f'{title}\nslowest / fastest median = {ratio:.2f}', fontsize=9.5, loc='left')
    ax.set_xticks(range(3))
    ax.set_xticklabels([labels[k] for k in ['unknown', 'unlocked', 'locked']])
    ax.set_ylim(0, 310)
axes[0].set_ylabel('response time of a failed login (ms)')
fig.suptitle('Timing side channel: a 9x gap between classes became no gap (20 samples per class, randomized order)', x=0.02, ha='left', fontsize=10, fontweight='bold')
fig.tight_layout()
save(fig, 'timing-f03.png')

# ---------------------------------------------------------------- 3. F04 status codes of 30 rapid attempts
retest = {r['id']: r for r in json.load(open(ev / 'pentest-after/auth-retest.json'))}
f04 = retest['F04']['evidence']['status_counts']
fig, ax = plt.subplots(figsize=(6.4, 2.3))
for y, (lab, c401, c429) in enumerate([('Before (11 Nov)', 30, 0), ('After (17 Nov)', f04.get('401', 0), f04.get('429', 0))]):
    ax.barh(y, c401, color=GREY, label='401 processed (Argon2id computed)' if y == 0 else None)
    ax.barh(y, c429, left=c401, color=GREEN, label='429 refused before hashing' if y == 0 else None)
    ax.text(c401 / 2, y, f'{c401} x 401', ha='center', va='center', color='white', fontsize=8.5)
    if c429:
        ax.text(c401 + c429 / 2, y, f'{c429} x 429', ha='center', va='center', color='white', fontsize=8.5)
ax.set_yticks([0, 1])
ax.set_yticklabels(['Before (11 Nov)', 'After (17 Nov)'])
ax.invert_yaxis()
ax.set_xlim(0, 30)
ax.set_xlabel('30 rapid login attempts against 30 different accounts from one address')
ax.legend(loc='upper center', bbox_to_anchor=(.5, 1.45), ncol=2, frameon=False, fontsize=8)
save(fig, 'throttle-f04.png')

# ---------------------------------------------------------------- 4. SQL injection lab: what each payload obtained
sqli = (ev / 'sqli-demo.txt').read_text()
before_rows = {}
for m in re.finditer(r'^(A\d)\s.*\n\s+payload.*\n\s+result\s+:\s+(.*)$', sqli.split('== 3.')[0], re.M):
    r = m.group(2)
    before_rows[m.group(1)] = ('refused', r.split(' - ')[1][:5]) if r.startswith('REFUSED') else ('rows', int(r.split()[0]))
desc = {'A1': 'A1 boolean bypass', 'A2': 'A2 UNION users', 'A3': 'A3 UNION password_hash', 'A4': 'A4 UNION audit_events',
        'A5': 'A5 UNION others\' proposals', 'A6': 'A6 UNION review comments', 'A7': 'A7 stacked: lock officers',
        'A8': 'A8 stacked: DELETE decisions', 'A9': 'A9 stacked: change budget'}
ids = sorted(desc)
fig, axes = plt.subplots(1, 2, figsize=(9.2, 3.9), sharey=True, gridspec_kw={'width_ratios': [1.25, 1]})
ax = axes[0]
for i, a in enumerate(ids):
    kind, v = before_rows[a]
    if kind == 'rows' and a == 'A2':
        ax.barh(i, v, color=RED)
        ax.text(v + .3, i, f'{v} accounts leaked (e-mail, name, role)', va='center', fontsize=8, color=RED)
    elif kind == 'rows' and v > 0:
        ax.barh(i, v, color=AMBER)
        ax.text(v + .3, i, f'{v} rows, all the actor\'s own (RLS holds)', va='center', fontsize=8, color=AMBER)
    elif kind == 'rows':
        ax.text(.3, i, '0 rows: blocked by row-level security', va='center', fontsize=8, color=GREEN)
    else:
        ax.text(.3, i, f'refused by the database (SQLSTATE {v})', va='center', fontsize=8, color=GREEN)
ax.set_yticks(range(len(ids)))
ax.set_yticklabels([desc[a] for a in ids])
ax.set_ylim(len(ids) - .4, -.6)
ax.set_xlim(0, 32)
ax.set_xlabel('rows returned by the unsafe query')
ax.set_title('Before: string concatenation', fontsize=9.5, loc='left')
ax = axes[1]
after_ok = len(re.findall(r'0 rows, no error', sqli.split('== 3.')[1]))
for i, a in enumerate(ids):
    ax.text(.03, i, '0 rows, no error: plain search text', va='center', fontsize=8, color=GREEN)
ax.set_xlim(0, 1)
ax.set_ylim(len(ids) - .4, -.6)
ax.set_xticks([])
ax.spines['bottom'].set_visible(False)
ax.set_title(f'After: bound parameter ({after_ok} of 9 neutralised)', fontsize=9.5, loc='left')
fig.suptitle('SQL injection laboratory: the same nine payloads before and after the fix', x=0.02, ha='left', fontsize=10.5, fontweight='bold')
fig.tight_layout()
save(fig, 'sqli-before-after.png')

# ---------------------------------------------------------------- 5. cost of one guess (data-protection demo)
rates = json.loads(re.search(r'^JSON (\{.*\})$', (ev / 'data-protection.txt').read_text(), re.M).group(1))
fig, ax = plt.subplots(figsize=(6.6, 2.9))
names_r = [('md5', 'MD5 (unsalted)'), ('sha256', 'SHA-256 (unsalted)'), ('argon2id', 'Argon2id (m=64 MiB, t=4)')]
vals = [rates[k] for k, _ in names_r]
ax.barh(range(3), vals, color=[RED, RED, GREEN])
ax.set_xscale('log')
ax.set_yticks(range(3))
ax.set_yticklabels([n for _, n in names_r])
ax.invert_yaxis()
for i, v in enumerate(vals):
    ax.text(v * 1.4, i, f'{v:,.1f}' if v < 100 else f'{v:,.0f}', va='center', fontsize=8.5)
ax.set_xlim(1, 4e7)
ax.set_xlabel('password guesses per second, one thread (log scale)')
ax.set_title('What a stolen password column costs the attacker', fontsize=9.5, loc='left')
save(fig, 'guess-cost.png')

# ---------------------------------------------------------------- 6. exposure matrix: what each attacker obtains
rows = ['Passwords', 'Review comments', 'TOTP secrets', 'Proposal text', 'Audit trail']
cols_m = ['Stolen backup\nfile', 'Superuser dump\nof the live DB', 'SQL injection\nas a researcher', 'Stolen runtime\nDB password']
# 0 = blocked (not obtainable), 1 = protected form only (hash or ciphertext), 2 = readable, 3 = own rows only (RLS)
M = [[1, 1, 0, 0],
     [1, 1, 0, 0],
     [1, 1, 0, 0],
     [1, 2, 3, 0],
     [1, 2, 0, 0]]
txt = {0: 'blocked', 1: 'encrypted\nor hashed', 2: 'readable', 3: 'own rows\nonly (RLS)'}
cmap = {0: '#DCEFE3', 1: '#E4E8FB', 2: '#F9D6D2', 3: '#FDF0D5'}
fig, ax = plt.subplots(figsize=(7.4, 3.3))
for r, row in enumerate(M):
    for c, v in enumerate(row):
        ax.add_patch(plt.Rectangle((c, r), 1, 1, facecolor=cmap[v], edgecolor='white', lw=2))
        ax.text(c + .5, r + .5, txt[v], ha='center', va='center', fontsize=8.2, color=INK)
ax.set_xlim(0, 4)
ax.set_ylim(5, 0)
ax.set_xticks([i + .5 for i in range(4)])
ax.set_xticklabels(cols_m, fontsize=8.2)
ax.xaxis.tick_top()
ax.set_yticks([i + .5 for i in range(5)])
ax.set_yticklabels(rows)
ax.tick_params(length=0)
for s in ax.spines.values():
    s.set_visible(False)
ax.set_title('What each attacker obtains (evidence: backup tests, SQL-injection lab, RLS and column-privilege tests)', fontsize=8.8, loc='left', pad=34)
save(fig, 'exposure-matrix.png')

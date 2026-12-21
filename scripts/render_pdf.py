"""PDF output of plan_fixes.py: the fix plan for the developer, styled like sbom-report's reports.

Renders HTML and prints it to PDF with headless Chrome, Chromium or Edge (set CHROME if it is not
in a standard place). Without a browser the HTML is kept instead.
"""
import collections, datetime, html, json, os, pathlib, re, shutil, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
SEV = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN']
SEVL = {'CRITICAL': 'Critical', 'HIGH': 'High', 'MEDIUM': 'Medium', 'LOW': 'Low', 'UNKNOWN': 'Unknown'}
e = lambda s: html.escape(str(s if s is not None else ''))

ACTION = {  # label, css, one-line meaning
    'patch': ('Patch upgrade', 'a-ok', 'Same major.minor line: bug-fix release, lowest risk.'),
    'minor': ('Minor upgrade', 'a-ok', 'Same major version: usually compatible, read the release notes.'),
    'major': ('Major upgrade', 'a-warn', 'New major version: API changes likely, needs code review and testing.'),
    'patch-partial': ('Patch, partial', 'a-ok', 'Removes some findings; the rest need a line that is blocked.'),
    'minor-partial': ('Minor, partial', 'a-ok', 'Removes some findings; the rest need a line that is blocked.'),
    'major-partial': ('Major, partial', 'a-warn', 'Removes some findings; the rest need a line that is blocked.'),
    'replace': ('Replace artifact', 'a-warn', 'No fix in these coordinates; swap to the replacement artifact.'),
    'paid': ('Paid support only', 'a-paid', 'Fixed versions exist but are not on Maven Central (commercial support).'),
    'blocked': ('Blocked', 'a-block', 'The fix needs a newer Java, Jakarta EE, or a version that does not work with the rest of the app.'),
    'nofix': ('No fix released', 'a-nofix', 'No fixed version exists yet.'),
}
FIXABLE = ('patch', 'minor', 'major', 'patch-partial', 'minor-partial', 'major-partial', 'replace')

CSS = '''
@page { size: A4; margin: 16mm 14mm 16mm 14mm;
  @bottom-left { content: "%s"; font: 7.5pt Helvetica, Arial, sans-serif; color: #888; }
  @bottom-right { content: "Page " counter(page) " of " counter(pages); font: 7.5pt Helvetica, Arial, sans-serif; color: #888; } }
* { box-sizing: border-box; }
body { font: 9pt/1.4 Helvetica, Arial, sans-serif; color: #1d2430; margin: 0; }
h1 { font-size: 18pt; margin: 0 0 2px; color: #0b2545; }
h2 { font-size: 12.5pt; color: #0b2545; border-bottom: 2px solid #0b2545; padding-bottom: 3px; margin: 18px 0 8px; break-after: avoid; }
h3 { font-size: 10pt; margin: 12px 0 5px; color: #0b2545; break-after: avoid; }
.sub { color: #555; font-size: 9.5pt; margin-bottom: 10px; }
table { border-collapse: collapse; width: 100%%; margin: 4px 0 8px; }
th { background: #0b2545; color: #fff; text-align: left; font-weight: 600; padding: 4px 5px; font-size: 8pt; }
td { border-bottom: 1px solid #dde2ea; padding: 3.5px 5px; vertical-align: top; font-size: 8pt; }
tr { break-inside: avoid; }
thead { display: table-header-group; }
tr:nth-child(even) td { background: #f6f8fb; }
.num { text-align: right; white-space: nowrap; }
.nw { white-space: nowrap; }
.meta td:first-child { width: 22%%; color: #555; font-weight: 600; background: none; }
.meta td { background: none !important; }
.tiles { display: flex; gap: 8px; margin: 10px 0; }
.tile { flex: 1; border: 1px solid #dde2ea; border-radius: 6px; padding: 8px 10px; }
.tile .k { font-size: 7.5pt; color: #666; text-transform: uppercase; letter-spacing: .04em; }
.tile .v { font-size: 17pt; font-weight: 700; color: #0b2545; margin-top: 2px; }
.tile .d { font-size: 7.5pt; color: #555; }
.good .v { color: #1a7f37; } .bad .v { color: #b42318; }
.sev { display: inline-block; min-width: 46px; text-align: center; border-radius: 3px; padding: 1px 4px; font-size: 7.5pt; font-weight: 700; color: #fff; margin: 0 2px 2px 0; }
.CRITICAL { background: #8e1b1b; } .HIGH { background: #d1491f; } .MEDIUM { background: #d99a00; } .LOW { background: #6b7b8c; } .UNKNOWN { background: #9aa5b1; }
.act { display: inline-block; border-radius: 3px; padding: 1px 5px; font-size: 7.5pt; font-weight: 600; white-space: nowrap; }
.a-ok { background: #dcf3e2; color: #1a7f37; } .a-warn { background: #fff1cc; color: #7a5300; } .a-paid { background: #e3ecfa; color: #1f4f96; }
.a-block { background: #e8e1f7; color: #4b2a91; } .a-nofix { background: #eceff3; color: #445; }
.lib { border: 1px solid #dde2ea; border-radius: 6px; padding: 7px 10px; margin: 8px 0; }
.lib h3 { break-after: avoid; }
.lib h3 { margin: 0 0 4px; }
.note { background: #f6f8fb; border-left: 3px solid #0b2545; padding: 6px 9px; margin: 6px 0; }
.small { font-size: 7.5pt; color: #555; }
ul { margin: 3px 0 6px 16px; padding: 0; } li { margin: 2px 0; }
code { font-family: Menlo, Consolas, monospace; font-size: 7.5pt; }
'''


def sevbadges(d):
    return ''.join(f'<span class="sev {k}">{SEVL[k]} {d[k]}</span>' for k in SEV if d.get(k))


def actbadge(a):
    lab, css, _ = ACTION.get(a, (a, 'a-nofix', ''))
    return f'<span class="act {css}">{e(lab)}</span>'


def total_sev(entries, only=None):
    c = collections.Counter()
    for x in entries:
        for cv in x['cve_list']:
            if only is None or only(x, cv):
                c[cv['severity']] += 1
    return c


def drop_in(ga):
    try:
        with open(os.path.join(HERE, '..', 'references', 'replacements.json'), encoding='utf-8') as f:
            return json.load(f)['replacements'].get(ga, {})
    except OSError:
        return {}


def batches(entries):
    """Suggested order: low-risk patches and drop-in swaps first, minor upgrades per family, then each major or code change alone."""
    fix = [x for x in entries if x['action'] in FIXABLE and not x.get('already_in_project')]
    b1, minors, singles = [], collections.OrderedDict(), []
    for x in fix:
        if x['action'].startswith('patch') or (x['action'] == 'replace' and drop_in(x['library']).get('drop_in')):
            b1.append(x)
        elif x['action'].startswith('minor'):
            minors.setdefault(x['family'], []).append(x)
        else:
            singles.append(x)
    out = []
    if b1:
        out.append(('Patch upgrades and drop-in replacements', 'Low', b1))
    for fam, xs in minors.items():
        out.append((f"Minor upgrade: {fam.split('@')[0]}", 'Medium', xs))
    for x in singles:
        out.append(((('Replace ' if x['action'] == 'replace' else 'Major upgrade: ') + x['library']), 'High', [x]))
    return out


def target_text(x):
    if x['target']:
        t = x['target']
        if x.get('latest_in_line') and x['latest_in_line'] != t:
            t += f' (newest in line: {x["latest_in_line"]})'
        return t
    if x['replacement']:
        return 'replace with ' + x['replacement']
    return '-'


def lib_block(x, reason=None):
    o = [f'<div class="lib"><h3><code>{e(x["library"])}</code> {e(x["installed"])} {actbadge(x["action"])}</h3><ul>']
    if x['target']:
        o.append(f'<li>Upgrade to <b>{e(target_text(x))}</b>: removes {x["target_fixes"]} of {x["cves"]} findings.'
                 + (f' Move it with its family to <b>{e(x["family_target"])}</b>.' if x.get('family_target') and x['family_target'] != x['target'] else '') + '</li>')
    if x.get('already_in_project'):
        o.append(f'<li>The checkout already declares <b>{e(x["already_in_project"])}</b>: rescan to confirm, no change needed.</li>')
    if x['replacement']:
        r = drop_in(x['library'])
        o.append(f'<li>Replacement: <code>{e(x["replacement"])}</code>' + (' (drop-in: same packages)' if r.get('drop_in') else ' (needs code changes)')
                 + (f'. {e(r["note"])}' if r.get('note') else '') + '</li>')
    if x.get('family_members'):
        o.append(f'<li>Released together, move all to {e(x.get("family_target") or "one version")}: ' + ', '.join(f'<code>{e(m)}</code>' for m in x['family_members']) + '</li>')
    for w in x['where']:
        o.append(f'<li>Where: {e(w["detail"])}' + (f' (<code>{e(w["file"])}</code>)' if w['file'] and w['file'] not in w['detail'] else '') + '</li>')
    if x['unfixed_at_target']:
        o.append(f'<li>{"Left after this upgrade" if x["target"] else "Not fixable here"}: {e(", ".join(x["unfixed_at_target"]))}</li>')
    if x.get('blocked_target'):
        o.append(f'<li>{e(x["blocked_target"])} would fix more, but a recorded blocker says that line does not work here.</li>')
    if x['full_fix'] and x['full_fix'] not in (x['target'], x.get('blocked_target')):
        o.append(f'<li>All fixed at {e(x["full_fix"])}' + (f' ({e(x["full_fix_blocked"])})' if x['full_fix_blocked'] else '') + '.</li>')
    if x.get('not_on_central'):
        o.append(f'<li>Fixed versions not on Maven Central (skipped releases, or sold with commercial support): {e(", ".join(x["not_on_central"]))}</li>')
    if reason:
        o.append(f'<li>Why: {e(reason)}</li>')
    if x['vex']:
        o.append(f'<li>Status in the security report (VEX): {e(", ".join(x["vex"]))}</li>')
    o.append('</ul><table><thead><tr><th style="width:24%">CVE</th><th style="width:12%">Severity</th><th>Fixed in</th></tr></thead>')
    for c in x['cve_list']:
        o.append(f'<tr><td class="nw">{e(c["id"])}</td><td><span class="sev {e(c["severity"])}">{SEVL.get(c["severity"], c["severity"])}</span></td><td>{e(", ".join(c["fixed"]) or "no fixed version")}</td></tr>')
    o.append('</table></div>')
    return ''.join(o)


def reason_for(x):
    kb = x.get('known_blocker')
    if kb and kb.get('reason'):
        t = kb['reason'].replace('{server_next}', 'a Jakarta EE server such as JBoss EAP 8').replace('{server_now}', 'the current Java EE server')
        return re.sub(r'\{[a-z_]+\}', '', t)
    if x['full_fix_blocked']:
        return f'the fixed line ({x["full_fix"]}): {x["full_fix_blocked"]}.'
    return ACTION.get(x['action'], ('', '', ''))[2]


def clean_html(meta):
    """Body of the plan when the scan has no findings: say so, list what was scanned and what is not covered."""
    comps = meta.get('components') or []
    o = ['<h2>1. Summary</h2><div class="tiles">',
         '<div class="tile good"><div class="k">Findings</div><div class="v">0</div><div class="d">no known vulnerabilities</div></div>',
         f'<div class="tile"><div class="k">Libraries scanned</div><div class="v">{len(comps)}</div><div class="d">components in the SBOM</div></div>',
         '<div class="tile good"><div class="k">Changes needed</div><div class="v">0</div><div class="d">nothing to upgrade</div></div></div>',
         '<div class="note"><b>Nothing to fix.</b> The scan found no known vulnerability in any scanned library. '
         'Rerun the plan after a rescan with a newer vulnerability database: new CVEs are published every day.</div>']
    if comps:
        o.append('<h2>2. Libraries scanned</h2><table><thead><tr><th>#</th><th>Library</th><th>Version</th></tr></thead>'
                 + ''.join(f'<tr><td>{i}</td><td><code>{e(g)}</code></td><td>{e(v)}</td></tr>' for i, (g, v) in enumerate(comps, 1)) + '</table>')
    n = 3 if comps else 2
    o.append(f'<h2>{n}. What this does not cover</h2><ul>'
             '<li>Only the libraries listed above were scanned. Libraries the application server or other modules provide at runtime '
             '(JBoss modules, Tomcat <code>lib/</code>, the JDK) are covered by their own scans or vendor patches.</li>'
             '<li>Code written in the project itself, configuration and secrets: see the security report.</li></ul>')
    return ''.join(o)


def build_html(entries, meta):
    D = meta.get('date') or datetime.date.today().isoformat()
    name = meta['name']
    total = sum(x['cves'] for x in entries)
    fixable = [x for x in entries if x['action'] in FIXABLE and not x.get('already_in_project')]
    done = [x for x in entries if x.get('already_in_project')]
    left = [x for x in entries if x['action'] not in FIXABLE and not x.get('already_in_project')]
    removed = sum(x['target_fixes'] for x in fixable)
    o = [f'<html><head><meta charset="utf-8"><title>{e(name)} fix plan</title><style>{CSS % (e(name) + " - dependency fix plan, " + D)}</style></head><body>']
    o.append(f'<h1>{e(name)}: dependency fix plan</h1><div class="sub">What to upgrade, where, and what cannot be fixed on this platform, {D}</div>')
    o.append('<table class="meta">' + ''.join(f'<tr><td>{k}</td><td>{v}</td></tr>' for k, v in [
        ('Input', e(meta['input'])),
        ('Project', ', '.join(f'<code>{e(p)}</code>' for p in meta.get('project') or []) or 'not given (locations from the scan only)'),
        ('Platform', e(f'Java {meta["java"]}, ' + ('Java EE / javax server (e.g. JBoss EAP 7.x, Tomcat 9)' if meta['server'] == 'javax' else 'Jakarta EE server'))),
        ('Version check', 'fixed versions checked against Maven Central' if meta.get('latest') else 'not checked against Maven Central (run with --latest)'),
        ('Dependency paths', 'from mvn dependency:tree' if meta.get('tree') else 'not traced (run with --tree)')]) + '</table>')

    if not entries:
        o.append(clean_html(meta))
        o.append('</body></html>')
        return ''.join(o)
    o.append('<h2>1. Summary</h2><div class="tiles">')
    o.append(f'<div class="tile"><div class="k">Findings</div><div class="v">{total}</div><div class="d">in {len(entries)} libraries</div></div>')
    o.append(f'<div class="tile {"good" if removed else ""}"><div class="k">Removable here</div><div class="v">{removed}</div><div class="d">by {len(fixable)} upgrade{"s" if len(fixable) != 1 else ""} allowed on this platform</div></div>')
    o.append(f'<div class="tile"><div class="k">Already fixed in checkout</div><div class="v">{sum(x["cves"] for x in done)}</div><div class="d">{len(done)} libraries: rescan to confirm</div></div>')
    o.append(f'<div class="tile {"bad" if left else "good"}"><div class="k">Cannot fix here</div><div class="v">{sum(x["cves"] for x in left)}</div><div class="d">{len(left)} libraries blocked, paid-only or unfixed</div></div></div>')
    tally = collections.Counter(x['action'] for x in entries)
    o.append('<table><thead><tr><th>Action</th><th class="num">Libraries</th><th>Meaning</th></tr></thead>' +
             ''.join(f'<tr><td>{actbadge(a)}</td><td class="num">{tally[a]}</td><td>{e(ACTION[a][2])}</td></tr>' for a in ACTION if tally[a]) + '</table>')
    if not fixable:
        o.append('<div class="note"><b>No library can be upgraded on this platform.</b> Every remaining finding needs a newer Java / Jakarta EE, '
                 'a paid-support release, or has no fix yet. See section 3 for the reason per library.</div>')

    o.append('<h2>2. All libraries</h2><table><thead><tr><th>#</th><th>Library</th><th>Installed</th><th>Action</th><th>Target</th><th class="num">Fixes</th><th>Severity</th></tr></thead>')
    for i, x in enumerate(entries, 1):
        tgt = target_text(x) + (f' <span class="small">(checkout has {e(x["already_in_project"])})</span>' if x.get('already_in_project') else '')
        o.append(f'<tr><td>{i}</td><td><code>{e(x["library"])}</code></td><td class="nw">{e(x["installed"])}</td><td>{actbadge(x["action"])}</td>'
                 f'<td>{tgt}</td><td class="num">{x["target_fixes"]}/{x["cves"]}</td><td>{sevbadges(x["severity"])}</td></tr>')
    o.append('</table>')

    n = 3
    if fixable:
        o.append(f'<h2>{n}. Changes to make, in batches</h2><p>One batch per change: build with the project\'s JDK, confirm the resolved '
                 'version with <code>mvn dependency:tree -Dincludes=group:artifact</code>, check the war has no copy of the old jar, test the '
                 'features that use the library, rescan.</p><table><thead><tr><th>Batch</th><th>Libraries</th><th class="num">Findings removed</th><th>Risk</th></tr></thead>')
        bs = batches(entries)
        for i, (title, risk, xs) in enumerate(bs, 1):
            o.append(f'<tr><td>{i}. {e(title)}</td><td>' + '<br>'.join(f'<code>{e(x["library"])}</code> {e(x["installed"])} &rarr; {e(x.get("family_target") or x["target"] or x["replacement"])}' for x in xs)
                     + f'</td><td class="num">{sum(x["target_fixes"] for x in xs)}</td><td>{risk}</td></tr>')
        o.append('</table>')
        for i, (title, risk, xs) in enumerate(bs, 1):
            o.append(f'<h3>Batch {i}: {e(title)}</h3>' + ''.join(lib_block(x) for x in xs))
        n += 1
    if done:
        o.append(f'<h2>{n}. Already fixed in the checkout</h2><p>The project already declares a fixed version; the scan predates it. Rescan to confirm.</p>'
                 + ''.join(lib_block(x) for x in done))
        n += 1
    if left:
        o.append(f'<h2>{n}. What cannot be fixed here, and why</h2><p>No library change on this platform. These go into the security report with their reason; '
                 'check whether each finding affects the app (VEX status) and whether an app-side change can mitigate it.</p>'
                 + ''.join(lib_block(x, reason_for(x)) for x in left))
        n += 1
    o.append(f'<h2>{n}. Method</h2><ul>'
             '<li>Findings are grouped per library and version. For each library the target is the smallest fixed version that removes the most findings, '
             'preferring the installed major.minor line, then the same major; a major upgrade goes to the newest allowed line.</li>'
             '<li>A version line is not allowed when it needs a newer Java or Jakarta EE than the platform, or when a recorded blocker says it does not work '
             'with the rest of the app (for example OGNL 3.4 with Struts 6).</li>'
             '<li>With the Maven Central check, fixed versions that are not published there are treated as paid-support releases.</li>'
             '<li>Libraries released together (same group and version) are moved together.</li>'
             '<li>This is a plan: compatibility with the frameworks that use each library, and testing, are checked when each batch is applied.</li></ul>')
    o.append('</body></html>')
    return re.sub(r'<table><tr>(<th.*?)</tr>', r'<table><thead><tr>\1</tr></thead>', ''.join(o))


def find_chrome():
    win = []
    for base in (os.environ.get('PROGRAMFILES'), os.environ.get('PROGRAMFILES(X86)'), os.environ.get('LOCALAPPDATA')):
        if base:
            win += [os.path.join(base, 'Google', 'Chrome', 'Application', 'chrome.exe'),
                    os.path.join(base, 'Microsoft', 'Edge', 'Application', 'msedge.exe'),
                    os.path.join(base, 'Chromium', 'Application', 'chrome.exe')]
    for c in [os.environ.get('CHROME'), *win,
              '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
              '/Applications/Chromium.app/Contents/MacOS/Chromium', '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge',
              *(shutil.which(n) for n in ('google-chrome', 'google-chrome-stable', 'chromium', 'chromium-browser', 'microsoft-edge', 'msedge', 'chrome'))]:
        if c and os.path.exists(c):
            return c
    return None


def write_pdf(entries, meta, prefix):
    """Write prefix.pdf; returns its path, or the .html path when no browser is available."""
    htmlfile, pdffile = prefix + '.html', prefix + '.pdf'
    with open(htmlfile, 'w', encoding='utf-8') as f:
        f.write(build_html(entries, meta))
    chrome = find_chrome()
    if not chrome:
        print('No Chrome, Chromium or Edge found (set CHROME): kept the HTML instead of a PDF', file=sys.stderr)
        return htmlfile
    subprocess.run([chrome, '--headless=new', '--disable-gpu', '--no-pdf-header-footer', '--no-sandbox',
                    f'--print-to-pdf={os.path.abspath(pdffile)}', pathlib.Path(htmlfile).resolve().as_uri()],
                   check=True, capture_output=True)
    os.remove(htmlfile)
    return pdffile

#!/usr/bin/env python3
"""Turn a vulnerability scan into a fix plan, one entry per library (or library family).

Usage:
  plan_fixes.py <input> [--project DIR] [--java N] [--server javax|jakarta] [--tree]
                [--latest] [--blockers FILE ...] [--out PREFIX]

  input   One of:
          - Trivy JSON results (scan.py's <id>-after.json, or `trivy ... --format json`)
          - a CycloneDX SBOM with a vulnerabilities section (sbom-report's <id>-sbom.cdx.json)
          - an sbom-report project config (<id>.json): its scans.after_vulns is used

  --project DIR   The code to fix (repeat for several folders, e.g. the app and the server
                  modules it loads). Finds where each library is declared: pom.xml dependency,
                  version property, dependencyManagement, parent/BOM, or a jar file in the tree
                  (WEB-INF/lib, JBoss module folder with module.xml).
  --java N        Java version the app must keep running on. Default: read from the pom
                  (maven.compiler.release/target/source, java.version), else 8.
  --server S      javax (Java EE 8 server such as JBoss EAP 7.x, Tomcat 9; default) or jakarta.
  --tree          Run `mvn dependency:tree` once in --project to show which dependency pulls in
                  each transitive library. Needs mvn and the project's JDK.
  --latest        Look up the newest release in the chosen line on Maven Central
                  (sends only library coordinates; off by default).
  --blockers F    Extra library-blockers.json files (sbom-report format). The sbom-report skill's
                  own file is read automatically when it is installed next to this skill.
  --out PREFIX    Write PREFIX.md (plan for people) and PREFIX.json (for scripts).
                  Default: fix-plan in the current folder.

Python 3.8+, standard library only. Works on Windows, macOS and Linux.
"""
import argparse, collections, fnmatch, json, os, re, shutil, subprocess, sys, urllib.request
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))
SEV = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN']
SKIP_DIRS = {'.git', 'target', 'node_modules', 'build', '.idea', '.settings', 'bin', 'out'}


# ---------- versions ----------

QUAL = {'alpha': -5, 'a': -5, 'beta': -4, 'b': -4, 'milestone': -3, 'm': -3, 'rc': -2, 'cr': -2,
        'snapshot': -1, '': 0, 'ga': 0, 'final': 0, 'release': 0, 'sp': 1}


def vkey(v):
    """Comparable key for Maven-style versions: 1.2.3, 3.10-FINAL, 2.12.7.1, 6.0.0-RC1."""
    parts = re.findall(r'\d+|[a-zA-Z]+', v or '')
    key = []
    for p in parts:
        if p.isdigit():
            key.append((1, int(p)))
        else:
            key.append((0, QUAL.get(p.lower(), -6)))
    while key and key[-1] == (0, 0):
        key.pop()
    # pad so that 1.2 == 1.2.0
    while len(key) < 4:
        key.append((1, 0))
    return key


def nums(v):
    n = [int(x) for x in re.findall(r'\d+', v or '')]
    return n + [0] * (3 - len(n))


def line(v, depth=2):
    return tuple(nums(v)[:depth])


def stable(v):
    return not re.search(r'(?i)(alpha|beta|milestone|rc|cr|snapshot|-m\d)', v)


def split_fixed(s):
    return [x.strip() for x in re.split(r'[,\s]+', s or '') if re.match(r'^\d', x.strip())]


def fixes(target, fixed):
    """Does upgrading to target fix a CVE whose fixed versions are `fixed`?
    Yes if a fixed version in target's major.minor line is <= target, or target >= every fixed version."""
    if not fixed:
        return False
    t = vkey(target)
    if t >= max(vkey(f) for f in fixed):
        return True
    return any(line(f) == line(target) and vkey(f) <= t for f in fixed)


# ---------- input ----------

def load(path):
    with open(path, encoding='utf-8') as f:
        d = json.load(f)
    if 'scans' in d and 'after_vulns' in d.get('scans', {}):
        sub = os.path.join(os.path.dirname(os.path.abspath(path)), d['scans']['after_vulns'])
        print(f'sbom-report config: reading {sub}', file=sys.stderr)
        return load(sub)
    if d.get('bomFormat') == 'CycloneDX':
        return from_cdx(d)
    if 'Results' in d:
        return from_trivy(d)
    sys.exit(f'{path}: not a Trivy result, CycloneDX SBOM or sbom-report config')


def from_trivy(d):
    vulns, pkgs = [], []
    for r in d.get('Results', []):
        for p in r.get('Packages') or []:
            pkgs.append({'ga': p.get('Name'), 'version': p.get('Version'), 'path': p.get('FilePath', '')})
        for v in r.get('Vulnerabilities') or []:
            vulns.append({'id': v['VulnerabilityID'], 'ga': v['PkgName'], 'version': v['InstalledVersion'],
                          'fixed': split_fixed(v.get('FixedVersion')), 'severity': v.get('Severity', 'UNKNOWN'),
                          'title': v.get('Title', ''), 'path': v.get('PkgPath', ''), 'state': ''})
    return vulns, pkgs


def from_cdx(d):
    comps = {}
    pkgs = []
    def walk(cs):
        for c in cs or []:
            ga = f"{c['group']}:{c['name']}" if c.get('group') else c.get('name', '')
            path = next((p['value'] for p in c.get('properties', []) if p['name'].endswith('FilePath')), '')
            comps[c.get('bom-ref')] = (ga, c.get('version', ''), path)
            if c.get('type') == 'library':
                pkgs.append({'ga': ga, 'version': c.get('version', ''), 'path': path})
            walk(c.get('components'))
    walk(d.get('components'))
    vulns = []
    for v in d.get('vulnerabilities', []):
        rec = v.get('recommendation', '')
        fixed = re.findall(r'(?<![\w.])(\d+(?:\.[\w-]+)+)', rec)
        sev = next((r.get('severity', '') for r in v.get('ratings', []) if r.get('severity')), 'unknown').upper()
        for a in v.get('affects', []):
            ga, ver, path = comps.get(a['ref'], (None, None, ''))
            if not ga:
                m = re.match(r'pkg:maven/([^/]+)/([^@]+)@(.+)', a['ref'])
                if not m:
                    continue
                ga, ver = f'{m[1]}:{m[2]}', m[3]
            vulns.append({'id': v['id'], 'ga': ga, 'version': ver, 'fixed': fixed, 'severity': sev,
                          'title': v.get('description', '')[:120], 'path': path,
                          'state': v.get('analysis', {}).get('state', '')})
    return vulns, pkgs


# ---------- knowledge files ----------

def load_blockers(extra):
    files = [os.path.join(HERE, '..', '..', 'sbom-report', 'references', 'library-blockers.json')] + (extra or [])
    libs, replaced = {}, {}
    for f in files:
        if os.path.exists(f):
            with open(f, encoding='utf-8') as fh:
                d = json.load(fh)
            libs.update(d.get('libraries', {}))
            replaced.update(d.get('replaced', {}))
    with open(os.path.join(HERE, '..', 'references', 'replacements.json'), encoding='utf-8') as fh:
        for k, v in json.load(fh)['replacements'].items():
            replaced.setdefault(k, v['to'])
    return libs, replaced


def load_lines():
    with open(os.path.join(HERE, '..', 'references', 'java-baselines.json'), encoding='utf-8') as f:
        return json.load(f)['lines']


def requirement(ga, version, lines):
    """Strongest Java/jakarta requirement that applies to ga at version."""
    best = None
    for l in lines:
        if fnmatch.fnmatch(ga, l['match']) and vkey(version) >= vkey(l['from']):
            if best is None or vkey(l['from']) > vkey(best['from']):
                best = l
    return best


def allowed(ga, version, lines, java, server):
    r = requirement(ga, version, lines)
    if not r:
        return True, ''
    if r['java'] > java:
        return False, f"{r['note']} needs Java {r['java']}"
    if r.get('jakarta') and server == 'javax':
        return False, f"{r['note']} uses jakarta.* (needs a Jakarta EE server)"
    return True, ''


# ---------- project scan ----------

def ns(tag):
    return tag.split('}', 1)[-1]


def child(e, name):
    for c in e:
        if ns(c.tag) == name:
            return c
    return None


def text(e, name):
    c = child(e, name)
    return (c.text or '').strip() if c is not None else ''


def scan_project(root):
    base = os.path.dirname(os.path.abspath(root))
    poms, jars, modules = [], collections.defaultdict(list), []
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in SKIP_DIRS]
        for fn in fns:
            p = os.path.join(dp, fn)
            if fn == 'pom.xml':
                poms.append(p)
            elif fn.endswith('.jar'):
                jars[fn].append(os.path.relpath(p, os.path.dirname(os.path.abspath(root))))
            elif fn == 'module.xml':
                modules.append(p)
    decl = collections.defaultdict(list)   # ga -> [{file, section, version, property}]
    props = {}                             # name -> (file, value)
    boms, java = [], None
    for p in poms:
        try:
            r = ET.parse(p).getroot()
        except ET.ParseError:
            continue
        rel = os.path.relpath(p, base)
        pr = child(r, 'properties')
        for c in (pr if pr is not None else []):
            props[ns(c.tag)] = (rel, (c.text or '').strip())
            if ns(c.tag) in ('maven.compiler.release', 'maven.compiler.target', 'maven.compiler.source', 'java.version') and java is None:
                m = re.match(r'(?:1\.)?(\d+)', (c.text or '').strip())
                java = int(m[1]) if m else None
        par = child(r, 'parent')
        if par is not None:
            boms.append({'file': rel, 'kind': 'parent', 'ga': f"{text(par, 'groupId')}:{text(par, 'artifactId')}",
                         'version': text(par, 'version')})
        for e in r.iter():
            if ns(e.tag) != 'dependency':
                continue
            ga = f"{text(e, 'groupId')}:{text(e, 'artifactId')}"
            ver = text(e, 'version')
            decl[ga].append({'file': rel, 'version': ver, 'scope': text(e, 'scope'), 'type': text(e, 'type')})
            if text(e, 'scope') == 'import':
                boms.append({'file': rel, 'kind': 'bom', 'ga': ga, 'version': ver})
        # mark dependencyManagement entries
        dm = child(r, 'dependencyManagement')
        if dm is not None:
            ds = child(dm, 'dependencies')
            for e in (ds if ds is not None else []):
                ga = f"{text(e, 'groupId')}:{text(e, 'artifactId')}"
                for d in decl[ga]:
                    if d['file'] == rel and d['version'] == text(e, 'version'):
                        d['managed'] = True
    mods = {}
    for m in modules:
        try:
            with open(m, encoding='utf-8', errors='replace') as f:
                body = f.read()
        except OSError:
            continue
        for jar in re.findall(r'resource-root\s+path="([^"]+\.jar)"', body):
            jp = os.path.normpath(os.path.join(os.path.dirname(m), jar))
            mods[os.path.relpath(jp, base)] = os.path.relpath(m, base)
    return {'decl': decl, 'props': props, 'boms': boms, 'jars': jars, 'modules': mods, 'java': java,
            'poms': [os.path.relpath(p, base) for p in poms], 'base': base}


def dep_tree(root):
    if not shutil.which('mvn'):
        print('mvn not found: skipping --tree', file=sys.stderr)
        return {}
    out = os.path.join(os.path.abspath(root), 'target', 'sbom-fix-tree.txt')
    os.makedirs(os.path.dirname(out), exist_ok=True)
    r = subprocess.run(['mvn', '-q', '-B', 'dependency:tree', f'-DoutputFile={out}', '-DappendOutput=true'],
                       cwd=root, capture_output=True, text=True, shell=(os.name == 'nt'))
    if r.returncode or not os.path.exists(out):
        tail = (r.stdout + r.stderr).strip().splitlines()[-1:]
        print('mvn dependency:tree failed: ' + ' '.join(tail), file=sys.stderr)
        return {}
    chains = collections.defaultdict(list)
    stack = []
    with open(out, encoding='utf-8') as f:
        for raw in f:
            m = re.match(r'^((?:[| ]  )*)[+\\]- (\S+)', raw)
            if not m:
                stack = [raw.strip()]
                continue
            depth = len(m[1]) // 3 + 1
            coord = m[2].split(':')
            stack = stack[:depth] + [':'.join(coord[:2]) + ':' + (coord[3] if len(coord) > 4 else coord[-2])]
            ga = ':'.join(coord[:2])
            if depth > 1:
                chains[ga].append(' > '.join(stack[1:]))
    os.remove(out)
    return chains


def where(ga, version, paths, proj, chains):
    """Plain description of where the library comes from, and how to change it."""
    notes = []
    if proj:
        ds = proj['decl'].get(ga, [])
        for d in ds:
            v = d['version']
            m = re.fullmatch(r'\$\{([^}]+)\}', v or '')
            if m and m[1] in proj['props']:
                f, val = proj['props'][m[1]]
                notes.append({'how': 'property', 'file': f, 'detail': f'version property <{m[1]}> = {val} (used in {d["file"]})'})
            elif v:
                notes.append({'how': 'managed' if d.get('managed') else 'direct', 'file': d['file'],
                              'detail': f'{"dependencyManagement" if d.get("managed") else "dependency"} version {v}'})
            else:
                notes.append({'how': 'inherited', 'file': d['file'],
                              'detail': 'declared without a version: managed by a parent or BOM (' +
                                        ', '.join(f"{b['ga']} {b['version']}" for b in proj['boms']) + ')'})
        if not ds:
            via = chains.get(ga, [])
            if via:
                notes.append({'how': 'transitive', 'file': proj['poms'][0] if proj['poms'] else '',
                              'detail': 'transitive via ' + '; '.join(sorted(set(via))[:3])})
            if proj['boms']:
                notes.append({'how': 'bom', 'file': proj['boms'][0]['file'],
                              'detail': 'version may be managed by ' + ', '.join(f"{b['kind']} {b['ga']} {b['version']}" for b in proj['boms'])
                                        + ': check with mvn help:effective-pom; override with the BOM\'s version property or a dependencyManagement entry'})
        jar = f"{ga.split(':')[1]}-{version}.jar"
        for p in proj['jars'].get(jar, []):
            rel = p
            mod = proj['modules'].get(rel)
            notes.append({'how': 'module' if mod else 'jar', 'file': mod or rel,
                          'detail': f'jar file {rel}' + (f' listed in {mod}' if mod else '')})
        if not ds and not proj['boms'] and not any(n['how'] in ('jar', 'module') for n in notes) and proj['poms'] and not chains.get(ga):
            notes.append({'how': 'transitive', 'file': proj['poms'][0],
                          'detail': 'not declared in any pom: transitive (rerun with --tree to see which dependency brings it)'})
    if not notes:
        for p in sorted(set(paths))[:3]:
            if p:
                notes.append({'how': 'scanned-path', 'file': p, 'detail': f'found by the scan at {p}'})
    return notes


_CENTRAL = {}


def central_versions(ga):
    """Released versions on Maven Central, or None when it cannot be reached."""
    if ga not in _CENTRAL:
        g, a = ga.split(':')
        url = f"https://repo1.maven.org/maven2/{g.replace('.', '/')}/{a}/maven-metadata.xml"
        body = None
        try:
            with urllib.request.urlopen(url, timeout=15) as r:
                body = r.read().decode()
        except Exception as e:
            # python.org builds on macOS often lack CA certificates; curl uses the system store
            if shutil.which('curl'):
                r = subprocess.run(['curl', '-sfL', '--max-time', '15', url], capture_output=True, text=True)
                body = r.stdout if r.returncode == 0 else None
            if body is None:
                print(f'{ga}: not on Maven Central, or Central not reachable ({e})', file=sys.stderr)
        _CENTRAL[ga] = re.findall(r'<version>([^<]+)</version>', body) if body else None
    return _CENTRAL[ga]


def latest_in_line(ga, target):
    vs = central_versions(ga)
    if vs is None:
        return None
    same = [v for v in vs if stable(v) and line(v) == line(target) and vkey(v) >= vkey(target)]
    return max(same, key=vkey) if same else None


# ---------- planning ----------

def family_key(ga, version):
    g = ga.split(':')[0]
    g = re.sub(r'^(com\.fasterxml\.jackson)\..*', r'\1', g)
    g = re.sub(r'^(org\.eclipse\.jetty)\..*', r'\1', g)
    g = re.sub(r'^(org\.apache\.tomcat)(\.embed)?$', r'\1', g)
    return f'{g}@{version}'


def plan(vulns, pkgs, java, server, lines, blockers, replaced, proj, chains, latest):
    by_lib = collections.OrderedDict()
    for v in vulns:
        by_lib.setdefault((v['ga'], v['version']), []).append(v)
    entries = []
    for (ga, ver), vs in by_lib.items():
        cves = {}
        for v in vs:
            cves.setdefault(v['id'], v)
        cands = sorted({f for v in cves.values() for f in v['fixed'] if vkey(f) > vkey(ver) and stable(f)}, key=vkey)
        if not cands:
            cands = sorted({f for v in cves.values() for f in v['fixed'] if vkey(f) > vkey(ver)}, key=vkey)
        public = central_versions(ga) if latest else None
        paid = [c for c in cands if public is not None and c not in public]
        cands = [c for c in cands if c not in paid]
        scored = []
        for c in cands:
            ok, why = allowed(ga, c, lines, java, server)
            n = sum(fixes(c, v['fixed']) for v in cves.values())
            dist = 0 if line(c) == line(ver) else 1 if line(c, 1) == line(ver, 1) else 2
            scored.append({'version': c, 'fixes': n, 'allowed': ok, 'why': why, 'dist': dist})
        ok_c = [s for s in scored if s['allowed'] and s['fixes']]
        best = max(ok_c, key=lambda s: (s['fixes'], -s['dist'], [-x for _, x in vkey(s['version'])]), default=None)
        if best and best['dist'] == 2:
            # a major jump anyway: go to the newest allowed line, older lines are usually end-of-life
            best = max((s for s in ok_c if s['fixes'] == best['fixes']), key=lambda s: vkey(s['version']))
        full = [s for s in scored if s['fixes'] == len(cves)]
        full = min(full, key=lambda s: (s['dist'], vkey(s['version'])), default=None)
        nofix = [i for i, v in cves.items() if not v['fixed']]
        known = blockers.get(ga)
        if best:
            unfixed = [i for i, v in cves.items() if not fixes(best['version'], v['fixed'])]
            action = ('patch' if best['dist'] == 0 else 'minor' if best['dist'] == 1 else 'major')
            if unfixed:
                action += '-partial'
        else:
            unfixed = list(cves)
            action = 'nofix' if len(nofix) == len(cves) else 'blocked'
        # a recorded blocker (sbom-report's library-blockers.json) whose fixed_in line the target reaches:
        # the upgrade is known not to work on this platform (e.g. OGNL 3.4 needs Struts 7)
        if best and known and known.get('category') in ('java17', 'eol', 'paid'):
            m = re.match(r'(\d+(?:\.\d+)?)', known.get('fixed_in', ''))
            if m and vkey(best['version']) >= vkey(m[1]):
                below = [s for s in ok_c if vkey(s['version']) < vkey(m[1])]
                lower = max(below, key=lambda s: (s['fixes'], [-x for _, x in vkey(s['version'])]), default=None)
                blocked_version = best['version']
                if lower:
                    best = lower
                    unfixed = [i for i, v in cves.items() if not fixes(best['version'], v['fixed'])]
                    action = ('patch' if best['dist'] == 0 else 'minor' if best['dist'] == 1 else 'major') + ('-partial' if unfixed else '')
                    best = dict(best, blocked_version=blocked_version)
                else:
                    unfixed, action = list(cves), 'blocked'
                    best = dict(best, blocked_target=True, blocked_version=blocked_version)
        paid_fix = [p for p in paid if allowed(ga, p, lines, java, server)[0]]
        if action in ('blocked', 'nofix') and paid_fix:
            action = 'paid'
        rep = replaced.get(ga)
        if rep and rep.split(':')[:2] == ga.split(':')[:2]:
            rep = None
        if rep and action in ('nofix', 'blocked', 'paid'):
            action = 'replace'
        e = {
            'library': ga, 'installed': ver, 'family': family_key(ga, ver),
            'cves': len(cves), 'severity': dict(collections.Counter(v['severity'] for v in cves.values())),
            'action': action,
            'target': best['version'] if best and not best.get('blocked_target') else None,
            'target_fixes': best['fixes'] if best and not best.get('blocked_target') else 0,
            'blocked_target': best.get('blocked_version') if best else None,
            'full_fix': full['version'] if full else None,
            'full_fix_blocked': (full['why'] if full and not full['allowed'] else ''),
            'unfixed_at_target': unfixed, 'no_fix_released': nofix,
            'replacement': rep, 'known_blocker': known,
            'not_on_central': paid,
            'where': where(ga, ver, [v['path'] for v in vs], proj, chains),
            'vex': sorted({v['state'] for v in vs if v['state']}),
            'cve_list': [{'id': i, 'severity': v['severity'], 'fixed': v['fixed'], 'title': v['title']}
                         for i, v in sorted(cves.items(), key=lambda kv: SEV.index(kv[1]['severity']) if kv[1]['severity'] in SEV else 9)],
        }
        if latest and e['target']:
            e['latest_in_line'] = latest_in_line(ga, e['target'])
        if proj and e['target']:
            for w in e['where']:
                m = re.search(r'(?:= |version )(\d[\w.-]*)', w['detail'])
                if w['how'] in ('direct', 'managed', 'property') and m and vkey(m[1]) >= vkey(e['target']):
                    e['already_in_project'] = m[1]
        entries.append(e)

    # families: libraries released together (same group and version) move together
    fam = collections.defaultdict(list)
    for e in entries:
        fam[e['family']].append(e)
    for key, es in fam.items():
        tgts = [e['target'] for e in es if e['target']]
        g, v = key.split('@')
        siblings = sorted({p['ga'] for p in pkgs if p['version'] == v and family_key(p['ga'], p['version']) == key} - {e['library'] for e in es})
        if len(es) > 1 or siblings:
            t = max(tgts, key=vkey) if tgts else None
            for e in es:
                e['family_members'] = sorted({x['library'] for x in es} | set(siblings))
                e['family_target'] = t
    order = {'patch': 0, 'minor': 1, 'patch-partial': 2, 'minor-partial': 3, 'major': 4, 'major-partial': 5,
             'replace': 6, 'paid': 7, 'blocked': 8, 'nofix': 9}
    entries.sort(key=lambda e: (order.get(e['action'], 9), -e.get('severity', {}).get('CRITICAL', 0),
                                -e.get('severity', {}).get('HIGH', 0), e['library']))
    return entries


ACTION_TEXT = {
    'patch': 'Patch upgrade in the same line',
    'minor': 'Minor upgrade (same major version)',
    'major': 'Major upgrade: API changes likely',
    'patch-partial': 'Patch upgrade fixes some; the rest need a line that is blocked',
    'minor-partial': 'Minor upgrade fixes some; the rest need a line that is blocked',
    'major-partial': 'Major upgrade fixes some; the rest need a line that is blocked',
    'replace': 'Replace with another artifact',
    'blocked': 'Blocked: the fix needs a newer Java or a Jakarta EE server',
    'nofix': 'No fixed version released',
    'paid': 'Fixed only in releases that are not on Maven Central (commercial support)',
}


def sevs(d):
    return ' '.join(f'{k[0]}{d[k]}' for k in SEV if d.get(k))


def write_md(entries, meta, path):
    L = [f"# Fix plan: {meta['input']}", '',
         f"Java {meta['java']}, {meta['server']} server. {sum(e['cves'] for e in entries)} findings in "
         f"{len(entries)} libraries.", '']
    tally = collections.Counter(e['action'] for e in entries)
    fixable = sum(e['target_fixes'] for e in entries)
    L += [f"An upgrade allowed on this platform removes {fixable} of {sum(e['cves'] for e in entries)} findings. "
          + ', '.join(f"{n} {a}" for a, n in tally.items()) + '.', '',
          '| # | Library | Installed | Action | Target | Fixes | Severity | Where |', '|---|---|---|---|---|---|---|---|']
    for i, e in enumerate(entries, 1):
        w = e['where'][0] if e['where'] else {}
        tgt = e['target'] or (e['replacement'] and f"-> {e['replacement']}") or '-'
        if e.get('latest_in_line') and e['latest_in_line'] != e['target']:
            tgt += f" (latest {e['latest_in_line']})"
        L.append(f"| {i} | `{e['library']}` | {e['installed']} | {e['action']} | {tgt} | "
                 f"{e['target_fixes']}/{e['cves']} | {sevs(e['severity'])} | {w.get('how', '')} {w.get('file', '')} |")
    L.append('')
    for i, e in enumerate(entries, 1):
        L += [f"## {i}. {e['library']} {e['installed']}", '', f"**{ACTION_TEXT.get(e['action'], e['action'])}.**", '']
        if e['target']:
            L.append(f"- Target: **{e['target']}**, fixes {e['target_fixes']} of {e['cves']}"
                     + (f"; newest in that line: {e['latest_in_line']}" if e.get('latest_in_line') else ''))
        if e.get('blocked_target'):
            L.append(f"- {e['blocked_target']} would fix more, but a recorded blocker says that line does not work here (below)")
        if e['full_fix'] and e['full_fix'] not in (e['target'], e.get('blocked_target')):
            L.append(f"- Fixes all at {e['full_fix']}" + (f" (blocked: {e['full_fix_blocked']})" if e['full_fix_blocked'] else ''))
        if e['unfixed_at_target']:
            L.append(f"- {'Left after the target' if e['target'] else 'Not fixable on this platform'}: {', '.join(e['unfixed_at_target'])}")
        if e['no_fix_released']:
            L.append(f"- No fixed version released for: {', '.join(e['no_fix_released'])}")
        if e.get('not_on_central'):
            L.append(f"- Fixed versions not on Maven Central (commercial-support releases): {', '.join(e['not_on_central'])}")
        if e['replacement']:
            L.append(f"- Known replacement: `{e['replacement']}` (see references/replacements.json; not always drop-in)")
        if e.get('family_members'):
            L.append(f"- Same release family, upgrade together to {e.get('family_target') or 'one version'}: "
                     + ', '.join(f'`{m}`' for m in e['family_members']))
        if e.get('already_in_project'):
            L.append(f"- This checkout already declares {e['already_in_project']}: fixed here, rescan to confirm")
        if e['known_blocker'] and (e.get('blocked_target') or e['action'].endswith('partial') or e['action'] in ('blocked', 'paid', 'nofix', 'replace')):
            kb = e['known_blocker']
            L.append(f"- Known blocker ({kb.get('category')}, fixed in {kb.get('fixed_in', '?')}): {kb.get('reason', '')}")
        for w in e['where']:
            L.append(f"- Where: {w['how']}: {w['detail']}" + (f" ({w['file']})" if w['file'] and w['file'] not in w['detail'] else ''))
        if e['vex']:
            L.append(f"- VEX state in the report: {', '.join(e['vex'])}")
        L += ['', '| CVE | Severity | Fixed in |', '|---|---|---|']
        for c in e['cve_list']:
            L.append(f"| {c['id']} | {c['severity']} | {', '.join(c['fixed']) or 'none'} |")
        L.append('')
    with open(path, 'w', encoding='utf-8') as f:
        f.write('\n'.join(L))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('input')
    ap.add_argument('--project', action='append', default=[])
    ap.add_argument('--java', type=int)
    ap.add_argument('--server', choices=['javax', 'jakarta'], default='javax')
    ap.add_argument('--tree', action='store_true')
    ap.add_argument('--latest', action='store_true')
    ap.add_argument('--blockers', action='append')
    ap.add_argument('--out', default='fix-plan')
    a = ap.parse_args()

    vulns, pkgs = load(a.input)
    if not vulns:
        print('No findings in the input: nothing to fix.')
        return
    proj = None
    for root in a.project:
        p = scan_project(root)
        if proj is None:
            proj = p
            continue
        for ga, ds in p['decl'].items():
            proj['decl'][ga] += ds
        for k, v in p['jars'].items():
            proj['jars'].setdefault(k, []).extend(v)
        proj['props'].update({k: v for k, v in p['props'].items() if k not in proj['props']})
        proj['modules'].update(p['modules'])
        proj['boms'] += p['boms']
        proj['poms'] += p['poms']
        proj['java'] = proj['java'] or p['java']
    java = a.java or (proj and proj['java']) or 8
    chains = {}
    if a.tree:
        for root in a.project:
            if os.path.exists(os.path.join(root, 'pom.xml')):
                for k, v in dep_tree(root).items():
                    chains[k] = chains.get(k, []) + v
    blockers, replaced = load_blockers(a.blockers)
    entries = plan(vulns, pkgs, java, a.server, load_lines(), blockers, replaced, proj, chains, a.latest)
    meta = {'input': os.path.basename(a.input), 'java': java, 'server': a.server, 'project': a.project}
    with open(a.out + '.json', 'w', encoding='utf-8') as f:
        json.dump({'meta': meta, 'libraries': entries}, f, indent=1)
    write_md(entries, meta, a.out + '.md')

    total = sum(e['cves'] for e in entries)
    fix = sum(e['target_fixes'] for e in entries)
    print(f"{total} findings in {len(entries)} libraries (Java {java}, {a.server}); upgrades allowed here remove {fix}.")
    for e in entries:
        t = e['target'] or (e['replacement'] and 'replace: ' + e['replacement']) or '-'
        done = f"  (checkout has {e['already_in_project']})" if e.get('already_in_project') else ''
        print(f"  {e['action']:<14} {e['library']} {e['installed']} -> {t}  [{e['target_fixes']}/{e['cves']}]{done}")
    print(f"Wrote {a.out}.md and {a.out}.json")


if __name__ == '__main__':
    main()

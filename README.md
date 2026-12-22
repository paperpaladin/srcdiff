# srcdiff

Finds code in a published artifact that was never in the repository.

This is the xz-utils shape. The backdoor was not in the git tree. It was in the
release tarball, in build machinery that nobody was diffing against the source.
The check is trivial to state and annoying to do well.

```
$ python3 srcdiff.py audit attrs
package : attrs 26.1.0
sdist   : attrs-26.1.0.tar.gz
repo    : github.com/python-attrs/attrs
cache   : cf90b26d3c21d9da-attrs-26.1.0.tar.gz, 952055B, verified against its published sha256 d03ceb89cb32
cache   : 88a0ba48035d41c5-26.1.0, 952198B, UNPINNED (ea97d5c2b587): no published digest for this URL, so this proves only that the entry has not changed on disk
tag     : 26.1.0

130 files in the sdist, 129 in the repo at 26.1.0

  data-differs: non-code content differs
      .git_archival.txt
     1  generated: only in the artifact, but known to be generated (suppressed, -v to list)

No suspicious findings. Divergence is all generated or expected.
```

Standard library only. No `requests`, no `packaging`, no `diffoscope`.

`make` or `make test` runs everything below. `make audit PKG=attrs VER=26.1.0`
does one live package. `make clean` keeps `cache/`; `make distclean` removes
it. `t/mkxzfixtures.sh` is deliberately not part of `make test`: it rebuilds
the committed fixtures from upstream and needs 3MB of download, so it runs
when the fixtures need regenerating and not otherwise. Those are all the
targets and all the scripts.

## The actual problem

Legitimate divergence is the norm, not the exception. An sdist contains
`PKG-INFO` and `*.egg-info/` that no repository has. A repository contains
`.github/`, `tests/`, and `tox.ini` that no sdist ships. `setuptools-scm`
generates `_version.py`. `git archive` substitutes `.git_archival.txt`. Autotools
generates `configure` and `Makefile.in`.

So the work is not diffing. It is **suppressing that noise without suppressing
the one finding that matters**. A tool that flags everything is as useless as one
that flags nothing, so the tests check severity bucketing and not just
detection.

Findings are bucketed:

| bucket | meaning |
|---|---|
| **HIGH-VENDORED** | vendored build machinery that does not match the canonical upstream copy it claims to be, **the actual xz signature** |
| **HIGH** | code in the artifact with no counterpart in the repo |
| **MEDIUM** | code in both, with different content |
| repo-only | in the repo, missing from the artifact, not a usual exclusion |
| data-differs / artifact-only-data | non-code divergence |
| eol-only | differs only in line endings |
| generated / repo-only-expected | known-benign, counted and suppressed |

Exit 0 if nothing suspicious, 1 if HIGH or MEDIUM, 2 on error.

`--json` (before the subcommand) prints the same findings as one JSON object
on stdout and sends every progress line to stderr. The exit status does not
change. Every bucket above is present, empty ones as `[]`, and nothing is
suppressed. Each finding is `{"path": ..., "detail": ...}`, with `detail`
null when the text report shows only the path. The path is matched against the
archives' own file lists rather than split off at the first two spaces, since a
path can contain two spaces.

```
$ python3 srcdiff.py --json compare artifact.tar.gz repo.tar.gz 2>/dev/null
{"artifact_files": 4, "findings": {"HIGH": [{"detail": null, "path": "src/evil.py"}], ...},
 "mode": "compare", "repo_files": 3, "suspicious": 3, "unverifiable": 0, ...}
```

The suite holds `--json` to the `-v` text report of the same run: the same
findings, the same split, the same exit code. That is a check that the two
renderings agree, not an outside authority, and it claims no more.

## Tests

16 planted divergences, each checked for detection and correct bucket, a
corpus of 20 real packages that must come back clean, the download cache's
refusal paths, and one published sdist against the git tag it claims to come
from.

```
$ make test
ok   identical archives are clean
ok   extra .py in the artifact is HIGH
ok   extra .sh in the artifact is HIGH
ok   extra .m4 in the artifact is HIGH
ok   extra .so in the artifact is HIGH
ok   changed .py content is MEDIUM
ok   PKG-INFO only in the artifact is suppressed
...
ok   clean release does not flag build-to-host.m4
ok   tampered release DOES flag build-to-host.m4
ok   and the tampered copy is reported as same-version, different-content
ok   clean run suppresses the vendored version skew
ok   clean run has at most 2 HIGH-VENDORED entries
ok   the only new finding is the injected file
ok   and it is build-to-host.m4
ok   tampered release exits nonzero
ok   the known nls.m4 survivor is still reported, not suppressed
...
ok   corpus pip-26.2.1.dist-info: 882 files, 0 HIGH, exit 0
ok   corpus pygments-2.21.0.dist-info: 693 files, 0 HIGH, exit 0
...
ok   corpus: no package is red
ok   corpus: 5945 comparisons, a substantial number (>= 4000)
ok   planted .py in a corpus artifact is exactly 1 HIGH
ok   ...and the corpus run goes red
ok   planted tampered build-to-host.m4 is 1 HIGH-VENDORED
ok   ...and that corpus run goes red too
ok   cache: a pinned entry that verifies is served from disk
ok   cache: a pinned entry whose bytes do not match the pin is refused
ok   cache: an unpinned entry is served, and announced as UNPINNED
ok   cache: an unpinned entry that changed on disk is refused
ok   cache: an entry with no recorded hash is refused, not trusted
ok   cache: an unversioned metadata query is not served from the cache
ok   cache: two URLs with the same basename get different entries
ok   cache: a download writes the entry and its recorded hash
ok   cache: ...and the next read verifies against it with no request
live pair: attrs-26.1.0 sdist 952055B (pinned), git tag 952198B (unpinned)
ok   live pair: file counts on both sides
ok   live pair: 0 HIGH, 0 HIGH-VENDORED, 0 MEDIUM, exit 0
ok   live pair: a planted .py in the real sdist is exactly 1 HIGH
ok   live pair: ...and that run goes red
ok   live pair: a warm cache serves the sdist with no network request
ok   live pair: ...and the tag tarball too, announced as UNPINNED
...

72 passed, 0 failed, 0 skipped  (budget 72/72)
```

**The budget is the point of that last line.** Every assertion has to end up
passed, failed or skipped with a count, and the three have to add up to 72. A
skip that does not count itself shrinks the denominator while the green line
keeps its shape, which is how a run that checked half of what it used to
reports the same way as a full one. Measured in four degraded
configurations: no xz fixtures gives 63 passed and 9 skipped, no corpus gives
46 and 26, no network on a cold cache gives 66 and 6, and all three at once
gives 31 and 41. Every one of them still prints 72 of 72, and every one exits
0, because a skip is not a failure.

A lone clone with no sibling repositories beside it runs all 72. srcdiff reads
nothing outside its own directory, so there is nothing for it to report as
unchecked on that account.

A detector nobody has watched fail is not evidence, so every suppression rule has
a test proving it suppresses the benign case, and the code-shaped cases have
tests proving they survive it. `build-to-host.m4` and `build-to-host.sh`: the
actual xz filenames, are in there.

The offline `compare` mode is what most of this runs through: it takes two
local archives and does the same comparison. The live pair at the end is the
one part that needs the network, once, and after that it reads `cache/`; with
neither it skips its six assertions by name and the budget still reads 72.

## The clean corpus: the false positives, counted

The hard invariant has two halves and the second one is the one that fails
quietly. A tool with no false negatives and sixteen false positives per release
is useless, which is what this one was until the xz test above. So twenty real
packages are compared on every `make test`, and all of the suspicious buckets
have to come back empty.

```
corpus: /home/x/.../site-packages
corpus: 78 installed distributions, 55 qualify, largest 20 taken
corpus:    1 dropped, editable install, no shipped tree
corpus:    9 dropped, fewer than 10 files outside .dist-info
corpus:   13 dropped, ships compiled objects
corpus: 3787 corpus files re-hashed against their publisher manifest, 0 mismatches
corpus totals: 20 packages, 5945 file comparisons
corpus totals: HIGH 0, HIGH-VENDORED 0, MEDIUM 0
corpus totals, lower severity: artifact-only-data 151, generated 2138
```

Those counts are from a run on 2 November 2026 and they move with the host.
The README said 5942 and 2135 for a fortnight while a live run printed 5945
and 2138: three more `.pyc` files had been compiled into the corpus trees in
the meantime, which lands in `generated` and in the comparison total
together. The suite asserts a floor of 4000 rather than the exact figure,
because the exact figure is a property of this machine, and it prints the
live number so the drift is visible instead of being something only a careful
reader of two documents would notice.

**Where it comes from.** Installed Python distributions in a `site-packages`
directory on this machine: pip, pygments, tzdata, pytz, reportlab,
pyasn1-modules, playwright, mcp, patchright, python-docx, pydantic, rich,
pytest, google-auth, oauthlib, markdown-it-py, pypdf, anyio, uvicorn,
jsonschema. Nothing is fetched and nothing is vendored into this repository.
The trees are read where they already live; if no qualifying directory exists
the section prints four `SKIP` lines naming where it looked and how many
assertions did not run, and `SRCDIFF_CORPUS_SITE_PACKAGES` points it elsewhere.
Selection is a rule, not a list: every distribution that has a manifest, is not
an editable install, ships no compiled object, has at least ten files and
verifies; the largest twenty of those.

**How "known-clean" is established**, per package, on every run. A wheel
install leaves the publisher's own file manifest in `<dist>.dist-info/RECORD`,
one line per file with its sha256. Every file the manifest hashes is re-hashed
and must still match: 3787 of them, 0 mismatches. A distribution that fails is
dropped and named rather than counted.

**What that claim is worth, and what it is not.** It establishes that the tree
on disk is byte-for-byte the artifact that was published. It does **not**
establish that the published artifact matched its upstream repository, which is
the thing srcdiff exists to check, and no machine-local oracle can: that needs
the repository, and the repository is on the network. So the corpus compares
the filesystem against a manifest rather than an artifact against a git tree,
and the xz fixtures stay the only place where a real artifact meets a real
repo.

**The two sides.** The artifact is every file actually on disk under the
distribution's top-level directories, found by walking. The repo side is what
the publisher's manifest accounts for, minus what the installer writes after
unpacking (`__pycache__/*.pyc`, and the `.dist-info` directory itself). The two
come from independent authorities, a directory walk and a manifest, which is
what makes zero mean something: a `.py` in a package directory that no manifest
accounts for lands in HIGH, exactly as a `.py` in a tarball that no repository
accounts for does. That is reachable for every one of the ~2000 code files in
the corpus.

**The 151 lower-severity findings are all one thing**, and they are left
reported. Every one is a file inside a `.dist-info` directory: `METADATA`,
`RECORD`, `WHEEL`, `INSTALLER`, `entry_points.txt`, `top_level.txt` and license
texts. None is code, so none can reach HIGH, and the exit status is unaffected.
No `.dist-info` suppression rule was added, because `.dist-info` is a wheel
artifact and this tool compares sdists: a rule that can only fire on input the
tool does not accept is a rule with nothing to test it. If wheels ever stop
being a non-goal, that is the moment to add it, with the two tests the
invariant demands.

### What a clean corpus does not prove

A corpus that has only ever seen clean input cannot tell "no false positives"
from "finds nothing at all", so the sensitivity was measured by mutating
`srcdiff.py`, not assumed:

| mutation | corpus |
|---|---|
| `is_code()` forced True, the flags-everything failure | **red**, all 20 packages, 151 HIGH, 26 failed assertions |
| `is_code()` forced False, HIGH can never fire | **red**, 9 failed assertions |
| `".pyc"` added to `CODE_EXT` | green |
| the `\.pyc$` rule deleted from `GENERATED` | green |

Re-measured 2 November 2026. Both green rows are still green and both red
rows still red, with the counts above.

The last two are the honest limitation. The 2138 `.pyc` files are held back
from HIGH by the suppression rule *and* by not having a code extension, and
either alone is enough, so a clean corpus run is no evidence at all about the
`.pyc` rule. The first two are why the section is worth running: the
flags-everything failure is exactly what the false-positive half of the
invariant exists to catch, and it is caught.

Two defects are planted on every run rather than only when someone remembers
to check: a `.py` payload injected into the first package's artifact, which
must produce exactly 1 HIGH and turn the run red, and the host's real
`/usr/share/aclocal/build-to-host.m4` with its serial intact and a comment
appended, which must produce exactly 1 HIGH-VENDORED. Same technique as
`t/mkxzfixtures.sh`, no payload of any kind.

## The download cache, and what it is worth

Fetched archives are kept in `cache/` so a re-run does not re-fetch. That is
also the part worth being careful about, because a cache changes what the
suite measures, and three things go wrong if it is treated as plumbing.

**A cache entry is re-hashed on every read, not checked once on download.** A
file sitting on disk under the right name is not evidence of anything: that
description fits a stale file nobody has noticed exactly as well as it fits a
cache. So every read hashes the bytes, and there are two strengths of answer:

- the sdist is pinned to the sha256 PyPI publishes for that exact file. An
  authority srcdiff does not control, and a mismatch is an error that names
  both digests and refuses to repair itself, because different bytes under a
  pinned name is the thing a pin exists to catch.
- the git tag tarball has no pin, because codeload publishes no digest for it
  and does not promise byte-identical output for the same tag. It gets a
  sidecar hash written at download time, which catches an entry that changed
  on disk afterwards and establishes nothing at all about whether the original
  download was the right bytes. The log prints `UNPINNED` with that
  distinction spelled out, every read, in the place a reader would otherwise
  see the word "cache" and think "verified".

An entry with no recorded hash is refused rather than used, which is the case
that otherwise swallows the whole scheme: delete one sidecar and the entry it
described goes back to being trusted for being present.

One URL is deliberately never cached. `audit PACKAGE` with no version asks
what the latest release is, and that is the only question here whose right
answer changes, so a cache hit would audit whatever was current the first time
anyone ran it.

**An absent cache is a loud skip with a count, and the suite's total does not
drop.** If the live pair is neither cached nor fetchable the six assertions it
owns are skipped by name, with what they would have covered, and the budget
line still reads 72. The alternative is the shape recorded repeatedly in
`projects/METHOD.md`: a missing corpus producing a green zero, which reads the
same as a full run.

**`make clean` keeps it; `make distclean` removes it.** 1.9MB for the attrs
sdist and its tag tarball, which `clean` has no business throwing away, and
`distclean` does. srcdiff had no `clean` target at all before this, so there
was nothing to correct; `sha2` is where that bit, with a `clean` discarding
5.4MB of downloaded CAVP vectors every run while its README said it preserved
them.

### A real artifact against a real repository

The cache is what makes this affordable on every run, and it is the reason the
item was worth doing rather than being plumbing. `attrs-26.1.0`'s published
sdist is compared against the `26.1.0` tag of `github.com/python-attrs/attrs`:
130 files against 129, 0 HIGH, 0 HIGH-VENDORED, 0 MEDIUM, exit 0. A planted
`.py` in the real sdist produces exactly 1 HIGH and turns the run red, so the
pair can go red and is not another clean-only measurement.

That is the second place in this suite where a real artifact meets a real
repository, and the first one on the path `audit` actually takes. The corpus
below compares a filesystem against a publisher manifest, and the xz fixtures
are one autotools project.

### What the cache is tested against

Nine assertions, all of them offline. `example.invalid` does not resolve, by
RFC 2606, so an assertion that gets its bytes back got them from disk and the
network cannot have quietly supplied them instead.

| mutation of `srcdiff.py` | result |
|---|---|
| the pin comparison in `verify_cached` deleted | **red**, 1 assertion |
| the sidecar comparison deleted | **red**, 1 |
| a missing sidecar treated as acceptable | **red**, 1 |
| `UNPINNED` in the log replaced with `verified` | **red**, 3 |
| `fetch` never reads the cache | **red**, 8 |
| `fetch` writes the entry but not its sidecar | **red**, 2 |
| unversioned metadata cached like everything else | **red**, 1 |
| the url digest dropped from the cache entry name | **red**, 1 |
| `skip()` not adding to the skipped count | green by default, **red** in any degraded run |
| the `.part` file and `os.replace` dropped | green |

Two of those need recording rather than celebrating. `skip()` not counting is
invisible on a healthy machine, because nothing skips, and the run that
catches it is a degraded one: with the corpus pointed at an empty directory it
prints `budget 46/72` and fails. The atomic rename survives because the window
it closes is an interrupted download, which the suite has no way to produce;
it stays because the failure it prevents is a cache entry whose sidecar
matches half a file.

Writing those found two harness defects of the kind `METHOD.md` warns about. A
mutant that stopped reading the cache reached for DNS inside an assertion and
died in a traceback, so the harness never printed its counters and the
mutation scored as nothing happening rather than as the eight red lines it
actually is. A mutant that stopped writing sidecars died the same way on its
own missing sidecar. Both helpers now return the error as a value, so a crash
reports as a failed assertion instead of taking the run with it.

## The xz test, and what it proved wrong

Everything above is a toy project with four files and one planted divergence.
Pointing the tool at a real release tarball is the only thing that answers the
question that matters, and the first time I did, the answer was no.

Against the genuine `xz-5.4.5` release tarball and its genuine git tag, srcdiff
produced **sixteen HIGH findings, all false**, and every one of them was an
`m4/*.m4` file present in the tarball and absent from git. Which is the exact
shape of the xz-utils backdoor. The real signal would have been one line in
seventeen. That is not a detector. It is noise with an extra row.

The cause is structural. `libtoolize` and `gettextize` vendor those macros in
from the build host, so the project's repository is simply the wrong oracle
for them. And a name-based allowlist cannot rescue it, because:

> `build-to-host.m4` is a **legitimate gettext macro.** It ships at
> `/usr/share/aclocal/build-to-host.m4` on any machine with gettext installed.
> The attacker did not invent a filename. They shipped a modified copy of a real
> one, which is precisely why it survived review.

So vendored files get a **second oracle**: the canonical copy on the build host.
And the in-band version marker: `serial` for m4 macros, `scriptversion` /
`timestamp` / `VERSION` for `build-aux` scripts, separates the two cases:

- marker differs -> a different upstream release, expected to differ, suppressed
- marker matches, bytes differ -> the file claims to be a revision it is not
  byte-identical to. **That is the signature.** A file modified in place does not
  advertise itself as a new release.

Result on the real artifacts: **16 false positives down to 1**, and an injected
`build-to-host.m4` surfaces immediately:

```
HIGH-VENDORED: vendored build machinery that does NOT match its canonical
               upstream copy -- this is the exact xz-utils signature
    m4/build-to-host.m4  serial 5, same as host, but content differs
                         (9242B canonical vs 9582B shipped, 8307c1f05ec9 vs 20f2290242b2)
    m4/nls.m4            serial 6, same as host, but content differs
                         (1236B canonical vs 1234B shipped, 421f67f14db7 vs dcd5942eb789)

22 vendored-version-skew (suppressed)
```

### Why the sample is not the real one

The compromised `xz-5.6.1` tarball has been purged from the archives it would be
fetched from: `snapshot.debian.org` carries only `5.6.1+really5.4.5-1`, Debian's
revert. That is correct hygiene on their part, and it means the actual artifact is
not obtainable.

So `t/mkxzfixtures.sh` reproduces the technique against a clean release: the
genuine `/usr/share/aclocal/build-to-host.m4`, serial left intact, one comment
appended. No malicious content of any kind. Detection keys on provenance and
never on recognising a payload, the only reason the check generalises
past this one incident, and the honest limit of what the test proves.

### The one false positive I left in

`m4/nls.m4` differs from this host's copy because upstream reflowed its header
comment from one line to two **without bumping the serial**. It stays reported.

One false positive in a 687-file tarball, which a human dismisses in ten seconds,
is a better place to stop than a normalisation rule broad enough to absorb
arbitrary comment changes. That rule would also absorb an injected comment block.

Fixtures are real trimmed upstream artifacts, regenerable with
`t/mkxzfixtures.sh`: a fixture nobody can rebuild is a magic number.

## The live run found a bug the tests could not

The first `audit` against a real package resolved the repository to
`github.com/sponsors/hynek`: a funding link, and parsed `sponsors` as the
owner. That fix prefers `project_urls` keys that actually claim to be source, and
rejects a list of `github.com` paths that are not repositories.

No planted-divergence test would ever have caught that, because it is in the
metadata-resolution step, not the comparison. Worth remembering before
trusting a suite that only tests the interesting part.

## Status

Works, on PyPI sdists against GitHub tags. Tag spelling is guessed from a short
list (`v1.2.3`, `1.2.3`, `release-1.2.3`, `REPO-1.2.3`) and the one that
worked is printed.

Not implemented: wheels (they contain compiled output, so they need a different
comparison entirely), npm or crates.io or distro tarballs, GitLab or Codeberg,
signature verification, and the bulk mode that walks the top N packages and
reports aggregate findings. That last one is the point of the project and it is
the next milestone.

The false-positive rate is measured over twenty packages, one real release
tarball and one published sdist against its git tag, which is not many. Two
of the three are narrower than they sound: the corpus compares a filesystem
against a publisher manifest rather than an artifact against a repository, and
the xz pair is a single autotools project. The honest statement is 1 false
positive on the xz release, 0 on attrs-26.1.0, 0 on 5945 manifest-checked
comparisons, and no measurement at all of the rate across the PyPI
population.

The downloads are cached now, which is what the next step needs: bulk mode
walks a thousand packages and cannot re-fetch two archives per package per
run. `--json` gives it findings it can aggregate. What is still missing is tag
resolution that reads the commit an sdist claims rather than guessing a tag
spelling.

## License

GPL-3.0-or-later.

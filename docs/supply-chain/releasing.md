# Releasing wd2l

A release is RPMs for RHEL 9 and RHEL 10, the wheel and sdist, and a signed container image on
the FIPS variant of Red Hat Hardened Images. Every file can be checked offline, inside an
enclave. Why it is built this way: [ADR-0004](../decisions/0004-container-base-image.md) (the base
image), [ADR-0005](../decisions/0005-quadlet.md) (running it under systemd) and
[ADR-0006](../decisions/0006-release-artifacts-and-signing.md) (the artifacts and how they are
signed), [ADR-0008](../decisions/0008-release-manifest.md) (the release manifest), and
[ADR-0009](../decisions/0009-sbom-content.md) and [ADR-0010](../decisions/0010-sbom-generator.md) (the
SBOMs, and the tool that makes them), and [ADR-0011](../decisions/0011-vulnerability-scanners.md)
(the vulnerability scanners).

## How a release is built

A version tag starts [`release.yml`](../../.github/workflows/release.yml). It runs every check
again from the tag, publishes, and stops at a **draft** release. A person reviews the draft and
publishes it.

```mermaid
flowchart LR
  tag["tag vX.Y.Z"] --> tests["tests<br/>pytest 3.9 and 3.12, lab"]
  tag --> image["image.yml<br/>lint, base-verify, wheel, build, reproducible,<br/>hardening, vuln-scan, security-review,<br/>sbom, functional, fips-tests,<br/>and the UBI 9 comparison image's jobs"]
  image --> rpm["rpm.yml<br/>EL9 and EL10 builds, 6 install tests"]
  tests --> publish["publish.yml<br/>push, mirror the bases, sign, attest,<br/>verify-published"]
  image --> publish
  rpm --> publish
  publish --> assets["assets<br/>the files, the release manifest,<br/>SHA256SUMS"]
  assets --> attest["attest.yml<br/>GitHub provenance,<br/>keyless image signature"]
  attest --> release["release<br/>signature, attestations, notes"]
  release --> draft["draft release"]
  draft --> person["a person publishes it"]
```

One wheel, built once, is in every package (`wd2l/BUILD` names the commit). The image is built
for linux/amd64 and linux/arm64, each natively on its own GitHub-hosted runner, and every image
check below runs for both. What each job
proves:

* **tests** ([`tests.yml`](../../.github/workflows/tests.yml)): the unit tests pass on Python 3.9
  and 3.12, and the namespace lab passes ([running-the-lab.md](../lab/running-the-lab.md)). A skipped
  test fails the run (`WD2L_NO_SKIPS=1`, [`tests/conftest.py`](../../tests/conftest.py)), so a
  missing tool or package can't turn tests off. The test runner is hash-pinned
  ([`packaging/ci/test-requirements.txt`](../../packaging/ci/test-requirements.txt); the 3.9 leg
  uses [`packaging/ci-py39/`](../../packaging/ci-py39/test-requirements.txt), since pytest 9 needs
  3.10).
* **lint**: hadolint and Trivy accept both Containerfiles. Every `FROM` in the shipped one is a
  Hardened Image, a FIPS variant, pinned by digest; every `FROM` in `Containerfile.ubi9` is UBI
  9, pinned the same way ([`check_containerfile.py`](../../packaging/container/check_containerfile.py)).
* **base-verify**: each base image carries Red Hat's signature, SLSA provenance from Red Hat's
  build pipeline, and an SBOM for each platform, all for the pinned digest. The result is
  `base-image-record.json` ([`base_record.py`](../../packaging/container/base_record.py), keys in
  [`packaging/container/keys/`](../../packaging/container/keys/README.md)).
* **wheel**: the wheel and sdist, built once ([`build-dist.sh`](../../packaging/build-dist.sh))
  with hash-pinned build tools
  ([`packaging/build-tools/requirements.txt`](../../packaging/build-tools/requirements.txt), no
  isolated build environment) and checked ([`check_dist.py`](../../packaging/check_dist.py)).
  setuptools ignores `SOURCE_DATE_EPOCH` for the sdist, so
  [`normalize_sdist.py`](../../packaging/normalize_sdist.py) sets the commit's time, root as the
  owner and plain modes on its members. Neither file depends on the checkout's times or the
  builder's umask.
* **build**: the image from that wheel ([`build.sh`](../../packaging/container/build.sh)).
* **reproducible**: a second build from the same inputs, by the same script, gives the same
  wheel and sdist, byte for byte, and the same image ID. Any difference fails the run, and the
  log shows what differs: the archive members, or the image's config and files.
* **hardening**: the image runs as 65532, has no shell, no package manager (pip included), no
  setuid file, the FIPS crypto policy, the base's RPM database byte for byte, wd2l's files
  exactly as in the wheel and nothing else beside them, and each command in `/usr/bin` runs
  its entry point with the image's Python
  ([`check_image.py`](../../packaging/container/check_image.py)).
* **vuln-scan**: Grype and Trivy record every finding, and what each scanner covered
  ([`vuln_gate.py`](../../packaging/container/vuln_gate.py),
  [ADR-0011](../decisions/0011-vulnerability-scanners.md)). Findings never fail the build. A
  finding both scanners report is shown once, with both named. A finding one reported and the
  other, covering that kind of package, didn't is listed for a person to look at. Every warning
  either scanner logs, and each scanner without data for the image's OS, is raised on the run
  ([Tool warnings](#tool-warnings)).
* **security-review**: when a finding needs a decision, the run waits for a person
  ([Security review](#security-review)). A pull request or a release pauses; a push to `main`
  records without pausing.
* **sbom**: Syft's SPDX and CycloneDX SBOMs of the image, every file listed and the image named
  as it's published, completed by [`sbom_enrich.py`](../../packaging/container/sbom_enrich.py):
  * each component's supplier, by rule;
  * wd2l's files, each checked against the wheel;
  * a hash on each component: an RPM's header SHA-256, from the image's own RPM database, and
    for wd2l the wheel's SHA-256;
  * the author and when the SBOM was made.

  A gap fails the run ([ADR-0009](../decisions/0009-sbom-content.md)). The image's SBOM must be the
  base's, plus wd2l, less pip ([`sbom_diff.py`](../../packaging/container/sbom_diff.py)).
* **functional**: the lab passes with the sender and receiver running from the image.
* **The comparison image** (`base-verify-ubi9`, `ubi9-build`, `ubi9-checks`, `ubi9-scan`): the same
  wheel on UBI 9, amd64 only, for comparison, not deployment
  ([ADR-0004's amendment](../decisions/0004-container-base-image.md#amendment-2026-10-18-a-comparison-image-on-ubi-9-192)).
  * UBI 9's Red Hat signature, and the SBOM Red Hat signs on its amd64 image. Red Hat publishes
    no provenance for UBI 9.
  * The same image ID again on a fresh runner.
  * The hardening checks by its own profile, and each command.
  * Both scanners, and its SBOMs, completed and checked against UBI 9.

  Its findings are shown in the run's summary and never pause it.
* **fips-tests**: the whole test suite passes in the FIPS builder image, again with none
  skipped.
* **rpm** ([`rpm.yml`](../../.github/workflows/rpm.yml)): the RPMs build on UBI 9 and UBI 10
  ([`build-rpms.sh`](../../packaging/rpm/build-rpms.sh)), and install cleanly on a fresh system,
  over a manual install, and as an upgrade ([`install-test.sh`](../../packaging/rpm/install-test.sh)).
* **publish** ([`publish.yml`](../../.github/workflows/publish.yml), tags only): pushes one image
  index for both platforms, and checks it holds exactly the two images that were tested
  ([`image_index.py`](../../packaging/release/image_index.py)); copies the base images, with their
  signatures, SBOMs, provenance and sources, to `ghcr.io/joehazurmoney/wd2l-base/python`; signs
  the index and each platform image, each platform image also in cosign's older `.sig` format,
  which Podman's signature policy reads; attaches our SLSA provenance
  ([`provenance.py`](../../packaging/release/provenance.py)) and the base record to all three, and
  each platform's SBOM and scan results to its own image; and saves each platform's image, with
  its signatures and attestations, as `wd2l-<version>-image-<arch>-oci.tar`.
  * **The comparison image, `ghcr.io/joehazurmoney/wd2l-ubi9`:** the same, for its one image.
  * **Pushed:** with the same tags, after checking that it's the image `ubi9-checks` rebuilt.
  * **Signed and attested:** signed both ways, and attested with its provenance (no base
    mirror), base record, SBOM and scan.
  * **Saved:** as `wd2l-<version>-image-ubi9-amd64-oci.tar`.
* **verify-published**: checks the pushed images (each platform image's older `.sig` too, and the
  comparison image's) and the saved copies as a consumer would, the second time with no network.
* **import-check**: on each platform's own runner, imports that platform's tar offline and
  pulls the image from the registry under Podman's signature policy. On amd64 it does the same
  for the comparison image.
* **assets**: every release file, and three more SBOMs, each in SPDX and CycloneDX:
  `wd2l-<version>-rpms-el9`, `-rpms-el10` and `-python`
  ([`package_sbom.py`](../../packaging/release/package_sbom.py)). They're made from the release's
  own RPMs, wheel and sdist: each package's files and digests, what each RPM needs from the
  host, and the tools that built the Python package. Then `wd2l-<version>-sbom.html`: the SBOMs
  and scan results of both platforms, of the comparison image and of those packages, as one page
  with a tab for each and a table comparing them, that opens offline
  ([`sbom_report.py`](../../packaging/release/sbom_report.py)); the changelog (git-cliff,
  [`cliff.toml`](../../cliff.toml)), a full-history `git bundle` of the source, and `verify-release`
  ([`verify_release.py`](../../packaging/release/verify_release.py)); then the **release manifest**
  ([`manifest.py`](../../packaging/release/manifest.py),
  [ADR-0008](../decisions/0008-release-manifest.md)), then `SHA256SUMS` over them all, made once for
  the two jobs below.
  * **What the manifest lists:**
    * the commit;
    * every pull request since the previous final release, and the issues it resolves;
    * the lines added, modified and deleted since that release, per file type, with a link that
      compares the two commits (a plain count, not SLOC);
    * known open bugs;
    * every file with its SHA-256;
    * the image and its bases;
    * the pinned actions and tool images;
    * the approvals so far.
  * **How it's checked:** against [its schema](../../packaging/release/release-manifest.schema.json),
    and an invalid one fails the run. `wd2l-<version>-release-manifest.json` is the
    authoritative copy; `.md` is the readable view (the customer's version description), shown
    in the run's summary for whoever approves the `release` gate. `.html` is the same view as a
    page that opens in any browser, offline, for a reviewer with nothing that renders markdown.
    It loads nothing and runs no script, prints with each table's header kept with its rows,
    and links to the SBOM page. One renderer (`manifest.py render`, `--format html`) makes
    both views from the same sections, so they can't drift. Like the `.md`, it's in
    `SHA256SUMS` but isn't one of the manifest's own deliverables.
  * **Permissions:** the job has no secrets, and only reads git and the forge's API.
  * **A self-check:** last, the job runs the `verify-release` it ships against its own files,
    the way a customer would. The signature check is skipped there, because signing comes
    later.
* **attest** ([`attest.yml`](../../.github/workflows/attest.yml), tags only): GitHub build
  provenance (SLSA Build Level 3) for every file, the image index and each platform image, and
  keyless signatures on all three. It is the only workflow that gets an OIDC token, so the build steps can't reach
  what signs the provenance ([ADR-0007](../decisions/0007-slsa-build-l3.md)).
* **release**: `SHA256SUMS` signed with our key; the notes
  ([`notes.py`](../../packaging/release/notes.py)), generated in full: the summary and the issues
  resolved from the manifest, then how to install and verify; the draft release, with
  `wd2l-<version>-attestations.jsonl`, the GitHub attestations for offline checks.

**Dry runs.** `release.yml` also runs from `workflow_dispatch` (once it is on `main`) and from
a branch push that changes it. A dry run builds and checks everything, but pushes, signs,
attests and releases nothing. The assets and notes are in the run's `release-assets` artifact.

**When CI runs.** `tests.yml` runs once for each commit on a PR, and for each push to `main`.
To run it on a branch with no PR: `gh workflow run tests.yml --ref <branch>`. A newer commit
on a PR cancels its older run, and a newer dry run of a branch cancels the older one. Runs on
`main` and tag runs are never cancelled; a second run of the same tag waits for the first. Every
job has a time limit well above its usual time: 30 minutes for the lab, which takes about 11.
A PR that changes only files under `docs/` skips the lab, the image and the RPMs, which nothing
there reaches, and still runs pytest, whose tests read the docs. `ci-ok` passes with them
skipped. `README.md` isn't docs-only: the wheel, the sdist and the RPM carry it. A push to
`main` always runs everything.

## Conventions

Every change reaches `main` as one squash commit, and that commit is what a release's history
is made of. The repository allows only squash merges, which land the PR's title as the commit
subject and its description as the body, unchanged. So:

* **The PR title is a [Conventional Commit](https://www.conventionalcommits.org/):**
  `<type>[(scope)][!]: <description>`, with `<type>` one of `feat`, `fix`, `security`, `docs`,
  `build`, `ci`, `test`, `refactor`, `perf`, `chore`, `revert`. Examples:
  `fix(receiver): keep the spool on a full disk`, `chore(release): 1.0.0`.
* **The description says which issue it closes**: `Closes #N`, as the
  [PR template](../../.github/pull_request_template.md) starts. That line lands in the commit too,
  so the link survives in git history alone.

Three layers enforce the title:
* **Blocking:** [`pr-title.yml`](../../.github/workflows/pr-title.yml) checks it on every PR, and
  `main`'s ruleset requires that check.
* **What lands:** the squash setting lands the checked title unchanged.
* **Warn only:** `tests.yml`'s `landed-title` job checks what landed on `main` and warns, for a
  title edited after the check passed.

All three use one script, [`check_title.py`](../../packaging/ci/check_title.py). Dependabot's
titles follow it too (`build(deps): bump …`). The changelog in each release groups the
commits by these types ([`cliff.toml`](../../cliff.toml)). Commits from before the convention are
grouped by pattern instead.

**Issues** carry one category label, which groups them in the release manifest
([ADR-0008](../decisions/0008-release-manifest.md)): `enhancement`, `bug`, `security`,
`documentation`, `dependencies` or `release`. `retroactive` marks an issue recorded after its
work had merged. It's linked from that PR's description and dated by the PR's merge.

## Cutting a release

1. Bring the pins up to date ([Keeping the pins current](#keeping-the-pins-current)). Merge any
   open Dependabot PR for the base images, or say in the release's summary why it ships on an
   older base. If a Dependabot base move fixed an open rescan issue, the release PR closes it
   (`Closes #…`). Then check that every pin still resolves:

   ```bash
   packaging/ci/pin-images.sh --check packaging/container/Containerfile packaging/container/Containerfile.ubi9 packaging/ci/tools.Containerfile
   ```

2. Set `__version__` in `wd2l/__init__.py`, and the `Image=` tag in both `.container` files
   (`tests/test_deploy.py` keeps them equal). Write the release's summary in
   `docs/releases/<version>.md`: what changed, and how to upgrade. It heads the notes and the
   manifest. A tag without it stops in the first job, and the version bump's PR fails its tests
   first.
3. Merge to `main` through a PR, with CI green.
4. Tag `main` and push the tag:

   ```bash
   git tag -a vX.Y.Z -m "wd2l X.Y.Z"
   git push origin vX.Y.Z
   ```

5. Watch `release.yml`. It waits twice for your approval (the `release` environment): before
   `publish` signs the image, and before `release` signs `SHA256SUMS` and drafts the release.
   Approve on the run's page with **Review deployments**.
6. Open **the draft the workflow made**: Releases, the draft named "wd2l X.Y.Z" (by
   github-actions), **Edit**. Never use **Draft a new release**: that makes a second release on
   the tag, with none of the files. Once published it's immutable, so files can't be added to
   it, and deleting it retires the tag name for good (0.3.0rc6, #27).
7. Review the draft:
   * the assets list, and the notes;
   * the `vuln-scan` summary and the `hardening` result in the run.
8. **Publish release**. The notes are complete as generated, so there's nothing to paste.
9. Check that what was published is the draft: `gh release view vX.Y.Z --json assets,author`
   shows every file, and github-actions as the author.

Pre-releases are `X.Y.ZrcN` (tag `vX.Y.ZrcN`). Their RPMs sort before the release
(`X.Y.Z~rcN`). GitHub doesn't allow `~` in an asset's name, so the files are named
`…-X.Y.Z.rcN-…rpm`; the package inside is still `X.Y.Z~rcN`, and `SHA256SUMS` lists the
names as served.

## When a release run fails

* **Never delete the run.** Its artifacts go with it, and its failed jobs can then never be
  re-run.
* **A job failed for a reason outside the code** (a registry timeout, a forge outage): use
  **Re-run failed jobs** on the run's page. The re-run keeps the run's artifacts and the
  outputs of the jobs that passed, so nothing is built or pushed twice. The exception is
  `publish` failing after it signed something: its re-run stops at "Refuse to sign an image an
  earlier run signed", since it would sign the same images twice. Cut a new version.
* **`release` stops at "The tag has no release yet":** the tag already has a release. If it's
  a leftover draft from an earlier attempt, delete it (Releases, the draft, **Delete**), then
  **Re-run failed jobs**. If it's published, that version is out: cut a new one.
* **The run stalls**, e.g. a job sits queued at an approval gate with no **Review
  deployments** button (0.3.0rc5, during a forge outage). Cancel it and wait until it shows
  completed; a re-run before that is refused. Then use **Re-run failed jobs**.
* **The code has to change:**
  * **Before `publish` has run,** delete the tag, fix the code through a PR, and tag again.
    Cancel the old run if it's still going: the new tag's run waits until it ends.
  * **After `publish` has run,** cut a new version. A new run of the same version can't
    succeed: the build is reproducible, so it pushes the same image digests, which already
    carry the first run's signatures. The older-format `.sig` among them would then break the
    offline tar.
  * **Unless `publish` ran but signed nothing** (1.0.1's second run: the key reached it empty,
    #103). cosign keeps what it signs under `sha256-<digest>` tags (and `.sig`, `.att`), so
    check that there are none for the three digests it pushed. The registry's referrers API
    returns nothing on GHCR even for a signed image, so it proves nothing:

    ```bash
    docker buildx imagetools inspect ghcr.io/joehazurmoney/wd2l:X.Y.Z   # the index and both platform images
    gh api --paginate "/users/JoeHazurmoney/packages/container/wd2l/versions?per_page=100" \
      --jq '.[].metadata.container.tags[]' | grep -E '^sha256-(<index hex>|<amd64 hex>|<arm64 hex>)'
    ```

    If it finds nothing, delete the tag, fix the code through a PR, and tag the new commit.
    The image records its commit, so the new run pushes new digests. The first run's images
    are left untagged; delete them from the package if you like.

## One-time setup

* **The signing key.** The security owner makes it on a trusted machine with Podman, in a
  checkout of this repository. The private key never leaves that machine except into the
  `release` environment's secrets
  ([ADR-0006, key management](../decisions/0006-release-artifacts-and-signing.md#key-management)).
  `packaging/ci/tool` runs the pinned `hi/cosign` image as your own user, so it can write the
  key files here:

  ```bash
  read -rsp "Password for the new key: " COSIGN_PASSWORD; echo; export COSIGN_PASSWORD
  TOOL_ENV=COSIGN_PASSWORD packaging/ci/tool cosign generate-key-pair
  gh secret set COSIGN_PRIVATE_KEY --env release < cosign.key
  printf '%s' "$COSIGN_PASSWORD" | gh secret set COSIGN_PASSWORD --env release
  unset COSIGN_PASSWORD
  ```

  Keep `cosign.key` offline, or destroy it: the secret is then the only copy. Commit
  `cosign.pub` (`.gitignore` keeps `cosign.key` out). Don't keep the two as repository
  secrets: any workflow on any branch can read those. `tests.yml`'s `signing-key-scope` job
  fails on `main` if the key is one. `release.yml` still passes the two to `publish.yml` by
  name: a reusable workflow's job gets an environment secret only if its caller passes it, and
  an empty string otherwise, with no error (#103). Before it pushes anything, `publish` checks
  that the key's public half is `cosign.pub`.
* **Who can cause a signature.** These settings are in place:
  * **`main`:** a ruleset with no bypass, even for the owner. Every change goes through a PR
    whose `ci-ok` check passed (`tests.yml`); no force-push, no deletion.
  * **`v*` tags:** a ruleset; only the admin role can create, move or delete them.
  * **The `release` environment:** only `v*` tags may use it, and the owner approves each run
    before anything is signed. `publish.yml`'s `publish` job and `release.yml`'s `release` job
    run in it, and the signing secrets live in it. `attest.yml` has no gate of its own. It runs
    only after `publish` was approved, and only for a `v*` tag in this repository.
  * **The `security-review` environment:** the owner is its required reviewer. Any branch or
    tag may use it: `image.yml`'s `security-review` job waits there when a scan finding needs
    a review ([Security review](#security-review)).
  * **Actions:** every action must be pinned to a commit SHA, and a PR from any outside
    contributor waits for approval before its workflows run (they never get secrets).
  * **Secret scanning** with push protection, and Dependabot alerts. Dependabot security updates
    are off while its PRs are paused (#364); see [When to move them](#when-to-move-them).

  `release.yml` also refuses a tag whose commit isn't on `main`.
* **Immutable releases.** On (Settings, General, Releases).
  * Once a release is published, its tag and assets are locked. The title, the notes and the
    pre-release flag can still be edited.
  * So review the draft's assets before you publish. A bad file means a new rc or patch
    release.
  * GitHub also attests each published release. `gh release verify v<version>` and
    `gh release verify-asset v<version> FILE` check it (gh 2.81.0 or later).
* **Packages.** `wd2l` and `wd2l-base/python` are public, like the repository. Enclaves still
  use the release assets, not the registry.
  * **`wd2l-ubi9`, the comparison image,** is created private by its first push (1.2.0rc1).
  * Then, once: Packages, `wd2l-ubi9`, Package settings, **Change visibility** to public. Check
    that it is linked to this repository.
  * Until then the release still verifies it, logged in.

## Bringing a release into an enclave

**What to carry in:**

* the release's assets;
* `cosign.pub`, from a trusted channel (the repository at the release tag, or the security
  owner), not only the copy attached to the release;
* cosign itself: `registry.access.redhat.com/hi/cosign` saved with `podman save`, or the binary
  from your approved software source;
* for `verify-release`, `git` from the host's own repositories. A minimal install has none;
  `git-core` is enough (one package);
* for the commands below on a container host, `jq` and `skopeo` from the same repositories.

**cosign from the saved image.** Load it, then put a `cosign` script on your `PATH`. It runs
with no network and mounts the current directory at its own path, so run it from the directory
of release files. The temporary directory's mount is for the `verify-release` of 1.0.1 and
earlier, which extracts the image there (#109):

```bash
podman load -i cosign.tar                      # prints the image's name, or its ID
podman tag <that name or ID> localhost/cosign
mkdir -p ~/bin && cat > ~/bin/cosign <<'EOF'
#!/bin/sh
T=${TMPDIR:-/tmp}
exec podman run --rm --network none --userns=keep-id --user "$(id -u):$(id -g)" \
  --security-opt label=disable --tmpfs /cosign-home:rw,mode=1777 -e HOME=/cosign-home \
  -v "$PWD:$PWD" -v "$T:$T" -w "$PWD" localhost/cosign "$@"
EOF
chmod +x ~/bin/cosign
```

**The commands:**

```bash
cosign verify-blob --key cosign.pub --insecure-ignore-tlog --bundle SHA256SUMS.sigstore.json SHA256SUMS
sha256sum -c SHA256SUMS
tar -xf wd2l-<version>-image-<arch>-oci.tar
cosign verify --key cosign.pub --insecure-ignore-tlog --local-image wd2l-oci
cosign verify-attestation --key cosign.pub --insecure-ignore-tlog --type slsaprovenance1 --local-image wd2l-oci | jq -r .payload | base64 -d | jq .predicate.buildDefinition.resolvedDependencies
sudo skopeo copy oci:wd2l-oci containers-storage:ghcr.io/joehazurmoney/wd2l:<version>
sudo dnf install ./wd2l-<version>-1.el10.noarch.rpm ./wd2l-receiver-<version>-1.el10.noarch.rpm
```

**Or in one step**, with the script every release ships (Python 3, standard library only, plus
`cosign` and `git`). With cosign from the image, add `--cosign ~/bin/cosign`:

```bash
python3 wd2l-<version>-verify-release.py --key cosign.pub --image-tar wd2l-<version>-image-<arch>-oci.tar
```

It checks five things and prints one line for each, exiting 0 only if none fail:
* the signature on `SHA256SUMS`;
* every checksum;
* that the release manifest agrees with both;
* that the source bundle's tag is the manifest's commit;
* the image tar's signature.

**The source, with its full history,** comes from the bundle, so it can be retrieved without
the forge (e.g. GitHub, GitLab) that built it. The release ships its changelog
(`wd2l-<version>-changelog.md`); regenerating it from the bundle needs git-cliff as well, with
`cliff.toml`:

```bash
git clone wd2l-<version>-source.bundle wd2l && git -C wd2l checkout v<version>
```

**What they prove:**

* `verify-blob` and `sha256sum -c`: every file is the one the workflow built and signed.
* `verify`: the image is signed with our key.
* `verify-attestation`: the provenance names the commit and the exact Red Hat base images.

`<arch>` is `amd64` or `arm64` (`uname -m` says `x86_64` or `aarch64`). Each platform's tar
holds that platform's image with its signatures and attestations, and `skopeo copy` imports it;
the index signature is for hosts that pull from a registry.

`--insecure-ignore-tlog` is expected: signatures made with our key don't go to a public
transparency log (`packaging/release/signing-config.json` names none), so there is no log entry
to check. So cosign's "Skipping tlog verification" warning is expected, and `cosign verify` lists
"Existence of the claims in the transparency log was verified offline" either way. What counts
is the key check ("verified against the specified public key", or `verify-blob`'s `Verified OK`)
and exit status 0.

The RPMs aren't GPG-signed. `SHA256SUMS`, signed, covers them
([ADR-0006](../decisions/0006-release-artifacts-and-signing.md)). On a host that sets
`localpkg_gpgcheck=1` in `/etc/dnf/dnf.conf` (the RHEL STIG does), `dnf install` refuses them:
after the checks above pass, install with `--nogpgcheck`, with the security owner's approval.

Then install as the deployment guides say: [log server](../deployment/log-server.md),
[receiver](../deployment/receiver.md), or [containers](../deployment/containers.md).

## GitHub build provenance, offline

Optional, on top of the checks above. It shows the files were built by this repository's
`attest.yml`, from the release tag, on GitHub's hosted runners (SLSA Build Level 3,
[ADR-0007](../decisions/0007-slsa-build-l3.md)).

**What to carry in, besides the release:**

* the GitHub CLI (`gh`), from your approved software source (tested with `gh` 2.102.0 or
  later);
* Sigstore's trusted root, fetched on a connected machine when you fetch the release:
  `gh attestation trusted-root > trusted_root.jsonl`. Sigstore rotates its keys from time to
  time, so carry the one fetched with the release you're bringing in.

After `sha256sum -c SHA256SUMS` passes, check every file it lists:

```bash
while read -r _ f; do
  gh attestation verify "$f" --bundle wd2l-<version>-attestations.jsonl \
    --custom-trusted-root trusted_root.jsonl \
    --repo JoeHazurmoney/architecture-wiredata-to-log \
    --signer-workflow JoeHazurmoney/architecture-wiredata-to-log/.github/workflows/attest.yml \
    --source-ref refs/tags/v<version> --deny-self-hosted-runners > /dev/null && echo "ok $f"
done < SHA256SUMS
```

Online, drop `--bundle` and `--custom-trusted-root`. For the image in ghcr, use
`gh attestation verify oci://ghcr.io/joehazurmoney/wd2l@sha256:<digest> --bundle-from-oci` with the
same `--repo`, `--signer-workflow` and `--source-ref`; `<digest>` can be the index or either platform's
image (the release notes list all three).

**The keyless signature on the image.** This is for cosign, and for admission controllers that
read Sigstore bundles and trust Sigstore's public instance. Podman's own policy checks our key's
signature instead ([containers.md](../deployment/containers.md#signature-policy-registry-pulls)).
Pin the repository as well as the identity: any repository can call a public reusable workflow.

```bash
cosign verify ghcr.io/joehazurmoney/wd2l@sha256:<digest> \
  --certificate-identity https://github.com/JoeHazurmoney/architecture-wiredata-to-log/.github/workflows/attest.yml@refs/tags/v<version> \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-repository JoeHazurmoney/architecture-wiredata-to-log
```

## Seeing the scan results and attestations

* **A release's manifest page.** `wd2l-<version>-release-manifest.html`, the version description
  in a browser, offline: what changed, the issues resolved and still known, every file, and how
  to verify them. It links to the SBOM page, and the SBOM page links back.
* **Security > Code scanning.** Every Grype and Trivy finding for the image built from
  `main`, one alert each, with filters and history (`tests.yml`'s `code-scanning` job uploads
  the SARIF files after each push to `main`, even when another image check failed).
* **A run's Summary tab.** Whether a security review is needed, then every finding and why
  (for example "review", "exception" or "passed: no fix yet"). A release carries the same table
  for each platform as `wd2l-<version>-vuln-summary-<arch>.md`, and for the comparison image as
  `wd2l-<version>-vuln-summary-ubi9-amd64.md` (shown, never gated).
* **A release's SBOM page.** `wd2l-<version>-sbom.html` opens in any browser, offline. It starts
  with a table comparing its views, the comparison image on UBI 9 included. It has a tab per
  view: the image's components, each expanding to its files; each component's findings
  and the scanner that found each one; and which of the fields an SBOM is expected to carry it
  has. Each image's tab also shows where it came from, from its provenance
  (`wd2l-<version>-provenance.json`, and `wd2l-<version>-provenance-ubi9.json` for the
  comparison image): the tag and commit, the run, the wheel and the bases. It also checks that
  the provenance's runtime base and wheel are the ones the SBOM describes, and a mismatch fails
  `assets`. That section is a reading aid. The record is the signed attestation, checked by
  `cosign verify-attestation --type slsaprovenance1` ([Bringing a release into an
  enclave](#bringing-a-release-into-an-enclave)) or by `verify-release`. A dry run has no provenance, and its
  page says so. A dry run's copy is in its `release-assets` artifact. The page is a view: the
  SPDX and CycloneDX files are the record.
* **The run's warnings.** Each tool warning, and each scanner without data for the image's OS,
  is a warning annotation on the run and on the pull request, unless it's a known one
  ([Tool warnings](#tool-warnings)). Every one, known or not, is in the step's summary.
* **A run's artifacts.** `vuln-<arch>` holds Grype's and Trivy's full JSON, SARIF and logs;
  `sbom-<arch>` the completed SBOMs and Syft's log; `base-evidence` the base images' checks. The
  monthly rescan's are in `rescan`. GitHub deletes artifacts after the retention period.
* **GitHub's attestations page:**
  `https://github.com/JoeHazurmoney/architecture-wiredata-to-log/attestations` lists every
  attestation `attest.yml` made, with its subjects.
* **The image's signed attestations.** The provenance, the SBOM, the scan summary and the base
  record:

  ```bash
  I=ghcr.io/joehazurmoney/wd2l@sha256:<your platform's digest from the release notes>
  cosign tree "$I"
  cosign verify-attestation --key cosign.pub --insecure-ignore-tlog --type slsaprovenance1 "$I" \
    | jq -r .payload | base64 -d | jq .predicate
  ```

  The other `--type` values are `spdxjson`,
  `https://github.com/JoeHazurmoney/architecture-wiredata-to-log/attestations/vuln-scan/v1` and
  `https://github.com/JoeHazurmoney/architecture-wiredata-to-log/attestations/base-image-record/v2`.
  The SBOM and the scan summary are on each platform's image; the provenance and the base record
  are on those and on the index.

## Keeping the pins current

Every image is pinned by digest and every action by commit, so nothing changes until a PR moves
a pin. The pins differ in what they reach:

| Pin | Where | What it does |
|---|---|---|
| Base images | `packaging/container/Containerfile` | Ship in every image. Most of what the scans find is the base's packages |
| Release tools: `cosign`, `oras`, `syft`, `grype`, `trivy`, `git-cliff` | `packaging/ci/tools.Containerfile` | Sign, attach, describe, scan and write the changelog of each release. They never ship, but they make what the release says about itself |
| Test images: `hadolint`, `ubi9`, `ubi10`, `alma10` | `packaging/ci/tools.Containerfile` | Lint and test, in CI only |
| Actions | `.github/workflows/`, by commit SHA | Run the pipeline, including the jobs that hold the signing key |

### When to move them

> **Paused since 2026-12-11 (#364).** The proof of concept is on hold, so Dependabot opens no
> PRs. Every entry in `dependabot.yml` has `open-pull-requests-limit: 0`, and the repository's
> Dependabot security updates are off. Alerts are still on. `pin-check` still runs weekly and the
> rescan monthly, so a retired digest or a new finding still shows. To resume, delete the
> `open-pull-requests-limit: 0` lines, and turn security updates back on in the repository's
> settings. Until then, move pins by hand before a release ([How to move them](#how-to-move-them)).

* **Weekly.** Dependabot opens a PR for each pin with a newer digest or version. Merge each one
  when its pipeline is green, including a new base with no security fix in it: small, regular
  moves keep each one reviewable, and keep a fix one step away when it's needed. The base moves
  by digest only, the builder and the runtime in one PR: its Python version is a decision
  ([ADR-0004](../decisions/0004-container-base-image.md)), so `dependabot.yml` ignores new minor
  and major versions of `hi/python`.
* **A fixable High or Critical in a released image.** The monthly rescan
  ([`image-rescan.yml`](../../.github/workflows/image-rescan.yml)), on the 1st at 06:17 UTC, rescans
  the latest and the previous full release (not pre-releases) with fresh vulnerability data, each by the image digest its
  manifest records, and opens an issue for each one that needs a review (or comments on its
  open issue). The issue is labelled `security` and `bug`, so until it's closed, each
  release's manifest lists it under Known issues.
  Ship a patch release on a base with the fix **within 7 days for a Critical, and 30 days for a
  High**, counted from the later of the issue and that base's publication. Until the base exists,
  the finding needs an exception (below).
  The timelines count from the issue, but a CVE disclosed just after a rescan is found up to a
  month later. Pull requests and releases scan with fresh data every time, so a release never
  ships one unseen. Run the rescan by hand (`gh workflow run image-rescan.yml`) when a CVE that
  may touch the base makes the news.
  * **The PR that moves the base to the fix closes the issues**, with `Closes #…` in its body.
    For a Dependabot PR, which can't be edited that way, the release PR closes them. The
    release's manifest then lists them under Issues resolved, and not under Known issues.
    Closing one by hand leaves it in the next manifest's Known issues (#239).
  * **An older release that the latest one fixed opens no issue.** The rescan scans the latest
    release first, and gates each older one against it: a finding the latest doesn't have (the
    same ID in the same package) is listed in the run's summary as "Fixed in <latest>: upgrade".
    The images that shipped never change, so the fix for those is to upgrade.
* **A PR pauses for review because of the base, not the change.** A CVE published since the
  base last moved makes every PR wait at `security-review`. Move the base first, in its own PR.
  If no newer base has the fix yet, the security owner approves the review, and records an
  exception so the next PRs don't pause for the same finding.
* **Before every release** ([Cutting a release](#cutting-a-release), step 1): the base is the
  newest that passes the pipeline, or the release's summary says why not, and every pin resolves.
* **A pin is gone.** [`pin-check.yml`](../../.github/workflows/pin-check.yml) checks each week
  (Mondays, 06:17 UTC) that every pinned digest still resolves, and opens "Pinned image digests
  no longer resolve" for any that doesn't. Re-pin that line. It stays weekly while the rescan is
  monthly, because a registry can delete a retired digest within a day (#89).
* **Red Hat's Trivy database becomes reachable.** The same job asks for it anonymously each week,
  and opens "Red Hat's Trivy database for Hummingbird is reachable: revisit ADR-0011" when it
  answers. Red Hat's build of Trivy is left out until then
  ([ADR-0011](../decisions/0011-vulnerability-scanners.md)).

### How to judge a new digest

The PR's pipeline does the checking. Read its results rather than trusting the tag:

* `base-verify`: Red Hat's signature, provenance and SBOM, for the new digest.
* `vuln-scan`: compare its summary with the last one on `main`. A new base must add no
  fixable High or Critical, and should remove the ones it was taken for. Name those CVEs in the
  PR, so the release's summary can.
* `reproducible`, `hardening` and the functional tests: green, as for any change.
* **A new version, not just a new digest** (e.g. `trivy:0.75.0` → `0.76.0`, or a new major such
  as `almalinux:10` → `11`): read its release notes for changes in behavior or output first.
* **`cosign` and `oras`** sign and attach the release, and only a real release exercises that: a
  dry run signs nothing. Move them early in a cycle, so that an rc is the first release they
  sign, and run `verify-release` on that rc's files.

### How to move them

* **Dependabot's PR** is the usual way (`build(deps): bump …`).
* **By hand**, for a fix that can't wait for Dependabot, or a pin that's gone:

  ```bash
  packaging/ci/pin-images.sh packaging/container/Containerfile
  ```

  This moves every `FROM` in the file to its tag's current digest (the multi-arch index's).
  Keep only the lines you mean to move, and open a PR as for any change.
* **Check** that every pin resolves, at any time:

  ```bash
  packaging/ci/pin-images.sh --check packaging/container/Containerfile packaging/container/Containerfile.ubi9 packaging/ci/tools.Containerfile
  ```

* **Pin only from a registry that keeps retired digests.** quay.io deletes each `fedora:44`
  digest when Fedora's daily rebuild re-tags it, so a pin there broke within a day (#97). Before
  pinning a new image, check that one of its months-old digests still resolves.

### Security review

Scanning measures known risk at the time of the scan, so findings never fail the build (#175).
They're in the run's summary and its `vuln-<arch>` artifacts, and from `main` in Code scanning.
A finding needs a review when it is a fixable High or Critical, or a secret, that no unexpired
exception covers; so does an exception that has expired or lacks a field.

* **On a pull request or a release** (a tag or a dry run), `image.yml`'s `security-review` job
  then waits at the `security-review` environment. Everything after the image waits with it:
  `ci-ok`, the RPMs, `publish`. On the run's page, **Review deployments**: read the summary,
  then **Approve and deploy** to go on, or **Reject**, which fails the run.
* **On a push to `main`** it records the findings without pausing: the change has merged, and
  its pull request was reviewed.
* **The monthly rescan** opens an issue for a released image that needs a review.

### Vulnerability exceptions

[`packaging/container/vuln-exceptions.json`](../../packaging/container/vuln-exceptions.json)
records the security owner's approval of one fixable High or Critical, so that it doesn't pause
a run for review again. Only the security owner approves one, and its `expires` is at most 90
days out, counted from the scan: one that runs longer covers nothing and needs a review. An
expired exception, used or not, needs a review again: every run pauses until it is renewed or
removed.

### Tool warnings

Grype, Trivy and Syft never run quietly. After each one,
[`tool_warnings.py`](../../packaging/container/tool_warnings.py) raises every warning in its log as
a warning annotation on the run, and never fails it. `vuln_gate.py`'s note of each scanner without
data for the image's OS goes through it too
([ADR-0011](../decisions/0011-vulnerability-scanners.md)).

[`packaging/container/tool-warnings.json`](../../packaging/container/tool-warnings.json) lists the
warnings that are expected on every run, so that a new one stands out:
* **What an entry holds:** the tool, text from the warning, why it's expected, who reviewed it,
  and an `expires` at most 90 days out.
* **A listed warning** shows in the step's summary as "expected, reviewed until …", with no
  annotation.
* **An expired entry** raises its warning again, as a reminder to review it, then renew or
  remove it.
* **A new warning:** find out why the tool logged it. Fix the cause, or, if the cause is
  understood and acceptable, add an entry with its reason, in a pull request.

## Keys

Rotation, and what to do if the key is compromised:
[ADR-0006, key management](../decisions/0006-release-artifacts-and-signing.md#key-management).

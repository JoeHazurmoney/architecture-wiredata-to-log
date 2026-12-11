#!/usr/bin/env python3
"""Completes the SPDX and CycloneDX SBOMs Syft makes of the image, in place
(docs/decisions/0009-sbom-content.md). Syft leaves gaps that a reviewer finds:

* No supplier on any component. Each one gets the supplier its package ID names (SUPPLIERS).
  A component no rule covers fails the run, so a new dependency can't arrive unattributed.
* wd2l's own files aren't linked to wd2l (Syft reads its RECORD but links only the launchers in
  /usr/bin). wd2l is given every file in the wheel's RECORD, each hash checked against it, every
  file in its dist-info directory, and the compiled .pyc of its modules. Anything else in its
  directory fails the run.
* Syft names its maker as the SBOM's author, and says nothing of when in the life cycle the SBOM
  was made: the author becomes the project, with Syft named as the tool, and the generation
  context is recorded (CycloneDX's "post-build" lifecycle, an SPDX comment).
* Syft runs with every file cataloged (SYFT_FILE_METADATA_SELECTION=all), which in SPDX also
  lists each directory and symlink, with no checksum, and has the image hold each one no package
  does. Those entries are dropped, and the image's verification code is recomputed. SPDX doesn't
  say what an entry is, so --syft (Syft's own JSON of the same scan) does: an entry without a
  SHA-256 that isn't a directory or a link fails the run.
  A link in wd2l's own directory fails the run too: a wheel installs none.

The SPDX document namespace becomes the repository's, with the version, platform and digest,
instead of Syft's, with a random UUID.

Package-level hashes (#190), in both formats: with --rpmdb (the image's rpmdb.sqlite), each RPM
gets its header's SHA-256, the digest rpm itself records for that build (an RPM missing from the
database is a gap); wd2l gets the SHA-256 of the wheel it was installed from.

    sbom_enrich.py --spdx S.json --cdx C.json --syft Y.json --wheel W.whl --arch ARCH \\
        --repo-url URL [--rpmdb DB]
Exit 1 with a line for each gap that remains."""

import argparse
import base64
import binascii
import hashlib
import json
import os
import posixpath
import re
import sys
import zipfile
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

PROJECT = "wd2l project"
# The supplier of each component, by its package ID's prefix: who built it and ships its fixes.
# The base's RPMs are Red Hat's; Syft has named their namespace both ways.
SUPPLIERS = (("pkg:rpm/redhat/", "Red Hat, Inc."), ("pkg:rpm/hummingbird/", "Red Hat, Inc."),
             ("pkg:pypi/wd2l@", PROJECT))
# CycloneDX's operating-system component has no package ID: its supplier, by distribution
# (rhel: UBI 9, the comparison image).
OS_SUPPLIERS = {"hummingbird": "Red Hat, Inc.", "rhel": "Red Hat, Inc."}
PURL_PACKAGE = "pkg:pypi/wd2l@"
# Syft's types for the entries that have no content to hash.
NOT_FILES = ("Directory", "SymbolicLink")


def supplier_for(purl: str) -> Optional[str]:
    return next((s for prefix, s in SUPPLIERS if purl.startswith(prefix)), None)


RPM_HASH_NOTE = ("SHA256 is the RPM header's SHA-256 digest, from the image's RPM database: "
                 "rpm -q --qf '%{SHA256HEADER}' gives the same for the installed package.")
WHEEL_HASH_NOTE = "SHA256 is the SHA-256 of the wheel it was installed from, %s, a release file."


def rpm_key(name: str, version: str, purl: str) -> Tuple[str, str, str]:
    """An RPM by name, version-release (no epoch) and arch, as Syft's SBOMs and the RPM database
    both name it."""
    arch = next((q[5:] for q in purl.partition("?")[2].split("&") if q.startswith("arch=")), "")
    return name, re.sub(r"^\d+:", "", version or ""), arch


def rpm_digests(rpmdb: str) -> Dict[Tuple[str, str, str], str]:
    """Each installed RPM's header SHA-256, by rpm_key. rpm's imported signing keys (gpg-pubkey)
    have no arch, and Syft's package IDs for them none either."""
    import rpm_header                                      # a sibling script
    return {(p["name"], "%s-%s" % (p["version"], p["release"]), p["arch"] or ""): p["header_sha256"]
            for p in rpm_header.read_rpmdb(rpmdb) if p["header_sha256"]}


def package_hashes(name: str, version: str, purl: str, rpms: Optional[Dict[Tuple[str, str, str], str]],
                   wheel: Optional[Tuple[str, str]]) -> Tuple[Optional[str], str, Optional[str]]:
    """(SHA-256, what it is, the gap) for one component: an RPM's header digest, or for wd2l the
    wheel's. (None, "", None) when there's nothing to say."""
    if purl.startswith("pkg:rpm/") and rpms is not None:
        key = rpm_key(name, version, purl)
        if key in rpms:
            return rpms[key], RPM_HASH_NOTE, None
        return None, "", "%s %s (%s) isn't in the image's RPM database" % key
    if purl.startswith(PURL_PACKAGE) and wheel:
        return wheel[1], WHEEL_HASH_NOTE % wheel[0], None
    return None, "", None


def installed_by(doc: Dict[str, Any]) -> Dict[str, str]:
    """The supplier of each language package that an OS package installed, by package ID: the
    files Syft found it by (its "evident-by" relationships) are that OS package's, as on UBI 9,
    whose RPMs install Python packages (python3-requests installs requests). Only one supplier,
    and only one with a rule, counts."""
    by_id = {p["SPDXID"]: p for p in doc.get("packages") or []}
    rels = doc.get("relationships") or []
    owners: Dict[str, Set[str]] = {}
    for r in rels:
        if r.get("relationshipType") == "CONTAINS":
            s = supplier_for(purl_of(by_id.get(r["spdxElementId"], {})))
            if s:
                owners.setdefault(r["relatedSpdxElement"], set()).add(s)
    found: Dict[str, Set[str]] = {}
    for r in rels:
        p = by_id.get(r["spdxElementId"])
        if (p and r.get("relationshipType") == "OTHER" and str(r.get("comment", "")).startswith("evident-by")
                and not supplier_for(purl_of(p))):
            found.setdefault(purl_of(p).split("?")[0], set()).update(owners.get(r["relatedSpdxElement"], set()))
    return {purl: next(iter(s)) for purl, s in found.items() if purl and len(s) == 1}


def purl_of(pkg: Dict[str, Any]) -> str:
    return next((r["referenceLocator"] for r in pkg.get("externalRefs") or []
                 if r.get("referenceType") == "purl"), "")


def record(wheel: str) -> Tuple[str, Dict[str, str]]:
    """The wheel's dist-info directory, and its RECORD: each path (relative to site-packages)
    and its SHA-256 in hex, empty for the entries RECORD lists without one (RECORD itself)."""
    with zipfile.ZipFile(wheel) as z:
        name = next(n for n in z.namelist() if re.fullmatch(r"[^/]+\.dist-info/RECORD", n))
        rows = z.read(name).decode("utf-8").splitlines()
    out = {}
    for row in rows:
        if not row.strip():
            continue
        path, digest = row.split(",")[:2]
        hexd = ""
        if digest.startswith("sha256="):
            b64 = digest[len("sha256="):]
            hexd = binascii.hexlify(base64.urlsafe_b64decode(b64 + "=" * (-len(b64) % 4))).decode()
        out[path] = hexd
    return name.split("/")[0], out


def described(doc: Dict[str, Any]) -> Set[str]:
    return {r["relatedSpdxElement"] for r in doc.get("relationships") or []
            if r.get("spdxElementId") == "SPDXRef-DOCUMENT" and r.get("relationshipType") == "DESCRIBES"}


def checksum_of(f: Dict[str, Any], algorithm: str) -> str:
    return next((c["checksumValue"] for c in f.get("checksums") or [] if c.get("algorithm") == algorithm), "")


def entry_types(syft: Dict[str, Any]) -> Dict[str, str]:
    """What each entry is ("RegularFile", "Directory", "SymbolicLink"...), by its path as SPDX
    names it, from Syft's own JSON. In SPDX, a directory and a file Syft couldn't hash look
    the same."""
    return {f["location"]["path"].lstrip("/"): (f.get("metadata") or {}).get("type", "")
            for f in syft.get("files") or []}


def verification_code(sha1s: Sequence[str]) -> str:
    """SPDX 2.3, 7.9: SHA-1 over the package's file SHA-1s, sorted and concatenated."""
    return hashlib.sha1("".join(sorted(sha1s)).encode("ascii")).hexdigest()


def complete_spdx(doc: Dict[str, Any], types: Dict[str, str], dist_info: str, rec: Dict[str, str],
                  arch: str, repo_url: str, rpms: Optional[Dict[Tuple[str, str, str], str]] = None,
                  wheel: Optional[Tuple[str, str]] = None) -> Tuple[List[str], List[str]]:
    """Completes doc in place. Returns (what was done, the gaps that remain). types:
    entry_types() of the same scan; rpms: rpm_digests() of the image's RPM database; wheel: (the
    wheel's name, its SHA-256)."""
    done: List[str] = []
    gaps: List[str] = []
    rels = doc.setdefault("relationships", [])
    roots = described(doc)

    def held_by_the_image(r: Dict[str, Any]) -> bool:
        return r.get("relationshipType") == "CONTAINS" and r["spdxElementId"] in roots

    # Directories and symlinks: nothing to hash and, from Syft, only held by the image.
    related = ({r["spdxElementId"] for r in rels}
               | {r["relatedSpdxElement"] for r in rels if not held_by_the_image(r)})
    keep: List[Dict[str, Any]] = []
    dropped: Set[str] = set()
    links: List[str] = []       # the links dropped, for the check of wd2l's own directory
    for f in doc.get("files") or []:
        name = f.get("fileName", "?")
        if checksum_of(f, "SHA256"):
            keep.append(f)
        elif types.get(name.lstrip("/")) not in NOT_FILES:
            keep.append(f)
            gaps.append("a file without a SHA-256: " + name)
        elif f["SPDXID"] in related:
            keep.append(f)
            gaps.append("a directory or link has a relationship of its own: " + name)
        else:
            dropped.add(f["SPDXID"])
            if types.get(name.lstrip("/")) == "SymbolicLink":
                links.append(name.lstrip("/"))
    doc["files"] = keep
    rels[:] = [r for r in rels if r["relatedSpdxElement"] not in dropped]
    done.append("dropped %d entries without a SHA-256 (directories and links)" % len(dropped))

    # Syft's verification code for the image counted the dropped entries too.
    for p in doc.get("packages") or []:
        if p["SPDXID"] in roots and "packageVerificationCode" in p:
            held = {r["relatedSpdxElement"] for r in rels
                    if held_by_the_image(r) and r["spdxElementId"] == p["SPDXID"]}
            sha1s = [checksum_of(f, "SHA1") for f in keep if f["SPDXID"] in held]
            if sha1s:
                p["packageVerificationCode"] = {"packageVerificationCodeValue": verification_code(sha1s)}
            else:
                del p["packageVerificationCode"]
                p["filesAnalyzed"] = False

    # Suppliers, and the project as the supplier of the image itself.
    installed = installed_by(doc)
    tally: Dict[str, int] = {}
    hashed = 0
    for p in doc.get("packages") or []:
        h, note, gap = package_hashes(p.get("name", ""), p.get("versionInfo", ""), purl_of(p), rpms, wheel)
        if gap:
            gaps.append(gap)
        elif h:
            p["checksums"] = [{"algorithm": "SHA256", "checksumValue": h}]
            p["comment"] = note
            hashed += 1
            if purl_of(p).startswith(PURL_PACKAGE):
                p["packageFileName"] = wheel[0] if wheel else None
        s = PROJECT if p["SPDXID"] in roots else (supplier_for(purl_of(p)) or installed.get(purl_of(p).split("?")[0]))
        if not s:
            gaps.append("no supplier rule for %s %s (%s)" % (p.get("name"), p.get("versionInfo"),
                                                             purl_of(p) or "no package ID"))
            continue
        p["supplier"] = "Organization: " + s
        tally[s] = tally.get(s, 0) + 1
    done.append("suppliers: " + ", ".join("%s %d" % kv for kv in sorted(tally.items())))
    done.append("package-level SHA-256 on %d components" % hashed)

    # wd2l's files.
    by_name = {f["fileName"].lstrip("/"): f for f in doc["files"]}
    pkg = next((p for p in doc.get("packages") or [] if purl_of(p).startswith(PURL_PACKAGE)), None)
    rec_file = next((n for n in by_name if n.endswith("/" + dist_info + "/RECORD")), None)
    if pkg is None or rec_file is None:
        gaps.append("wd2l or its RECORD is not in the SBOM")
    else:
        site = rec_file[:-len(dist_info + "/RECORD") - 1]
        owned = {r["relatedSpdxElement"] for r in rels
                 if r["spdxElementId"] == pkg["SPDXID"] and r.get("relationshipType") == "CONTAINS"}
        mine: Dict[str, Dict[str, Any]] = {}
        listed = set()
        for path, hexd in rec.items():
            full = posixpath.normpath(posixpath.join(site, path))
            listed.add(full)
            f = by_name.get(full)
            if f is None:
                gaps.append("in wd2l's RECORD but not in the SBOM: /" + full)
            elif hexd and checksum_of(f, "SHA256") != hexd:
                gaps.append("not the wheel's file (SHA-256 differs): /" + full)
            else:
                mine[full] = f
        tops = {p.split("/")[0] for p in rec if "/" in p and not p.startswith(("..", dist_info + "/"))}
        modules = {posixpath.splitext(posixpath.basename(p))[0] + "|" + posixpath.dirname(p)
                   for p in rec if p.endswith(".py")}
        for name, f in by_name.items():
            if not name.startswith(site + "/") or name in listed:
                continue
            rel = name[len(site) + 1:]
            if rel.startswith(dist_info + "/"):
                mine[name] = f                      # written by the installer (INSTALLER, REQUESTED…)
            elif rel.split("/")[0] in tops:
                m = re.fullmatch(r"(.*)/__pycache__/([^/.]+)\.cpython-\d+(?:\.opt-\d)?\.pyc", rel)
                if m and m.group(2) + "|" + m.group(1) in modules:
                    mine[name] = f
                else:
                    gaps.append("in wd2l's directory but not in its RECORD: /" + name)
        # A wheel installs no links (#342): one here was added later, and an import follows it.
        for name in sorted(links):
            rel = name[len(site) + 1:] if name.startswith(site + "/") else ""
            if rel.startswith(dist_info + "/") or rel.split("/")[0] in tops:
                gaps.append("a link in wd2l's directory: /" + name)
        added = 0
        for f in mine.values():
            if f["SPDXID"] not in owned:
                rels.append({"spdxElementId": pkg["SPDXID"], "relatedSpdxElement": f["SPDXID"],
                             "relationshipType": "CONTAINS"})
                owned.add(f["SPDXID"])
                added += 1
        ids = {f["SPDXID"]: f for f in doc["files"]}
        sha1s = [checksum_of(ids[i], "SHA1") for i in owned if i in ids]
        pkg["filesAnalyzed"] = True
        pkg["packageVerificationCode"] = {"packageVerificationCodeValue": verification_code(sha1s)}
        done.append("wd2l: %d files (%d newly linked; every RECORD hash checked)" % (len(owned), added))

    # The author, the generation context and a namespace of our own.
    info = doc.setdefault("creationInfo", {})
    tools = [c for c in info.get("creators") or [] if c.startswith("Tool: ")]
    info["creators"] = ["Organization: " + PROJECT] + tools
    info["comment"] = ("Generated after the build (post-build), from the built container image for "
                       "linux/%s, by %s; completed by packaging/container/sbom_enrich.py."
                       % (arch, ", ".join(t[len("Tool: "):] for t in tools) or "Syft"))
    root = next((p for p in doc.get("packages") or [] if p["SPDXID"] in roots), None)
    digest = next((c["checksumValue"] for c in (root or {}).get("checksums") or []
                   if c.get("algorithm") == "SHA256"), "")
    if not (root and digest):
        gaps.append("the image's digest is not in the SBOM")
    else:
        doc["documentNamespace"] = "%s/sbom/%s-%s-%s-%s" % (repo_url.rstrip("/"), root["name"].split("/")[-1],
                                                             root.get("versionInfo"), arch, digest)
    file_ids = {f["SPDXID"] for f in doc["files"]}
    in_a_component = {r["relatedSpdxElement"] for r in rels
                      if r.get("relationshipType") == "CONTAINS" and not held_by_the_image(r)}
    done.append("%d files, %d of them in no component" % (len(file_ids), len(file_ids - in_a_component)))
    return done, gaps


def complete_cdx(doc: Dict[str, Any], installed: Optional[Dict[str, str]] = None,
                 rpms: Optional[Dict[Tuple[str, str, str], str]] = None,
                 wheel: Optional[Tuple[str, str]] = None) -> Tuple[List[str], List[str]]:
    """installed: installed_by() of the SPDX SBOM, which records who installed what; rpms and
    wheel as for complete_spdx."""
    done: List[str] = []
    gaps: List[str] = []
    tally: Dict[str, int] = {}
    for c in doc.get("components") or []:
        if c.get("type") == "file":
            continue
        purl = c.get("purl") or ""
        h, _note, gap = package_hashes(c.get("name", ""), c.get("version", ""), purl, rpms, wheel)
        if gap:
            gaps.append(gap)
        elif h:
            c["hashes"] = [{"alg": "SHA-256", "content": h}]
            what = ("the RPM header's SHA-256, from the image's RPM database" if purl.startswith("pkg:rpm/")
                    else "the SHA-256 of the wheel it was installed from, %s" % (wheel[0] if wheel else ""))
            c["properties"] = [x for x in c.get("properties") or [] if x.get("name") != "wd2l:hash"] + [
                {"name": "wd2l:hash", "value": what}]
        s = OS_SUPPLIERS.get(c.get("name", "")) if c.get("type") == "operating-system" \
            else (supplier_for(purl) or (installed or {}).get(purl.split("?")[0]))
        if not s:
            gaps.append("no supplier rule for %s %s (%s)" % (c.get("name"), c.get("version"),
                                                             c.get("purl") or c.get("type")))
            continue
        c["supplier"] = {"name": s}
        tally[s] = tally.get(s, 0) + 1
    done.append("suppliers: " + ", ".join("%s %d" % kv for kv in sorted(tally.items())))
    meta = doc.setdefault("metadata", {})
    meta["authors"] = [{"name": PROJECT}]
    meta["manufacturer"] = {"name": PROJECT}
    meta["supplier"] = {"name": PROJECT}
    meta["lifecycles"] = [{"phase": "post-build"}]
    if "component" in meta:
        meta["component"]["supplier"] = {"name": PROJECT}
    return done, gaps


def main(argv: Optional[Sequence[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Complete Syft's SBOMs of the image, in place.")
    p.add_argument("--spdx", required=True)
    p.add_argument("--cdx", required=True)
    p.add_argument("--syft", required=True, help="Syft's own JSON of the same scan: what each entry is")
    p.add_argument("--wheel", required=True)
    p.add_argument("--arch", required=True)
    p.add_argument("--repo-url", required=True)
    p.add_argument("--rpmdb", help="the image's rpmdb.sqlite: each RPM's header SHA-256 as its hash")
    a = p.parse_args(argv)
    dist_info, rec = record(a.wheel)
    with open(a.wheel, "rb") as f:
        wheel = (os.path.basename(a.wheel), hashlib.sha256(f.read()).hexdigest())
    rpms = rpm_digests(a.rpmdb) if a.rpmdb else None
    with open(a.spdx) as f:
        installed = installed_by(json.load(f))
    with open(a.syft) as f:
        types = entry_types(json.load(f))
    gaps: List[str] = []
    for path, fn in ((a.spdx, lambda d: complete_spdx(d, types, dist_info, rec, a.arch, a.repo_url, rpms, wheel)),
                     (a.cdx, lambda d: complete_cdx(d, installed, rpms, wheel))):
        with open(path) as f:
            doc = json.load(f)
        done, g = fn(doc)
        with open(path, "w") as f:
            json.dump(doc, f, separators=(",", ":"))
        for line in done:
            print("sbom %s: %s" % (path, line))
        gaps += ["%s: %s" % (path, x) for x in g]
    for x in gaps:
        print("sbom: gap: " + x)
    return 1 if gaps else 0


if __name__ == "__main__":
    sys.exit(main())

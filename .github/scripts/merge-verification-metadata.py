#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""Merge Gradle verification-metadata.xml files into one (docs/SECURITY_ISSUES.md C2).

Each Android Gradle job writes the checksums of what it downloaded; no one
job downloads everything. This writes their union to stdout, in Gradle's own
layout (components and artifacts sorted, three-space indent), so that the
result can be reviewed and committed as android/gradle/verification-metadata.xml.

It refuses, exit status 1, when the files disagree: a different
<configuration>, or two different checksums for the same artifact. Two jobs
that downloaded the same file and saw different bytes is what verification
exists to catch, so it is not merged over.

Usage: merge-verification-metadata.py FILE...
"""
import sys
import xml.etree.ElementTree as ET

NS = "https://schema.gradle.org/dependency-verification"
HEADER = ('<?xml version="1.0" encoding="UTF-8"?>\n'
          '<verification-metadata xmlns="https://schema.gradle.org/dependency-verification" '
          'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" '
          'xsi:schemaLocation="https://schema.gradle.org/dependency-verification '
          'https://schema.gradle.org/dependency-verification/dependency-verification-1.3.xsd">\n')


def _q(tag):
    return "{%s}%s" % (NS, tag)


def _attr(value):
    return (value.replace("&", "&amp;").replace('"', "&quot;")
            .replace("<", "&lt;").replace(">", "&gt;"))


def merge(paths):
    configuration = None
    components = {}  # (group, name, version) -> {artifact name -> {(tag, value) -> origin}}
    for path in paths:
        root = ET.parse(path).getroot()
        if root.tag != _q("verification-metadata"):
            raise ValueError("%s: not a Gradle verification-metadata file" % path)
        conf = root.find(_q("configuration"))
        conf_items = tuple((child.tag, (child.text or "").strip()) for child in conf) if conf is not None else ()
        if configuration is None:
            configuration = conf_items
        elif conf_items != configuration:
            raise ValueError("%s: its <configuration> differs from the first file's" % path)
        for comp in root.iter(_q("component")):
            key = (comp.get("group"), comp.get("name"), comp.get("version"))
            artifacts = components.setdefault(key, {})
            for art in comp.findall(_q("artifact")):
                sums = artifacts.setdefault(art.get("name"), {})
                for check in art:
                    tag = check.tag.split("}", 1)[1]
                    if tag not in ("sha256", "sha512"):
                        raise ValueError("%s: %s:%s:%s %s has <%s>, which this does not merge"
                                         % (path, key[0], key[1], key[2], art.get("name"), tag))
                    known = [v for (t, v) in sums if t == tag]
                    if known and check.get("value") not in known:
                        raise ValueError("%s: %s:%s:%s %s: %s %s, but another job saw %s"
                                         % (path, key[0], key[1], key[2], art.get("name"), tag,
                                            check.get("value"), known[0]))
                    sums.setdefault((tag, check.get("value")), check.get("origin"))
    out = [HEADER, "   <configuration>\n"]
    for tag, text in configuration or ():
        name = tag.split("}", 1)[1]
        out.append("      <%s>%s</%s>\n" % (name, text, name))
    out.append("   </configuration>\n   <components>\n")
    for (group, name, version) in sorted(components):
        out.append('      <component group="%s" name="%s" version="%s">\n'
                   % (_attr(group), _attr(name), _attr(version)))
        for art_name in sorted(components[(group, name, version)]):
            out.append('         <artifact name="%s">\n' % _attr(art_name))
            for (tag, value), origin in sorted(components[(group, name, version)][art_name].items()):
                out.append('            <%s value="%s" origin="%s"/>\n' % (tag, _attr(value), _attr(origin or "")))
            out.append("         </artifact>\n")
        out.append("      </component>\n")
    out.append("   </components>\n</verification-metadata>\n")
    return "".join(out)


def main(argv):
    if len(argv) < 2:
        sys.stderr.write(__doc__)
        return 2
    try:
        sys.stdout.write(merge(argv[1:]))
    except (ValueError, ET.ParseError) as exc:
        sys.stderr.write("merge-verification-metadata: %s\n" % exc)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

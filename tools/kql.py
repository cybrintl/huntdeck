"""Translate the public Sigma rules to KQL for Microsoft Defender XDR.

The translation is done by pySigma and its Kusto backend, which are rule based.
Nothing here writes query logic. Rules the backend cannot express are skipped.

usage: python tools/kql.py <sigma checkout> <output.json>
"""

import collections
import json
import pathlib
import sys

from sigma.backends.kusto import KustoBackend
from sigma.collection import SigmaCollection
from sigma.pipelines.microsoftxdr import microsoft_xdr_pipeline

FOLDERS = ("rules/windows", "rules/linux", "rules/macos", "rules-emerging-threats", "rules-threat-hunting")
CATEGORIES = {"process_creation", "registry_set", "registry_add", "registry_event", "registry_delete", "file_event", "image_load"}


def main(root: pathlib.Path, output: pathlib.Path) -> None:
    backend = KustoBackend(processing_pipeline=microsoft_xdr_pipeline())
    queries: dict[str, str] = {}
    reasons: collections.Counter[str] = collections.Counter()
    for folder in FOLDERS:
        for file in sorted((root / folder).rglob("*.yml")):
            try:
                rules = SigmaCollection.from_yaml(file.read_text(encoding="utf-8"))
                if len(rules) != 1 or rules[0].logsource.category not in CATEGORIES:
                    continue
                queries[str(rules[0].id)] = backend.convert(rules)[0]
            except Exception as error:  # the backend raises its own unrelated types
                reasons[str(error).splitlines()[0][:110]] += 1
    if len(queries) < 1000:
        sys.exit(f"only {len(queries)} rules translated: {reasons.most_common(3)}")
    output.write_text(json.dumps(queries, sort_keys=True), encoding="utf-8")
    print(f"kql: {len(queries)} rules translated, {sum(reasons.values())} not expressible")
    for reason, total in reasons.most_common(5):
        print(f"  {total}  {reason}")


if __name__ == "__main__":
    main(pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]))

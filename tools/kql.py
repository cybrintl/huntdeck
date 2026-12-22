"""Translate the public Sigma rules to KQL for Microsoft Defender XDR.

The translation is done by pySigma and its Kusto backend, which are rule based.
Rules the backend cannot express are skipped.

The profile that ships with the backend assumes a few Sysmon conventions that
Defender does not share. The corrections below are fixed mappings between the
two layouts. They never look at what a rule detects. tools/kql_test.py checks
the result against recorded events.

usage: python tools/kql.py <sigma checkout> <output.json>
"""

import collections
import json
import pathlib
import re
import sys

from sigma.backends.kusto import KustoBackend
from sigma.collection import SigmaCollection
from sigma.pipelines.microsoftxdr import microsoft_xdr_pipeline
from sigma.processing.conditions import IncludeFieldCondition
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations.base import ValueTransformation
from sigma.types import SigmaString

FOLDERS = ("rules/windows", "rules/linux", "rules/macos", "rules-emerging-threats", "rules-threat-hunting")
CATEGORIES = {"process_creation", "registry_set", "registry_add", "registry_event", "registry_delete", "file_event", "image_load"}


HIVES = {"HKLM": "HKEY_LOCAL_MACHINE", "HKU": "HKEY_USERS", "HKCU": "HKEY_CURRENT_USER", "HKCR": "HKEY_LOCAL_MACHINE\\SOFTWARE\\Classes"}

# Sysmon appends the value name to the key. Defender has a column for it.
JOIN_VALUE_NAME = (
    '| extend RegistryKey = iff(ActionType startswith "RegistryValue", '
    'strcat(RegistryKey, "\\\\", iff(isempty(RegistryValueName), "(Default)", RegistryValueName)), RegistryKey)\n'
)


class SysmonRegistryValue(ValueTransformation):
    """Long hive names, and numbers in decimal instead of `DWORD (0x00000001)`."""

    def apply_value(self, field: str, val: SigmaString) -> SigmaString | None:
        # `contains` puts a wildcard on either side of the text.
        position = next((i for i, part in enumerate(val.s) if isinstance(part, str)), None)
        if position is None or position > 1:
            return None
        text = val.s[position]
        changed = SigmaString()
        number = re.fullmatch(r"[DQ]WORD \((0x[0-9a-fA-F]+(?:-0x[0-9a-fA-F]+)?)\)", text)
        hive = re.match(r"(HKLM|HKU|HKCU|HKCR)(?=\\|$)", text, re.IGNORECASE)
        if field == "RegistryValueData" and number:
            # A whole number is compared whole: `contains "1"` would also accept 10.
            changed.s = (str(int(number[1].replace("-0x", ""), 16)),)
        elif field == "RegistryValueData" and text == "(Empty)":
            changed.s = ("",)
        elif field == "RegistryKey" and hive:
            # Only this text changes, so wildcards further on stay wildcards.
            changed.s = (*val.s[:position], HIVES[hive[1].upper()] + text[hive.end():], *val.s[position + 1:])
        else:
            return None
        return changed


def defender_pipeline() -> ProcessingPipeline:
    pipeline = microsoft_xdr_pipeline()
    # The shipped hive replacement re-parses values and turns `\\*` into a literal star.
    pipeline.items = [item for item in pipeline.items if not str(item.identifier).startswith("microsoft_xdr_registry_key_replace")]
    return pipeline + ProcessingPipeline(items=[ProcessingItem(
        identifier="huntdeck_registry_values", transformation=SysmonRegistryValue(),
        field_name_conditions=[IncludeFieldCondition(["RegistryKey", "RegistryValueData"])],
    )])


def finish(query: str) -> str:
    if query.startswith("DeviceRegistryEvents\n"):
        query = query.replace("\n", "\n" + JOIN_VALUE_NAME, 1)
    # `NT AUTHORITY` is the domain half of a Windows account name.
    return re.sub(r'AccountName (contains|startswith) "(AUTHORI|AUTORI|NT AUT)', r'AccountDomain \1 "\2', query)


def main(root: pathlib.Path, output: pathlib.Path) -> None:
    backend = KustoBackend(processing_pipeline=defender_pipeline())
    queries: dict[str, str] = {}
    reasons: collections.Counter[str] = collections.Counter()
    for folder in FOLDERS:
        for file in sorted((root / folder).rglob("*.yml")):
            try:
                rules = SigmaCollection.from_yaml(file.read_text(encoding="utf-8"))
                if len(rules) != 1 or rules[0].logsource.category not in CATEGORIES:
                    continue
                queries[str(rules[0].id)] = finish(backend.convert(rules)[0])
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

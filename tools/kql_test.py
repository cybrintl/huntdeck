"""Run every translated query in a Kusto engine, against SigmaHQ's recorded events.

SigmaHQ publishes attack events next to the rule each one has to trigger. They
are Sysmon records, so they are first rewritten the way Microsoft Defender
stores the same activity. Then two questions are asked of each query: does it
run on the Defender schema, and which of the events does it return? The answers
go to a file that test/kql.test.ts compares with HuntDeck's own evaluator.

usage: python tools/kql_test.py <sigma checkout> <kql.json> <results.json>
needs: the Kusto emulator on KUSTO_URL, by default http://127.0.0.1:8080
"""

import concurrent.futures
import json
import os
import pathlib
import re
import sys
import urllib.error
import urllib.request

from sigma.pipelines.microsoftxdr.tables import MICROSOFT_XDR_TABLES

URL = os.environ.get("KUSTO_URL", "http://127.0.0.1:8080")
TABLES = ("DeviceProcessEvents", "DeviceRegistryEvents", "DeviceFileEvents", "DeviceImageLoadEvents")
TABLE_BY_EVENT = {1: TABLES[0], 12: TABLES[1], 13: TABLES[1], 14: TABLES[1], 11: TABLES[2], 7: TABLES[3]}
HIVES = {"HKLM": "HKEY_LOCAL_MACHINE", "HKU": "HKEY_USERS", "HKCR": "HKEY_CLASSES_ROOT", "HKCU": "HKEY_CURRENT_USER"}
# Bookkeeping column: the rule an event was recorded for, and its position.
EVENT = "RecordedEvent"

opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def kusto(kind: str, text: str) -> list[list]:
    body = json.dumps({"db": "NetDefaultDB", "csl": text}).encode()
    request = urllib.request.Request(f"{URL}/v1/rest/{kind}", body, {"Content-Type": "application/json"})
    try:
        with opener.open(request, timeout=60) as response:
            return json.load(response)["Tables"][0]["Rows"]
    except urllib.error.HTTPError as error:
        detail = error.read().decode(errors="replace")
        try:
            detail = json.loads(detail)["error"]["@message"]
        except (ValueError, KeyError):
            pass
        raise RuntimeError(re.sub(r"\s+", " ", detail)[:300]) from None


def account(prefix: str, user: str | None) -> dict:
    domain, _, name = (user or "").rpartition("\\")
    return {f"{prefix}Domain": domain, f"{prefix}Name": name}


def hashes(prefix: str, value: str | None) -> dict:
    pairs = dict(item.split("=", 1) for item in (value or "").split(",") if "=" in item)
    return {f"{prefix}{name}": pairs[name].lower() for name in ("MD5", "SHA1", "SHA256") if name in pairs}


def version(prefix: str, data: dict) -> dict:
    return {
        f"{prefix}VersionInfoCompanyName": data.get("Company"),
        f"{prefix}VersionInfoProductName": data.get("Product"),
        f"{prefix}VersionInfoProductVersion": data.get("FileVersion"),
        f"{prefix}VersionInfoOriginalFileName": data.get("OriginalFileName"),
        f"{prefix}VersionInfoFileDescription": data.get("Description"),
    }


def base(path: str | None) -> str:
    return re.split(r"[\\/]", path or "")[-1]


def registry(data: dict, event: int) -> dict:
    """Defender keeps the value name apart from the key, and numbers in decimal."""
    key = data.get("TargetObject") or ""
    hive, _, rest = key.partition("\\")
    key = f"{HIVES.get(hive, hive)}\\{rest}"
    name = ""
    if event == 13 or data.get("EventType") == "DeleteValue":
        key, _, name = key.rpartition("\\")
    value = str(data.get("Details") or "")
    number = re.fullmatch(r"[DQ]WORD \((0x[0-9a-fA-F]+(?:-0x[0-9a-fA-F]+)?)\)", value)
    if number:
        value = str(int(number[1].replace("-0x", ""), 16))
    action = {"SetValue": "RegistryValueSet", "CreateKey": "RegistryKeyCreated", "DeleteKey": "RegistryKeyDeleted",
              "DeleteValue": "RegistryValueDeleted"}.get(data.get("EventType"), "RegistryValueSet")
    return {"ActionType": action, "RegistryKey": key, "RegistryValueName": "" if name == "(Default)" else name,
            "RegistryValueData": "" if value == "(Empty)" else value}


def to_defender(event: int, data: dict) -> dict:
    if event == 1:
        return {"ActionType": "ProcessCreated", "FolderPath": data.get("Image"), "FileName": base(data.get("Image")),
                "ProcessCommandLine": data.get("CommandLine"), "ProcessIntegrityLevel": data.get("IntegrityLevel"),
                "InitiatingProcessFolderPath": data.get("ParentImage"), "InitiatingProcessFileName": base(data.get("ParentImage")),
                "InitiatingProcessCommandLine": data.get("ParentCommandLine"), **version("Process", data),
                **hashes("", data.get("Hashes")), **account("Account", data.get("User")),
                **account("InitiatingProcessAccount", data.get("ParentUser"))}
    actor = {"InitiatingProcessFolderPath": data.get("Image"), "InitiatingProcessFileName": base(data.get("Image")),
             **account("InitiatingProcessAccount", data.get("User"))}
    if event == 7:
        return {**actor, "ActionType": "ImageLoaded", "FolderPath": data.get("ImageLoaded"),
                "FileName": base(data.get("ImageLoaded")), **hashes("", data.get("Hashes"))}
    if event == 11:
        return {**actor, "ActionType": "FileCreated", "FolderPath": data.get("TargetFilename"),
                "FileName": base(data.get("TargetFilename")), **account("RequestAccount", data.get("User"))}
    return {**actor, **registry(data, event)}


def recorded(root: pathlib.Path) -> dict[str, list[dict]]:
    rows: dict[str, list[dict]] = {table: [] for table in TABLES}
    for file in sorted((root / "regression_data").rglob("*.json")):
        for index, document in enumerate(re.split(r"\n(?=\{)", file.read_text(encoding="utf-8").strip())):
            event = json.loads(document)["Event"]
            number = int(event["System"]["EventID"])
            table = TABLE_BY_EVENT.get(number)
            if table and event.get("EventData"):
                rows[table].append({**to_defender(number, event["EventData"]), EVENT: f"{file.stem}#{index}"})
    return rows


def load(rows: dict[str, list[dict]]) -> None:
    for table, items in rows.items():
        types = {name: field["data_type"] for name, field in MICROSOFT_XDR_TABLES[table].items()}
        types = {name: {"int": "int", "long": "long", "datetime": "datetime", "boolean": "bool", "bool": "bool"}.get(kind, "string")
                 for name, kind in types.items()} | {EVENT: "string"}
        unknown = {name for item in items for name in item} - set(types)
        if unknown:
            sys.exit(f"{table} has no column {sorted(unknown)}")
        kusto("mgmt", f".drop table {table} ifexists")
        kusto("mgmt", f".create table {table} ({', '.join(f'{name}:{kind}' for name, kind in types.items())})")
        columns = ", ".join(f"{name}=to{kind}(d.{name})" for name, kind in types.items())
        for start in range(0, len(items), 40):
            literals = ",".join(f"dynamic({json.dumps(item)})" for item in items[start:start + 40])
            kusto("mgmt", f".set-or-append {table} <| datatable(d:dynamic)[{literals}] | project {columns}")


def main(sigma: pathlib.Path, queries_file: pathlib.Path, output: pathlib.Path) -> None:
    queries: dict[str, str] = json.loads(queries_file.read_text(encoding="utf-8"))
    rows = recorded(sigma)
    load(rows)
    events = {table: [row[EVENT] for row in items] for table, items in rows.items()}
    owners = {event.partition("#")[0] for items in events.values() for event in items}

    def run(rule: str) -> tuple[str, list[str] | None, str]:
        try:
            return rule, [row[0] for row in kusto("query", f"{queries[rule]}\n| project {EVENT}")], ""
        except RuntimeError as error:
            return rule, None, str(error)

    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        results = sorted(pool.map(run, queries))
    matches = {rule: hits for rule, hits, _ in results if hits is not None}
    tested = [rule for rule in matches if rule in owners]
    missed = [rule for rule in tested if not any(hit.startswith(rule) for hit in matches[rule])]
    output.write_text(json.dumps({
        "matches": matches, "events": events,
        "failed": {rule: detail for rule, hits, detail in results if hits is None},
        "recorded": sorted(set(tested) - set(missed)), "missed": missed,
    }), encoding="utf-8")

    print(f"kql test: {len(matches)}/{len(queries)} queries run, "
          f"{len(tested) - len(missed)}/{len(tested)} return the event recorded for their rule")
    for rule, hits, detail in results:
        if hits is None:
            print(f"  does not run: {rule} {detail[:100]}")
    for rule in missed:
        print(f"  misses its event: {rule} {queries[rule].split()[0]}")


if __name__ == "__main__":
    main(*map(pathlib.Path, sys.argv[1:4]))

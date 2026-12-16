"""Cortex XDR (Cortex XDR - IR pack) output: endpoints, incident extra data, alerts.

Tolerant by design: it reads whichever documented fields are present and never
invents missing ones. Field names follow the pack's context output.
"""
from __future__ import annotations

import re

from ..sanitize import norm_key
from ..timeline import to_utc
from .warroom import walk_dicts

ENDPOINT_FIELDS = ["endpoint_id", "endpoint_name", "endpoint_type", "endpoint_status", "os_type",
                   "operating_system", "ip", "users", "domain", "is_isolated", "isolated_date",
                   "operational_status", "operational_status_description", "scan_status",
                   "endpoint_version", "content_version", "content_release_timestamp", "group_name",
                   "assigned_prevention_policy", "first_seen", "last_seen", "install_date",
                   "last_content_update_time"]
ALERT_FIELDS = ["alert_id", "name", "alert_name", "severity", "category", "source", "action",
                "action_pretty", "description", "detection_timestamp", "host_name", "endpoint_id",
                "user_name", "actor_process_image_name", "actor_process_image_path",
                "actor_process_command_line", "actor_process_image_sha256", "actor_process_signature_status",
                "actor_process_signature_vendor", "causality_actor_process_image_name",
                "causality_actor_process_command_line", "causality_actor_process_image_sha256",
                "os_actor_process_image_name", "os_actor_process_command_line",
                "action_process_image_name", "action_process_image_command_line",
                "action_process_image_sha256", "action_file_path", "action_file_name",
                "action_file_sha256", "action_file_md5", "action_registry_full_key",
                "action_registry_data", "action_remote_ip", "action_remote_port", "action_local_ip",
                "action_external_hostname", "dns_query_name", "mitre_technique_id_and_name",
                "mitre_tactic_id_and_name", "resolution_status", "starred", "is_whitelisted"]
INCIDENT_FIELDS = ["incident_id", "incident_name", "description", "severity", "status", "alert_count",
                   "high_severity_alert_count", "med_severity_alert_count", "low_severity_alert_count",
                   "host_count", "user_count", "hosts", "users", "incident_sources", "creation_time",
                   "modification_time", "detection_time", "resolved_timestamp", "resolve_comment",
                   "assigned_user_pretty_name", "manual_severity", "rule_based_score", "manual_score",
                   "mitre_tactics_ids_and_names", "mitre_techniques_ids_and_names", "xdr_url"]
TIME_FIELDS = {"first_seen", "last_seen", "install_date", "isolated_date", "detection_timestamp",
               "creation_time", "modification_time", "detection_time", "resolved_timestamp",
               "content_release_timestamp", "last_content_update_time"}

ENDPOINT_CAVEATS = [
    "Agent connectivity (CONNECTED / DISCONNECTED / LOST) describes the agent's link to the tenant. It does not show whether the host is compromised or clean.",
    "An assigned prevention policy or PROTECTED operational status shows the agent is configured and running. It does not show that a specific attack was prevented.",
    "Isolation status shows network containment only. An isolated host may still hold persistence, and an unisolated host is not thereby safe.",
    "last_seen and content version show how current this record is. Stale values reduce confidence in everything else in it.",
]
TECH_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
TACTIC_RE = re.compile(r"\bTA\d{4}\b")


def _norm(d: dict) -> dict:
    return {norm_key(k): v for k, v in d.items()}


def _pick(n: dict, fields: list[str]) -> dict:
    out = {}
    for f in fields:
        v = n.get(f)
        if v in (None, "", [], {}):
            continue
        if f in TIME_FIELDS:
            iso, _ = to_utc(v)
            v = iso or v
        out[f] = v
    return out


def _is_endpoint(n: dict) -> bool:
    return "endpoint_id" in n and bool({"endpoint_status", "operational_status", "is_isolated",
                                        "endpoint_name", "endpoint_type"} & n.keys()) \
        and "alert_id" not in n and "detection_timestamp" not in n


def _is_alert(n: dict) -> bool:
    return ("alert_id" in n or "detection_timestamp" in n) and bool(
        {"name", "alert_name", "severity", "category", "action_pretty", "action"} & n.keys())


def _is_incident(n: dict) -> bool:
    return "incident_id" in n and bool({"alert_count", "incident_name", "hosts", "creation_time",
                                        "incident_sources", "host_count"} & n.keys())


def _mitre(*values) -> tuple[list[str], list[str]]:
    blob = " ".join(str(v) for v in values if v)
    return sorted(set(TECH_RE.findall(blob))), sorted(set(TACTIC_RE.findall(blob)))


def parse(base: dict) -> dict:
    endpoints, alerts, incident = [], [], None
    seen_e, seen_a = set(), set()
    dicts = [d for doc in base["json"] for d in walk_dicts(doc)]
    dicts += [row for t in base["tables"] for row in t["rows"]]
    for d in dicts:
        n = _norm(d)
        if _is_incident(n) and incident is None:
            incident = _pick(n, INCIDENT_FIELDS)
        elif _is_alert(n):
            a = _pick(n, ALERT_FIELDS)
            key = (str(a.get("alert_id")), str(a.get("detection_timestamp")), str(a.get("name")))
            if key not in seen_a:
                seen_a.add(key)
                a["name"] = a.get("name") or a.pop("alert_name", "")
                alerts.append(a)
        elif _is_endpoint(n):
            e = _pick(n, ENDPOINT_FIELDS)
            if str(e.get("endpoint_id")) not in seen_e:
                seen_e.add(str(e.get("endpoint_id")))
                endpoints.append(e)

    events = []
    techniques, tactics = set(), set()
    for a in alerts:
        t, ta = _mitre(a.get("mitre_technique_id_and_name"), a.get("mitre_tactic_id_and_name"))
        techniques.update(t)
        tactics.update(ta)
        ts = a.get("detection_timestamp")
        if ts and re.match(r"\d{4}-\d\d-\d\dT", str(ts)):
            what = a.get("name") or "XDR alert"
            proc = a.get("actor_process_image_name") or a.get("causality_actor_process_image_name")
            host = a.get("host_name")
            action = a.get("action_pretty") or a.get("action")
            text = f"XDR alert: {what}"
            if proc:
                text += f" (process {proc})"
            if host:
                text += f" on {host}"
            if action:
                text += f" [action: {action}]"
            events.append({"time": ts, "event": text})
    if incident:
        t, ta = _mitre(incident.get("mitre_techniques_ids_and_names"),
                       incident.get("mitre_tactics_ids_and_names"))
        techniques.update(t)
        tactics.update(ta)
    return {"endpoints": endpoints, "alerts": alerts, "incident": incident, "events": events,
            "reported_techniques": sorted(techniques), "reported_tactics": sorted(tactics),
            "caveats": ENDPOINT_CAVEATS if endpoints else []}

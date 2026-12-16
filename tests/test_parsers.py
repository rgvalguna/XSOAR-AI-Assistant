from conftest import data
from artex_ir import injection, iocs, parsers, timeline
from artex_ir.sanitize import Mapping, Sanitizer


def clean(name):
    return Sanitizer(Mapping(), {"internal_domains": ["fabrikam.example"]}).sanitize(data(name))[0]


def test_xdr_incident_and_alerts():
    p = parsers.parse(clean("01_xdr_incident_extra_data.json"))
    assert p["kind"] == "xdr-incident"
    x = p["xdr"]
    assert x["incident"]["incident_id"] == "48213"
    assert len(x["alerts"]) == 4
    assert x["alerts"][0]["detection_timestamp"] == "2026-11-30T08:15:22Z"
    assert x["alerts"][0]["causality_actor_process_image_name"] == "WINWORD.EXE"
    assert x["reported_techniques"] == ["T1059.001", "T1105", "T1136.001", "T1204.002"]
    assert len(x["events"]) == 4


def test_xdr_endpoint_table_and_caveats():
    p = parsers.parse(clean("02_xdr_get_endpoints.md"))
    assert p["kind"] == "xdr-endpoint"
    e = p["xdr"]["endpoints"][0]
    assert e["endpoint_status"] == "CONNECTED" and e["is_isolated"] == "AGENT_UNISOLATED"
    assert e["last_seen"] == "2026-11-30T10:10:00Z"
    assert p["base"]["commands"][0]["name"] == "xdr-get-endpoints"
    assert any("does not show whether the host is compromised" in c for c in p["xdr"]["caveats"])


def test_dbot_scores_conflict_and_single_source():
    p = parsers.parse(clean("03_dbot_scores.json"))
    assert p["kind"] == "dbot"
    by = {i["indicator"]: i for i in p["dbot"]["indicators"]}
    sha = by["3b7e9d0c1f2a4b5c6d7e8f9a0b1c2d3e4f5061728394a5b6c7d8e9f0a1b2c3d4"]
    assert sha["max_score"] == 3 and sha["conflict"] and not sha["single_source"]
    assert by["203.0.113.77"]["label"] == "Suspicious" and by["203.0.113.77"]["single_source"]
    assert by["cdn-update.badsite.example"]["label"] == "Unknown"
    assert any("not clean" in c for c in p["dbot"]["caveats"])


def test_dbot_markdown_table():
    text = "|Indicator|Type|Vendor|Score|Reliability|\n|---|---|---|---|---|\n|198.51.100.9|ip|VendorA|Bad|A|\n"
    d = parsers.parse(text)["dbot"]
    assert d["entries"][0]["score"] == 3


def test_plain_text_falls_back():
    assert parsers.parse("nothing structured here")["kind"] == "text"


def test_ioc_extraction():
    found = iocs.extract(clean("01_xdr_incident_extra_data.json"), {"f8a2f58846b542579c12090652e79f3d"})
    got = {(i["type"], i["value"]) for i in found["iocs"]}
    assert ("ip", "203.0.113.77") in got
    assert ("domain", "cdn-update.badsite.example") in got            # refanged from [.]
    assert ("url", "http://cdn-update.badsite.example/a/stage2.ps1") in got
    assert ("sha256", "9f2c1a7de4b8406c5d3e8a1f0b6c7d2e4a5f60718293a4b5c6d7e8f901a2b3c4") in got
    assert not any(t == "md5" for t, _ in got)                        # endpoint_id is not a hash
    assert not any("powershell.exe" in v or "system.net" in v for _, v in got)
    assert not any(v.startswith("10.") for t, v in got if t == "ip")
    assert any("CurrentVersion\\Run" in r for r in found["artifacts"]["registry"])


def test_defang_and_note_names():
    assert iocs.defang("http://a.example/x", "url") == "hxxp://a[.]example/x"
    assert iocs.defang("203.0.113.5", "ip") == "203[.]0[.]113[.]5"
    assert iocs.note_name("A.Example", "domain") == "domain-a.example"
    assert iocs.note_name("http://a.example/x", "url").startswith("url-")


def test_injection_is_flagged():
    flags = injection.scan(data("04_email_body.txt"))
    assert flags and flags[0]["line"] == 7
    assert not injection.scan("powershell.exe -NoP -W Hidden\nUser opened the invoice.")


def test_timestamps_normalize_to_utc():
    assert timeline.to_utc(1796026522000) == ("2026-11-30T08:15:22Z", False)
    assert timeline.to_utc("2026-11-30T16:15:22+08:00") == ("2026-11-30T08:15:22Z", False)
    assert timeline.to_utc("2026-11-30 08:15:22") == ("2026-11-30T08:15:22Z", True)
    assert timeline.to_utc("48213") == (None, False)
    assert timeline.to_utc("not a time") == (None, False)

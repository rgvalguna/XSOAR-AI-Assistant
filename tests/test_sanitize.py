import json

from conftest import SENSITIVE, data, vault_text
from artex_ir import records
from artex_ir.sanitize import Mapping, Sanitizer, reidentify

SETTINGS = {"internal_domains": ["fabrikam.example"]}


def make(settings=None):
    return Sanitizer(Mapping(), settings or SETTINGS)


def test_structured_identifiers_are_replaced():
    s = make()
    out, stats = s.sanitize(data("01_xdr_incident_extra_data.json"))
    for real in ("WKS-FIN-0142", "mreyes", "FABRIKAM", "10.20.30.142"):
        assert real.lower() not in out.lower()
    assert "HOST-001" in out and "USER-001" in out and "IP-INT-001" in out
    assert s.leaks(out) == 0
    json.loads(out)  # sanitizing must keep JSON valid


def test_tokens_are_stable_across_evidence():
    s = make()
    a, _ = s.sanitize(data("01_xdr_incident_extra_data.json"))
    b, _ = s.sanitize(data("02_xdr_get_endpoints.md"))
    assert "HOST-001" in a and "HOST-001" in b and "HOST-002" not in b
    assert "USER-001" in b


def test_secrets_are_redacted_and_never_mapped():
    s = make()
    out, stats = s.sanitize(data("01_xdr_incident_extra_data.json") + data("04_email_body.txt"))
    assert "P@ssw0rd123" not in out and "FAKEKEY" not in out
    assert stats["secrets"] >= 2
    assert "P@ssw0rd" not in json.dumps(s.mapping.data)


def test_more_secret_shapes():
    s = make()
    text = ("Authorization: Bearer abcdefghijklmnopqrstuvwxyz012345\n"
            "url=https://admin:hunter2secret@files.contoso.example/x\n"
            "cmd: tool.exe --password S3cretValue! run\n"
            "-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----\n")
    out, _ = s.sanitize(text)
    for secret in ("abcdefghijklmnopqrstuvwxyz012345", "hunter2secret", "S3cretValue", "MIIabc"):
        assert secret not in out


def test_external_indicators_are_kept():
    out, _ = make().sanitize(data("01_xdr_incident_extra_data.json"))
    assert "203.0.113.77" in out
    assert "cdn-update.badsite" in out
    assert "9f2c1a7de4b8406c5d3e8a1f0b6c7d2e4a5f60718293a4b5c6d7e8f901a2b3c4" in out


def test_internal_email_and_fqdn():
    s = make()
    out, _ = s.sanitize("To: mreyes@fabrikam.example on host db07.corp.fabrikam.example from x@other.example")
    assert "fabrikam" not in out and "mreyes" not in out and "db07" not in out
    assert "x@other.example" in out


def test_generic_words_are_not_aliased_as_hosts():
    s = make()
    out, _ = s.sanitize("Server mail.fabrikam.example relays mail for the corp network.")
    assert "relays mail for the corp network" in out


def test_windows_path_segments_are_not_users():
    s = make()
    out, _ = s.sanitize(r'"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE" HKLM\Software\Microsoft')
    assert "Microsoft Office" in out and r"HKLM\Software" in out


def test_free_text_names_need_configuration():
    """Documented limit: a name in prose is only masked when configured."""
    text = "User: FABRIKAM\\mreyes (Maria Reyes, Finance)"
    out, _ = make().sanitize(text)
    assert "Maria Reyes" in out
    out, _ = make({**SETTINGS, "extra_terms": ["Maria Reyes"]}).sanitize(text)
    assert "Maria Reyes" not in out and "TERM-001" in out


def test_reidentify_round_trip():
    s = make()
    out, _ = s.sanitize("hostname: WKS-FIN-0142\nusername: mreyes\nip 10.20.30.142")
    back = reidentify(out, s.mapping)
    assert "WKS-FIN-0142" in back and "mreyes" in back and "10.20.30.142" in back


def test_no_sensitive_value_anywhere_in_vault(incident):
    text = vault_text(incident).lower()
    for real in SENSITIVE:
        assert real.lower() not in text, real


def test_raw_and_mapping_live_only_in_restricted(incident):
    inc = records.Incident(incident, "INC-SYN-001")
    assert (inc.rdir / "mapping.json").exists()
    assert len(list((inc.rdir / "raw").glob("*.txt"))) == 5
    assert incident.vault not in inc.rdir.parents
    assert not list(incident.vault.rglob("mapping.json"))


def test_title_and_command_arguments_are_sanitized(incident):
    assert "WKS-FIN-0142" not in records.Incident(incident, "INC-SYN-001").meta()["title"]
    res = records.recommend_command(incident, "INC-SYN-001", "xdr-get-endpoints", "hostname=WKS-FIN-0142")
    assert "WKS-FIN-0142" not in res["command_line"] and "HOST-001" in res["command_line"]

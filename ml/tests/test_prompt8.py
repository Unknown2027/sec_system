"""test_prompt8.py — Prompt 8: ingestão real, gates, drift baseline."""
import hashlib, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from ingest_real import ingest_cic_ids, ingest_unsw_nb15, ingest_sysmon, validate_rows  # noqa: E402
from features import extract_features, feature_names  # noqa: E402
from train import GATES, score_distribution  # noqa: E402

H = hashlib.sha256(b"src").hexdigest()
T = 1796823400000

def test_cic_adapter_maps_to_contract():
    rows = [
        {"Source IP": "10.0.0.2", "Destination IP": "203.0.113.9", "Source Port": 50000,
         "Destination Port": 445, "Protocol": 6, "Timestamp": "14/07/2017 10:00:00", "Label": "BENIGN"},
        {"Source IP": "203.0.113.9", "Destination IP": "10.0.0.2", "Source Port": 4444,
         "Destination Port": 22, "Protocol": 6, "Timestamp": "14/07/2017 11:00:00", "Label": "PortScan"},
        {"Source IP": "203.0.113.9", "Destination IP": "10.0.0.2", "Source Port": 1,
         "Destination Port": 22, "Protocol": 6, "Timestamp": "14/07/2017 12:00:00", "Label": "Brute Force -SSH"},
    ]
    evs = ingest_cic_ids(rows, export_hash=H, exported_at=T)
    assert [e["label"] for e in evs] == [0, 1, 1]
    assert evs[1]["attack_stage"] == "reconnaissance" and evs[2]["attack_stage"] == "credential-access"
    assert evs[0]["provenance"]["origin"] == "real"
    names = feature_names()
    for e in evs:
        v = extract_features(e)
        assert len(v) == 42 and all(isinstance(x, float) for x in v)
    atk = dict(zip(names, extract_features(evs[2])))
    assert atk["dst_port_risk"] == 1.0 and atk["kw_bruteforce"] == 1.0 and atk["severity"] == 2.0

def test_unsw_and_sysmon_adapters():
    rows = [{"srcip": "1.2.3.4", "dstip": "10.0.0.9", "sport": 1234, "dport": 80, "proto": "tcp",
             "label": 1, "attack_cat": "Exploits", "service": "http"},
            {"srcip": "10.0.0.9", "dstip": "8.8.8.8", "sport": 53, "dport": 53, "proto": "udp",
             "label": 0, "attack_cat": "Normal", "service": "dns"}]
    evs = ingest_unsw_nb15(rows, export_hash=H, exported_at=T)
    assert evs[0]["label"] == 1 and evs[0]["attack_stage"] == "initial-access"
    assert all(len(extract_features(e)) == 42 for e in evs)
    sm = ingest_sysmon([
        {"EventID": 1, "Image": r"C:\Windows\System32\lsass.exe", "CommandLine": "mimikatz sekurlsa::logonpasswords"},
        {"EventID": 1, "Image": r"C:\Windows\explorer.exe", "CommandLine": "normal launch", "User": "alice", "Computer": "ws-01"},
    ], export_hash=H, exported_at=T)
    assert sm[0]["label"] == 1 and sm[0]["attack_stage"] == "credential-access"
    assert sm[1]["label"] == 0 and sm[1]["attack_stage"] == "benign"
    assert sm[1]["attributes"].get("user") == "alice"

def test_production_gates_strict():
    assert GATES["scorer_fpr_max"] <= 0.02
    assert GATES["critical_recall_min"] >= 0.90

def test_score_distribution_baseline():
    import numpy as np
    d = score_distribution(np.array([0.05] * 50 + [0.95] * 50))
    assert d["total"] == 100 and sum(d["counts"]) == 100
    assert d["counts"][0] == 50 and d["counts"][5] == 50
    assert 0.45 < d["frac_ge_0.5"] < 0.55

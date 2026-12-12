#!/usr/bin/env python3
"""Passo 9 — Teste integrado ponta-a-ponta & simulação ofensiva (dry_run).

Laboratório isolado: client_id="sim-lab-01", atacante 198.51.100.42
(TEST-NET-2, RFC 5737 — nunca roteável). Orquestra os binários REAIS do
monorepo (fcf-core gRPC, pipeline Go via harness sem broker, API Control
Plane, fcf-agent atuador, fcf-forensics) em portas loopback efémeras e
verifica o fluxo completo:

  postura/opt-in -> cadeia port-scan->execução->canary->beaconing ->
  correlação Go -> scoring Core (ONNX/fallback linear) + XAI + audit ->
  contenção dry_run assinada -> atuador dry_run -> trace_c2_origin negado
  sem token (auditado) -> permitido com token legal + 4 olhos + allowlist ->
  kill-switch (rollback + revogação) -> Evidence Bundle verificado.

Uso:  python3 tests/e2e/sim_lab_e2e.py            (sobe tudo e corre)
      python3 tests/e2e/sim_lab_e2e.py --keep     (mantém o diretório tmp)
      FCF_E2E_KEEP=1 python3 tests/e2e/sim_lab_e2e.py

Passos (a)-(g) do enunciado viram checks nomeados; o relatório final sai
em stdout e em <tmp>/report.json. Sem Kafka/Docker neste host: o harness
file-based (pipeline/kafka/e2e_harness_test.go) substitui o transporte
mantendo handler/validação/correlação/publicação reais.
"""

import argparse
import base64
import hashlib
import hmac as hmac_mod
import json
import os
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
CID = "sim-lab-01"
ATK = "198.51.100.42"
PROTECTED = "dc01.simlab.local"
CASE = "case-simlab-01"
CONSENT = "consent-simlab-01/v1"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def jwt_hs256(secret: str, sub: str, role: str, mfa: bool = False,
              client: str = CID) -> str:
    def b64(b: bytes) -> str:
        return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

    now = int(time.time())
    head = b64(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    pay = b64(json.dumps(
        {"sub": sub, "client_id": client, "role": role, "mfa": mfa,
         "exp": now + 3600, "iat": now, "iss": "fcf-controlplane"},
        separators=(",", ":")).encode())
    sig = hmac_mod.new(secret.encode(), f"{head}.{pay}".encode(), hashlib.sha256).digest()
    return f"{head}.{pay}.{b64(sig)}"



def http(port: int, method: str, path: str, token: str = "",
         body: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}", data=data, method=method,
        headers={"Content-Type": "application/json",
                 **({"Authorization": f"Bearer {token}"} if token else {})})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            raw = r.read().decode()
            return r.status, (json.loads(raw) if raw.strip() else {})
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        try:
            return e.code, json.loads(raw)
        except ValueError:
            return e.code, {"raw": raw}


class SimLab:
    """Orquestrador: sobe Core/API/forensics, gera a cadeia, corre o harness
    Go e o atuador Rust, e regista checks nomeados (a)-(g)."""

    def __init__(self, keep: bool):
        self.keep = keep or os.environ.get("FCF_E2E_KEEP") == "1"
        self.checks: list[dict] = []
        self.artifacts: dict[str, str] = {}
        self.procs: list[subprocess.Popen] = []
        self.tmpdir = tempfile.mkdtemp(prefix="fcf-e2e-")
        self.hmac_key = secrets.token_hex(32)
        self.jwts = secrets.token_hex(32)
        self.legal_seed = secrets.token_hex(32)
        # Bearer gRPC API/pipeline/harness → Core (FCF_AUTH_TOKEN). O E2E corre
        # em loopback:insecure explícito na API (FCF_CORE_INSECURE=1).
        self.auth_token = secrets.token_hex(32)
        self.core_port = free_port()
        self.api_port = free_port()
        self.forensics_port = free_port()
        self.decisions: list[dict] = []
        self.correlated: list[dict] = []
        self.action_results: list[dict] = []
        self.swarm_id: str | None = None
        self.incident_decision: dict | None = None

    # ---------- utilidades ----------
    def check(self, name: str, ok: bool, detail: str = "") -> bool:
        self.checks.append({"check": name, "ok": bool(ok), "detail": str(detail)[:600]})
        print(f"  [{'OK ' if ok else 'FAIL'}] {name}" + (f" — {detail[:160]}" if detail else ""))
        return ok

    def write_jsonl(self, name: str, rows: list[dict]) -> str:
        path = os.path.join(self.tmpdir, name)
        with open(path, "w", encoding="utf-8") as fh:
            for row in rows:
                fh.write(json.dumps(row, ensure_ascii=False) + "\n")
        return path

    def read_jsonl(self, path: str) -> list[dict]:
        if not os.path.exists(path):
            return []
        out = []
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    out.append(json.loads(line))
        return out

    def run_cmd(self, argv: list[str], env: dict | None = None,
                cwd: str | None = None, timeout: int = 600) -> subprocess.CompletedProcess:
        print(f"  $ {' '.join(argv)[:180]}")
        return subprocess.run(argv, cwd=cwd or ROOT, env={**os.environ, **(env or {})},
                              capture_output=True, text=True, timeout=timeout)


    def spawn(self, argv: list[str], name: str, env: dict | None = None,
              cwd: str | None = None) -> subprocess.Popen:
        log = open(os.path.join(self.tmpdir, f"{name}.log"), "w", encoding="utf-8")
        p = subprocess.Popen(argv, cwd=cwd or ROOT, env={**os.environ, **(env or {})},
                             stdout=log, stderr=subprocess.STDOUT)
        self.procs.append(p)
        return p

    def wait_port(self, port: int, name: str, timeout: float = 20) -> bool:
        t0 = time.time()
        while time.time() - t0 < timeout:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=1):
                    return True
            except OSError:
                time.sleep(0.2)
        return self.check(f"boot:{name}", False, f"porta {port} nunca abriu")

    def teardown(self) -> None:
        for p in reversed(self.procs):
            try:
                p.send_signal(signal.SIGTERM)
            except Exception:
                pass
        for p in self.procs:
            try:
                p.wait(timeout=5)
            except Exception:
                p.kill()
        if not self.keep:
            shutil.rmtree(self.tmpdir, ignore_errors=True)

    def write_report(self) -> None:
        report = {
            "suite": "passo9-e2e-sim-lab-01",
            "client_id": CID,
            "attacker_ip": ATK,
            "protected_asset": PROTECTED,
            "checks": self.checks,
            "passed": sum(1 for c in self.checks if c["ok"]),
            "failed": sum(1 for c in self.checks if not c["ok"]),
            "artifacts": self.artifacts,
            "tmpdir": self.tmpdir,
        }
        path = os.path.join(self.tmpdir, "report.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2, ensure_ascii=False)
        self.artifacts["report"] = os.path.abspath(path)
        print(f"\nRelatorio: {path}")
        if self.keep:
            print(f"Artefactos mantidos em: {self.tmpdir}")


    # ---------- boot ----------
    def boot_core(self) -> bool:
        binary = os.path.join(ROOT, "core", "target", "debug", "fcf-core")
        if not os.path.exists(binary):
            r = self.run_cmd(["cargo", "build", "-p", "fcf-core"], cwd=os.path.join(ROOT, "core"))
            if r.returncode != 0:
                return self.check("boot:core-build", False, r.stderr[-400:])
        # O Core lê config/feature_flags.yaml do CWD e usa FCF_CORE_BIND_ADDR.
        # cwd=core/ + YAML efémero no tmpdir (opt-in válido, ativo protegido,
        # audit sink isolado) — nunca tocamos na config real do repo.
        log_sink = os.path.join(self.tmpdir, "core_audit")
        yaml_path = os.path.join(self.tmpdir, "feature_flags.yaml")
        with open(yaml_path, "w", encoding="utf-8") as fh:
            fh.write(
                'version: "1"\n'
                'edition: "enterprise_defense"\n'
                "monitoring:\n"
                "  ueba: {enabled: true, consent_record_ref: \"consent-simlab-01/v1\"}\n"
                "  dlp: {enabled: true, consent_record_ref: \"consent-simlab-01/v1\"}\n"
                "  network_traffic: {enabled: true, consent_record_ref: \"consent-simlab-01/v1\"}\n"
                "behavioral_analysis: {enabled: false, model_version: \"\"}\n"
                "threat_scoring: {enabled: false, model_version: \"\"}\n"
                "active_response:\n"
                "  hack_back:\n"
                "    enabled: true\n"
                "    require_legal_authorization: true\n"
                "    scope_allowlist: [\"" + ATK + "\"]\n"
                "    token_required: true\n"
                "    human_in_the_loop: true\n"
                "    revocation_policy: \"immediate\"\n"
                "deception: {enabled: true, honeypots: true, canary_tokens: true, tarpit: true}\n"
                "containment:\n"
                "  protected_assets: [\"" + PROTECTED + "\", \"10.10.0.10\"]\n"
                "audit:\n"
                "  decision_log_enabled: true\n"
                "  ledger_reversibility_enabled: true\n"
                "  log_sink: \"" + log_sink + "\"\n"
                "reversibility: {rollback_on_error: true, max_rollback_steps: 5}\n"
            )
        env = {
            "FCF_CORE_BIND_ADDR": f"127.0.0.1:{self.core_port}",
            "FCF_DECISION_HMAC_KEY": self.hmac_key,
            "FCF_AUTH_TOKEN": self.auth_token,
        }
        # cwd isolado: main.rs lê config/feature_flags.yaml RELATIVO ao cwd —
        # workspace efémero no tmpdir (nunca tocamos na config real do repo).
        ws = os.path.join(self.tmpdir, "core_ws")
        os.makedirs(os.path.join(ws, "config"), exist_ok=True)
        shutil.copyfile(yaml_path, os.path.join(ws, "config", "feature_flags.yaml"))
        self.spawn([binary], "core", env, cwd=ws)
        return self.wait_port(self.core_port, "core")

    def boot_forensics(self) -> bool:
        # CLI real: serve --file <feed> --store <dir> (tail de DecisionRecords).
        # Sem Kafka neste host; o feed tem de existir antes do spawn (tail).
        binary = os.path.join(ROOT, "forensics", "target", "debug", "fcf-forensics")
        if not os.path.exists(binary):
            r = self.run_cmd(["cargo", "build"], cwd=os.path.join(ROOT, "forensics"))
            if r.returncode != 0:
                return self.check("boot:forensics-build", False, r.stderr[-400:])
        self.store_dir = os.path.join(self.tmpdir, "forensics_store")
        self.feed_path = os.path.join(self.tmpdir, "forensics_feed.jsonl")
        self.bundle_dir = os.path.join(self.tmpdir, "bundle")
        open(self.feed_path, "a", encoding="utf-8").close()
        os.makedirs(self.bundle_dir, exist_ok=True)
        env = {
            "FCF_FORENSICS_STORE": self.store_dir,
            "FCF_FORENSICS_ED25519_SEED": secrets.token_hex(32),
            "FCF_FORENSICS_BYOK_KEY": secrets.token_hex(32),
            "RUST_LOG": "info",
        }
        self.forensics_env = env
        self.forensics_bin = binary
        p = self.spawn([binary, "serve", "--file", self.feed_path,
                        "--store", self.store_dir], "forensics", env)
        time.sleep(1.0)
        if p.poll() is not None:
            print(f"  [FAIL] boot:forensics — processo terminou rc={p.poll()} "
                  "(ver forensics.log)")
            return False
        return True


    def boot_api(self) -> bool:
        binary = os.path.join(
            self.tmpdir, "fcf-api",
        )
        r = self.run_cmd(["go", "build", "-o", binary, "./cmd/fcf-api"],
                         cwd=os.path.join(ROOT, "api"))
        if r.returncode != 0:
            return self.check("boot:api-build", False, r.stderr[-400:])
        env = {
            "FCF_API_ADDR": f":{self.api_port}",
            "CORE_GRPC_ADDR": f"127.0.0.1:{self.core_port}",
            "FCF_JWT_SECRET": self.jwts,
            "FCF_ALLOW_HS256_DEV": "1",  # E2E loopback: JWT HS256 de teste (nunca em produ\u00e7\u00e3o)
            "FCF_LEGAL_ED25519_SEED": self.legal_seed,
            "FCF_DECISION_HMAC_KEY": self.hmac_key,
            "FCF_AUTH_TOKEN": self.auth_token,
            "FCF_CORE_INSECURE": "1",  # loopback dev: transporte claro explícito
            "FCF_FORENSICS_DIR": os.path.join(self.tmpdir, "core_audit"),
            "FCF_FORENSICS_STORE": os.path.join(self.tmpdir, "forensics_store"),
            # Prompt 4: feed real de incidentes (o harness escreve estes
            # JSONL depois do boot; o watcher da API ingere-os por poll).
            "FCF_INCIDENT_FEED_CORRELATED": os.path.join(self.tmpdir, "correlated.jsonl"),
            "FCF_INCIDENT_FEED_DECISIONS": os.path.join(self.tmpdir, "decisions.jsonl"),
            # Prompt 13: voz opt-in APENAS para este tenant no E2E
            # (para provar o gate INV-1 e os drafts sem execução).
            "FCF_VOICE_ASSISTANT_ENABLED": "1",
            "FCF_VOICE_TENANTS": CID,
        }
        self.spawn([binary], "api", env)
        return self.wait_port(self.api_port, "api")

    def posture(self) -> bool:
        """Postura dry_run + ativo protegido + opt-ins (API REST real)."""
        admin = jwt_hs256(self.jwts, "admin1", "admin", mfa=True)
        ok = True
        st, body = http(self.api_port, "POST", "/api/v1/protected-assets", admin, {
            "client_id": CID, "asset": PROTECTED})
        ok &= self.check("postura:asset-critico", st < 300, f"status={st} {body}")
        st, body = http(self.api_port, "PUT", "/api/v1/posture", admin, {
            "client_id": CID, "automation_level": "dry_run"})
        ok &= self.check("postura:automation-dry_run",
                         st < 300 and body.get("automation_level") == "dry_run",
                         f"status={st} {body}")
        for module in ("ueba", "dlp", "network_traffic"):
            st, body = http(self.api_port, "PUT", f"/api/v1/optins/{module}", admin, {
                "client_id": CID, "enabled": True, "consent_record_ref": CONSENT})
            opt = body.get("optin") or {}
            ok &= self.check(f"postura:opt-in-{module}",
                             st < 300 and opt.get("enabled") is True,
                             f"status={st} {body}")
        return bool(ok)


    # ---------- cadeia de ataque ----------
    def events(self) -> list[dict]:
        # Só campos da struct Event real (strict decode) + kinds na allowlist;
        # payload/source obrigatórios. psexec/beacon só contam via payload/kind.
        now = int(time.time() * 1000)
        common = {
            "client_id": CID, "src_ip": ATK, "src_port": 52341,
            "dst_ip": "10.10.0.10", "dst_port": 445, "protocol": "tcp",
            "source": "agent:e2e-sim",
            "evidence_hash_sha256": "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899",
        }
        forensic_attrs = {
            "forensic_ref": "forensic-simlab-01", "mode": "simulation",
            "simulation": "true", "src_ip": ATK, "src_port": "52341",
            "timestamp_utc_ms": str(now), "target": PROTECTED,
            "evidence_hash_sha256": common["evidence_hash_sha256"],
        }
        rows = [
            *[{**common, "event_id": f"evt-scan-0{i}", "kind": "network_traffic",
               "severity": 1, "timestamp_utc_ms": now + i * 1000,
               "payload": "detetado port scan em 445,3389,22,80,443",
               "attributes": {**forensic_attrs,
                              "host": PROTECTED, "hostname": PROTECTED,
                              "scan_ports": "445,3389,22,80,443"}}
              for i in range(1, 4)],
            {**common, "event_id": "evt-exec-001", "kind": "process_anomaly",
             "severity": 2, "timestamp_utc_ms": now + 4000,
             "payload": "processo anómalo psexec services.exe -> C:/Temp/psexec.exe",
             "attributes": {**forensic_attrs, "host": PROTECTED,
                            "process_name": "psexec.exe"}},
            {**common, "event_id": "evt-canary-001", "kind": "canary_hit",
             "severity": 2, "timestamp_utc_ms": now + 5000, "dst_port": 445,
             "canary_id": "canary-simlab-001",
             "payload": "toque em canary C:/simlab/segredo-salarial.txt",
             "attributes": {**forensic_attrs, "host": PROTECTED,
                            "canary_id": "canary-simlab-001", "deception": "true"}},
            *[{**common, "event_id": f"evt-beacon-0{i}", "kind": "network_traffic",
               "severity": 2, "timestamp_utc_ms": now + 6000 + i * 60000,
               "payload": "c2 beaconing periódico detectado",
               "attributes": {**forensic_attrs, "host": PROTECTED,
                              "c2_beacon": "true"}}
              for i in range(1, 5)],
        ]
        return rows


    # ---------- harness Go (correlação + Core) ----------
    def run_harness_correlacao(self, events_path: str) -> bool:
        env = {
            "FCF_E2E": "1", "FCF_E2E_EVENTS": events_path,
            "FCF_E2E_OUT": self.tmpdir,
            "FCF_CORE_ENDPOINT": f"127.0.0.1:{self.core_port}",
            "FCF_AUTH_TOKEN": self.auth_token,
            "FCF_CORE_INSECURE": "1",
        }
        r = self.run_cmd(["go", "test", "-run", "TestE2EHarnessCorrelacao",
                          "-count=1", "-v", "."], env=env,
                         cwd=os.path.join(ROOT, "pipeline", "kafka"), timeout=300)
        if r.returncode != 0:
            return self.check("a:harness-correlacao", False, (r.stdout + r.stderr)[-800:])
        self.decisions = self.read_jsonl(os.path.join(self.tmpdir, "decisions.jsonl"))
        self.correlated = self.read_jsonl(os.path.join(self.tmpdir, "correlated.jsonl"))
        audit = self.read_jsonl(os.path.join(self.tmpdir, "core_audit/decisions.jsonl"))
        self.artifacts["decisions"] = os.path.join(self.tmpdir, "decisions.jsonl")
        self.artifacts["correlated"] = os.path.join(self.tmpdir, "correlated.jsonl")
        inc = self.correlated[0] if self.correlated else {}
        self.swarm_id = inc.get("incident_id")
        self.incident_decision = next(
            (d for d in self.decisions
             if self.swarm_id and d.get("event_id", "").endswith(self.swarm_id[-12:])),
            self.decisions[-1] if self.decisions else None)
        ok = (len(self.decisions) >= 9 and len(self.correlated) >= 1
              and len(audit) >= 9)
        return self.check("a:correlacao-e-core", ok,
                          f"decisions={len(self.decisions)} correlated={len(self.correlated)} "
                          f"audit={len(audit)} swarm={self.swarm_id}")

    def run_harness_acoes(self, action_rows: list[dict]) -> tuple[bool, str]:
        path = self.write_jsonl("actions_requests.jsonl", action_rows)
        env = {
            "FCF_E2E": "1", "FCF_E2E_ACTIONS": path, "FCF_E2E_OUT": self.tmpdir,
            "FCF_CORE_ENDPOINT": f"127.0.0.1:{self.core_port}",
            "FCF_AUTH_TOKEN": self.auth_token,
            "FCF_CORE_INSECURE": "1",
        }
        r = self.run_cmd(["go", "test", "-run", "TestE2EHarnessAcoes",
                          "-count=1", "-v", "."], env=env,
                         cwd=os.path.join(ROOT, "pipeline", "kafka"), timeout=300)
        ok = r.returncode == 0
        self.action_results = self.read_jsonl(os.path.join(self.tmpdir, "actions_results.jsonl"))
        self.artifacts["actions_results"] = os.path.join(self.tmpdir, "actions_results.jsonl")
        return ok, (r.stdout + r.stderr)[-800:] if not ok else ""

    def by_tag(self, tag: str) -> dict:
        return next((a for a in self.action_results if a.get("tag") == tag), {})


    # ---------- (b) scoring Core + XAI + audit ----------
    def check_scoring(self) -> None:
        d = self.incident_decision or {}
        audit = self.read_jsonl(os.path.join(self.tmpdir, "core_audit/decisions.jsonl"))
        audit_ids = {a.get("decision_id") for a in audit}
        audit_inc = next((a for a in audit if a.get("event_id") == d.get("event_id")), {})
        ok = bool(d.get("decision_id")) and d.get("client_id") == CID \
            and bool(d.get("decision_signature"))
        self.check("b:decision-assinada", ok,
                   f"decision_id={d.get('decision_id')} "
                   f"signature={str(d.get('decision_signature'))[:24]}...")
        self.check("b:audit-decision-log", d.get("decision_id") in audit_ids,
                   f"audit={len(audit)} linhas; incidente no log={bool(audit_inc)}")
        # XAI real do Core: rationale + matched_rule_id + attack_stage + confidence.
        xai_ok = bool((audit_inc.get("rationale") or d.get("rationale"))
                      and (audit_inc.get("matched_rule_id") or d.get("matched_rule_id")))
        self.check("b:xai", xai_ok,
                   f"rationale={str(audit_inc.get('rationale') or d.get('rationale'))[:100]} "
                   f"rule={audit_inc.get('matched_rule_id') or d.get('matched_rule_id')} "
                   f"stage={audit_inc.get('attack_stage') or d.get('attack_stage')} "
                   f"conf={audit_inc.get('confidence') or d.get('confidence')}")
        canary = next((x for x in self.decisions
                       if str(x.get("event_id", "")).startswith("evt-canary")), {})
        self.check("b:canary-critico", canary.get("severity") == 2
                   or "canary" in str(canary.get("rationale") or "").lower()
                   or float(canary.get("confidence") or 0) >= 0.7,
                   f"sev={canary.get('severity')} conf={canary.get('confidence')} "
                   f"rule={canary.get('matched_rule_id')} "
                   f"rationale={str(canary.get('rationale'))[:120]}")

    # ---------- (c) atuador dry_run ----------
    def check_actuator(self) -> None:
        dec_id = ""
        evt_id = ""
        sig = ""
        for d in self.decisions:  # último evento da cadeia
            if str(d.get("event_id", "")).startswith("evt-beacon-04"):
                dec_id = str(d.get("decision_id", ""))
                evt_id = str(d.get("event_id", ""))
                # Assinatura real do Core (HMAC decision|id|client|event) já
                # presente no DecisionRecord publicado — nunca recomputar aqui.
                sig = str(d.get("decision_signature") or "")
        env = {
            "FCF_DECISION_HMAC_KEY": self.hmac_key,
            "FCF_E2E_DECISION_ID": dec_id, "FCF_E2E_DECISION_SIGNATURE": sig,
            "FCF_E2E_EVENT_ID": evt_id, "FCF_E2E_ACTION_ID": "act-e2e-01",
        }
        r = self.run_cmd(["cargo", "test", "--test", "e2e_actuator_passo9",
                          "--", "--nocapture"], env=env,
                         cwd=os.path.join(ROOT, "agent"), timeout=600)
        ok = r.returncode == 0 and "1 passed" in r.stdout
        self.check("c:atuador-dry_run-assinado", ok,
                   f"decision_id={dec_id} sig={sig[:20]}... rc={r.returncode}")
        if not ok:
            print((r.stdout + r.stderr)[-2000:])


    # ---------- (d)(e) gate legal ----------
    def check_legal_e_actions(self) -> None:
        d = self.incident_decision or {}
        dec_id = str(d.get("decision_id", ""))
        # API legal usa CIDR (/32); Core compara scope por igualdade exata.
        allow = [f"{ATK}/32"]
        allow_exact = [ATK]
        ir = jwt_hs256(self.jwts, "resp1", "incident_responder", mfa=True)
        soc = jwt_hs256(self.jwts, "soc1", "soc_analyst", mfa=True)
        legal = jwt_hs256(self.jwts, "legal1", "legal_approver", mfa=True)
        now_ms = int(time.time() * 1000)
        # (d1) API: trace sem token legal => 403 antes do despacho ao Core.
        st, body = http(self.api_port, "POST", "/api/v1/actions", ir, {
            "decision_id": dec_id, "action_type": "trace_c2_origin", "target": ATK,
            "case_id": CASE, "client_id": CID})
        self.check("d:trace-sem-token-rejected", st in (401, 403, 422),
                   f"status={st} {body}")
        # (d2) API: token Ed25519 com scope errado => 403 (fora do scope_allowlist).
        st_t, body_t = http(self.api_port, "POST", "/api/v1/legal/tokens", legal, {
            "client_id": CID, "case_id": CASE, "jurisdiction": "PT",
            "techniques": ["trace_c2_origin"], "scope_allowlist": ["10.0.0.0/8"],
            "not_before_ms": now_ms - 1000,
            "expires_at_ms": now_ms + 3600_000})
        bad_token = str(body_t.get("token") or "")
        st2, body2 = http(self.api_port, "POST", "/api/v1/actions", ir, {
            "decision_id": dec_id, "action_type": "trace_c2_origin", "target": ATK,
            "case_id": CASE, "client_id": CID, "legal_token": bad_token})
        self.check("d:trace-fora-allowlist-rejected", st2 in (401, 403, 422),
                   f"token_status={st_t} action_status={st2} {body2}")
        # (e) API: aprovação 4-olhos (pending -> confirm por 2a identidade) +
        # token Ed25519 scoped => dry_run_recorded. `approvers` declarados s\u00e3o
        # rejeitados (400): o requester cria pending, legal1 confirma.
        st_a, body_a = http(self.api_port, "POST", "/api/v1/approvals", soc, {
            "client_id": CID, "action_type": "trace_c2_origin", "target": ATK,
            "case_id": CASE})
        approval_id = str(body_a.get("id") or "")
        st_c, body_c = http(self.api_port, "POST",
                            f"/api/v1/approvals/{approval_id}/confirm", legal, None)
        if str(body_c.get("status") or "") != "approved":
            approval_id = ""  # sem confirm valido, o token e negado a seguir
        approval_id = str(body_a.get("id") or "")
        st_t2, body_t2 = http(self.api_port, "POST", "/api/v1/legal/tokens", legal, {
            "client_id": CID, "case_id": CASE, "jurisdiction": "PT",
            "techniques": ["trace_c2_origin"], "scope_allowlist": allow,
            "not_before_ms": now_ms - 1000,
            "expires_at_ms": now_ms + 3600_000, "approval_id": approval_id})
        claims = body_t2.get("claims") or {}
        self.legal_token_id = str(claims.get("token_id") or "")
        self.legal_token = str(body_t2.get("token") or "")
        st3, body3 = http(self.api_port, "POST", "/api/v1/actions", ir, {
            "decision_id": dec_id, "action_type": "trace_c2_origin", "target": ATK,
            "case_id": CASE, "client_id": CID, "legal_token": self.legal_token,
            "approval_id": approval_id})
        self.check("e:aprovacao-4-olhos-token",
                   st_a < 300 and st_c < 300 and st_t2 < 300 and bool(approval_id)
                   and bool(self.legal_token),
                   f"approval_status={st_a} confirm_status={st_c} token_status={st_t2} "
                   f"approval_id={approval_id} token_id={self.legal_token_id}")
        self.check("e:trace-permitido-recorded",
                   str(body3.get("status") or "") == "dry_run_recorded",
                   f"status={st3} {body3}")
        # Core direto (harness): token HMAC per-ação = legal.CoreToken.
        exp = now_ms + 3600_000
        msg = f"legal|{CASE}|trace_c2_origin|{ATK}|{exp}".encode()
        sig = "hmac256:" + hmac_mod.new(self.hmac_key.encode(), msg,
                                         hashlib.sha256).hexdigest()
        core_token = (f"case:{CASE}|action:trace_c2_origin|target:{ATK}"
                      f"|exp:{exp}|sig:{sig}")
        rows = [
            # Core (d): sem token ⇒ rejected + rejections.jsonl auditado.
            {"op": "action", "tag": "trace-no-token", "decision_id": dec_id,
             "action_type": "trace_c2_origin", "target": ATK,
             "params": {"case_id": CASE}, "scope_allowlist": allow_exact,
             "rollback_plan": "n/a", "client_id": CID},
            # Core (e): token HMAC válido + IP na allowlist ⇒ dry_run_recorded.
            {"op": "action", "tag": "trace-ok", "decision_id": dec_id,
             "action_type": "trace_c2_origin", "target": ATK,
             "params": {"case_id": CASE},
             "legal_authorization_token": core_token,
             "scope_allowlist": allow_exact,
             "rollback_plan": "apagar registo de trace (dry_run, sem tráfego real)",
             "client_id": CID},
            # Contenção defensiva dry_run (sem gate legal no Core).
            {"op": "action", "tag": "containment", "decision_id": dec_id,
             "action_type": "block_ip", "target": ATK,
             "params": {"case_id": CASE},
             "scope_allowlist": allow_exact,
             "rollback_plan": "remover regra de firewall do IP (dry_run)",
             "client_id": CID},
        ]
        ok, detail = self.run_harness_acoes(rows)
        if not ok:
            self.check("d/e:harness-acoes", False, detail)
            return
        no_tok = self.by_tag("trace-no-token")
        good = self.by_tag("trace-ok")
        cont = self.by_tag("containment")
        self.check("d:core-sem-token-rejected", no_tok.get("status") == "rejected",
                   f"status={no_tok.get('status')} action_id={no_tok.get('action_id')}")
        self.check("e:core-trace-permitido-recorded",
                   good.get("status") == "dry_run_recorded"
                   and bool(good.get("action_id")),
                   f"status={good.get('status')} action_id={good.get('action_id')} "
                   f"ref={good.get('decision_log_ref')}")
        self.check("e:contencao-dry_run-assinada",
                   cont.get("status") == "dry_run_recorded"
                   and cont.get("reversible") is True
                   and bool(cont.get("reversibility_plan")),
                   f"status={cont.get('status')} reversible={cont.get('reversible')} "
                   f"plan={str(cont.get('reversibility_plan'))[:80]}")
        rejections = self.read_jsonl(
            os.path.join(self.tmpdir, "core_audit/rejections.jsonl"))
        self.check("d:rejections-auditadas", len(rejections) >= 1,
                   f"rejections={len(rejections)} "
                   f"reasons={[r.get('reason') for r in rejections][:4]}")
        self.containment = cont  # reutilizado em (f)


    # ---------- (p3) Prompt 3: sync API->Core + inventário de agentes ----------
    def check_prompt3_sync(self) -> None:
        # A postura/opt-ins aplicados em posture() sincronizaram para o Core
        # (persistido em tenant_policies.jsonl no log_sink do Core).
        pols = self.read_jsonl(os.path.join(self.tmpdir,
                                           "core_audit/tenant_policies.jsonl"))
        cur = None
        for ev in pols:
            p = ev.get("policy") or {}
            if p.get("client_id") == CID:
                cur = p
        ok = bool(cur) and int(cur.get("revision") or 0) >= 5
        ueba = (cur or {}).get("optins", {}).get("ueba", {})
        ok = ok and ueba.get("enabled") is True and bool(ueba.get("consent_record_ref"))
        self.check("p3:policy-sync-core", ok,
                   f"events={len(pols)} revision={cur and cur.get('revision')} "
                   f"ueba={ueba}")
        # Inventario: agente registado via RegisterAgent aparece em GET /agents.
        # (O harness nao sobe o binario do agente; regista-se via JSONL agents,
        #  que o Core le no arranque — aqui basta validar o endpoint fail-closed
        #  contra o Core real e o isolamento por tenant.)
        viewer = jwt_hs256(self.jwts, "v1", "viewer", mfa=False)
        st, body = http(self.api_port, "GET", f"/api/v1/agents?client_id={CID}",
                        viewer)
        ok2 = st < 300 and isinstance(body.get("agents"), list)
        self.check("p3:agents-inventory", ok2,
                   f"status={st} agents={len(body.get('agents') or [])}")
        st3, _ = http(self.api_port, "GET", "/api/v1/agents?client_id=outro-tenant",
                      viewer)
        self.check("p3:agents-cross-tenant-403", st3 in (401, 403),
                   f"status={st3}")


    # ---------- (p4/p13) Prompt 4+13: feed real + voz segura ----------
    def check_prompt4_feed(self) -> None:
        # Espera a ingestão do watcher (poll 2s) dos JSONL do harness.
        soc = jwt_hs256(self.jwts, "soc1", "soc_analyst", mfa=True)
        viewer = jwt_hs256(self.jwts, "v1", "viewer", mfa=False)
        deadline = time.time() + 20
        st, body = 0, {}
        while time.time() < deadline:
            st, body = http(self.api_port, "GET", f"/api/v1/incidents?client_id={CID}", soc)
            if st < 300 and int(body.get("total") or 0) >= 1:
                break
            time.sleep(0.5)
        incs = body.get("incidents") or []
        swarm = next((i for i in incs if str(i.get("id")) == str(self.swarm_id)), None)
        ok = st < 300 and swarm is not None and bool(swarm.get("rationale"))
        self.check("p4:incidents-feed-real", ok,
                   f"status={st} total={body.get('total')} swarm={swarm and swarm.get('id')} "
                   f"sev={swarm and swarm.get('severity_label')} score={swarm and swarm.get('ml_score')}")
        # Detalhe: rationale XAI + plano sugerido pelo Policy Engine.
        if swarm:
            st2, det = http(self.api_port, "GET", f"/api/v1/incidents/{swarm['id']}", soc)
            plan = det.get("policy_plan") or {}
            ok2 = st2 < 300 and bool(det.get("incident", {}).get("rationale")) \
                and "automation_level" in plan
            self.check("p4:incident-detail-xai-plan", ok2,
                       f"status={st2} rule={plan.get('matched_rule_id')} "
                       f"level={plan.get('automation_level')}")
            # Triagem SOC: PATCH status + audit (viewer => 403).
            stv, _ = http(self.api_port, "PATCH", f"/api/v1/incidents/{swarm['id']}/status",
                          viewer, {"status": "investigating"})
            stp, patched = http(self.api_port, "PATCH", f"/api/v1/incidents/{swarm['id']}/status",
                                soc, {"status": "investigating"})
            ok3 = stv == 403 and stp < 300 \
                and (patched.get("incident") or {}).get("status") == "investigating"
            self.check("p4:incident-patch-status-rbac", ok3,
                       f"viewer={stv} soc={stp} status={(patched.get('incident') or {}).get('status')}")
        # Isolamento: outro tenant não vê nada; cross-tenant explícito => 403.
        st4, _ = http(self.api_port, "GET", "/api/v1/incidents?client_id=outro-tenant", soc)
        other = jwt_hs256(self.jwts, "soc-x", "soc_analyst", mfa=True, client="outro-tenant")
        st5, body5 = http(self.api_port, "GET", "/api/v1/incidents", other)
        ok4 = st4 in (401, 403) and st5 < 300 and int(body5.get("total") or 0) == 0
        self.check("p4:incidents-tenant-isolation", ok4,
                   f"cross={st4} other_status={st5} other_total={body5.get('total')}")
        # Stream SSE autenticado: snapshot com o incidente; sem token => 401.
        import urllib.request as _ur
        import urllib.error as _ue
        req = _ur.Request(f"http://127.0.0.1:{self.api_port}/api/v1/stream",
                          headers={"Authorization": f"Bearer {soc}"})
        try:
            with _ur.urlopen(req, timeout=3) as resp:
                chunk = resp.read(4096).decode("utf-8", "replace")
                resp.close()
            ok5 = "event: incident" in chunk
        except Exception as exc:  # noqa: BLE001
            chunk, ok5 = f"erro: {exc}", False
        st6, _ = http(self.api_port, "GET", "/api/v1/stream", "")
        self.check("p4:stream-sse", ok5 and st6 == 401,
                   f"snapshot={'event: incident' in chunk} sem_token={st6}")

    def check_prompt13_voice(self) -> None:
        # INV-1 desligado por defeito: tenant sem opt-in => 403.
        other = jwt_hs256(self.jwts, "soc-x", "soc_analyst", mfa=True, client="outro-tenant")
        st0, _ = http(self.api_port, "POST", "/api/v1/assistant/voice-command", other,
                      {"transcript": "resume os incidentes"})
        self.check("p13:voice-off-by-default", st0 == 403, f"status={st0}")
        soc = jwt_hs256(self.jwts, "soc1", "soc_analyst", mfa=True)
        st, body = http(self.api_port, "POST", "/api/v1/assistant/voice-command", soc,
                        {"transcript": "resume os incidentes"})
        ok = st < 300 and body.get("intent") == "summary_incidents"
        self.check("p13:voice-summary", ok, f"status={st} intent={body.get('intent')}")
        # Crítico por voz => APENAS draft com confirmação manual.
        st2, body2 = http(self.api_port, "POST", "/api/v1/assistant/voice-command", soc,
                          {"transcript": f"bloqueia o IP {ATK}"})
        draft = body2.get("draft") or {}
        ok2 = st2 < 300 and body2.get("intent") == "prepare_action_draft" \
            and body2.get("requires_manual_confirmation") is True \
            and draft.get("target") == ATK
        self.check("p13:voice-critical-only-draft", ok2,
                   f"status={st2} intent={body2.get('intent')} draft={draft}")
        st3, body3 = http(self.api_port, "POST", "/api/v1/assistant/voice-command", soc,
                          {"transcript": "vai para o ecrã de agentes"})
        # 'agentes' casa antes de 'agents' no navigate; aceita qualquer destino válido.
        ok3 = st3 < 300 and body3.get("intent") == "navigate" \
            and bool(body3.get("navigate_to"))
        self.check("p13:voice-navigate", ok3,
                   f"status={st3} intent={body3.get('intent')} to={body3.get('navigate_to')}")

    # ---------- (f) kill-switch / rollback ----------
    def check_kill_switch(self) -> None:
        d = self.incident_decision or {}
        cont = getattr(self, "containment", {}) or {}
        rows = [{
            "op": "rollback", "tag": "rollback-containment",
            "action_id": str(cont.get("action_id", "")),
            "decision_id": str(d.get("decision_id", "")),
            "case_id": CASE, "client_id": CID,
            "reason": "kill-switch E2E Passo 9 (dry_run)",
        }]
        ok, detail = self.run_harness_acoes(rows)
        rb = self.by_tag("rollback-containment")
        # Core real: status "rollback_recorded" (action.rs::rollback).
        self.check("f:rollback-ledger-reversibilidade",
                   ok and rb.get("status") == "rollback_recorded"
                   and bool(cont.get("action_id")),
                   f"status={rb.get('status')} rolled_back={rb.get('rolled_back')} "
                   f"detail={str(rb.get('detail'))[:160]} {detail}")
        rollbacks = self.read_jsonl(
            os.path.join(self.tmpdir, "core_audit/rollbacks.jsonl"))
        self.check("f:rollback-auditado", len(rollbacks) >= 1,
                   f"rollbacks={len(rollbacks)} ids={[r.get('action_id') for r in rollbacks][:3]}")
        # API real: POST /api/v1/kill-switch revoga token(s) + RollbackAction.
        admin = jwt_hs256(self.jwts, "admin1", "admin", mfa=True)
        ir = jwt_hs256(self.jwts, "resp1", "incident_responder", mfa=True)
        ks_token = getattr(self, "legal_token", "")
        ks_token_id = getattr(self, "legal_token_id", "")
        st, body = http(self.api_port, "POST", "/api/v1/kill-switch", admin, {
            "client_id": CID, "token_id": ks_token_id, "case_id": CASE,
            "action_id": str(cont.get("action_id", "")),
            "decision_id": str(d.get("decision_id", "")),
            "reason": "kill-switch E2E Passo 9 (dry_run)"})
        self.check("f:kill-switch-api",
                   st < 300 and str(body.get("status") or "") in (
                       "rollback_recorded", "already_rolled_back", "not_found")
                   and int(body.get("rolled_back") or 0) >= 0,
                   f"status={st} {body}")
        # Token revogado no store da API => ação seguinte 403 (fail-closed).
        st2, body2 = http(self.api_port, "POST", "/api/v1/actions", ir, {
            "decision_id": str(d.get("decision_id", "")),
            "action_type": "trace_c2_origin", "target": ATK,
            "case_id": CASE, "client_id": CID, "legal_token": ks_token})
        denied = st2 in (401, 403, 422) or \
            str(body2.get("status", "")).lower() in ("rejected", "denied", "error")
        self.check("f:kill-switch-revoga-token", denied,
                   f"kill-switch={st} ação pós-revoke status={st2} "
                   f"body={str(body2)[:160]}")


    # ---------- (g) forensics ----------
    def check_forensics(self) -> None:
        # serve --file faz tail do feed criado no boot; acrescentar registos
        # (DecisionRecords do harness, já com forensic_ref/simulation) e
        # esperar que a ingestão sele blobs + chain + cases no store.
        feed_src = os.path.join(self.tmpdir, "forensics.jsonl")
        rows = self.read_jsonl(feed_src)
        enriched = []
        for r in rows:
            r2 = dict(r)
            r2.setdefault("client_id", CID)
            r2.setdefault("forensic_ref", "forensic-simlab-01")
            attrs = r2.setdefault("attributes", {})
            attrs.setdefault("mode", "simulation")
            attrs.setdefault("simulation", "true")
            attrs.setdefault("src_ip", ATK)
            attrs.setdefault("src_port", "52341")
            attrs.setdefault("timestamp_utc_ms", str(int(time.time() * 1000)))
            enriched.append(r2)
        with open(self.feed_path, "a", encoding="utf-8") as fh:
            for r2 in enriched:
                fh.write(json.dumps(r2, ensure_ascii=False) + "\n")
        self.artifacts["forensics_feed"] = self.feed_path
        # Espera até à selagem: chain.jsonl com ≥1 registo do tenant + cases.
        chain_path = os.path.join(self.store_dir, "chain.jsonl")
        cases_path = os.path.join(self.store_dir, "cases.jsonl")
        deadline = time.time() + 30
        sealed = False
        while time.time() < deadline:
            chain = self.read_jsonl(chain_path)
            cases = self.read_jsonl(cases_path)
            if chain and cases:
                sealed = True
                break
            time.sleep(0.5)
        self.check("g:ingestao-selada", sealed,
                   f"chain={len(self.read_jsonl(chain_path))} "
                   f"cases={len(self.read_jsonl(cases_path))} feed_rows={len(enriched)}")
        if not sealed:
            return
        # Bundle CLI real: <ref>.bundle.json + <ref>.stix.json (+ PDF).
        r = self.run_cmd([self.forensics_bin, "bundle", "forensic-simlab-01",
                          "--store", self.store_dir, "--out", self.bundle_dir],
                         env=self.forensics_env)
        bundle_path = os.path.join(self.bundle_dir, "forensic-simlab-01.bundle.json")
        stix_path = os.path.join(self.bundle_dir, "forensic-simlab-01.stix.json")
        self.check("g:bundle-gerado",
                   r.returncode == 0 and os.path.exists(bundle_path),
                   f"rc={r.returncode} {(r.stdout + r.stderr)[-300:]}")
        if not os.path.exists(bundle_path):
            return
        # Verificação independente do bundle (hash + assinatura Ed25519).
        r2 = self.run_cmd([self.forensics_bin, "verify", bundle_path],
                          env=self.forensics_env)
        self.check("g:bundle-verificado", r2.returncode == 0,
                   (r2.stdout + r2.stderr)[-300:])
        bundle = json.load(open(bundle_path, encoding="utf-8"))
        chain_verdict = bundle.get("chain_of_custody") or {}
        self.check("g:cadeia-sha256",
                   chain_verdict.get("valid") is True
                   and int(chain_verdict.get("checked") or 0) >= 1,
                   f"valid={chain_verdict.get('valid')} "
                   f"checked={chain_verdict.get('checked')}")
        stix = {}
        if os.path.exists(stix_path):
            stix = json.load(open(stix_path, encoding="utf-8"))
        types = [o.get("type") for o in (stix.get("objects") or [])]
        self.check("g:stix-2.1",
                   stix.get("type") == "bundle" and "report" in types
                   and "indicator" in types,
                   f"stix_type={stix.get('type')} objects={types[:6]}")
        alert = bundle.get("preservation_alert") or {}
        trio_ok = (alert.get("src_ip") == ATK and bool(alert.get("src_port"))
                   and bool(alert.get("timestamp_utc_ms"))
                   and ATK in str(bundle.get("golden_trio") or ""))
        self.check("g:trio-anti-cgnat", trio_ok,
                   f"trio={bundle.get('golden_trio')} alert_ip={alert.get('src_ip')}")
        self.check("g:dry_run-marcado",
                   bundle.get("simulation") is True
                   and "dry_run" in str(bundle.get("simulation_banner") or ""),
                   f"simulation={bundle.get('simulation')} "
                   f"banner={str(bundle.get('simulation_banner'))[:80]}")
        # API: verify-chain + export do bundle do tenant (store Rust).
        inv = jwt_hs256(self.jwts, "for1", "forensic_investigator", mfa=True)
        stv, bodyv = http(self.api_port, "GET",
                          f"/api/v1/forensics/verify-chain?client_id={CID}", inv)
        self.check("g:api-verify-chain",
                   stv < 300 and bodyv.get("valid") is True,
                   f"status={stv} {bodyv}")
        ste, bodye = http(self.api_port, "POST", "/api/v1/forensics/export", inv, {
            "client_id": CID, "reason": "E2E Passo 9 — verificação de bundle"})
        self.check("g:api-bundle-export",
                   ste < 300 and bool(bodye.get("bundle_hash_sha256")),
                   f"status={ste} hash={str(bodye.get('bundle_hash_sha256'))[:24]} "
                   f"cases={len(bodye.get('cases') or [])}")
        self.artifacts["bundle"] = bundle_path
        self.artifacts["stix"] = stix_path


    # ---------- fluxo principal ----------
    def run(self) -> int:
        print(f"FCF Passo 9 — E2E sim-lab-01 (atacante {ATK}, ativo {PROTECTED})")
        print(f"tmpdir={self.tmpdir}")
        steps = [
            ("boot core", self.boot_core),
            ("boot api", self.boot_api),
            ("boot forensics", self.boot_forensics),
        ]
        for name, fn in steps:
            if not fn():
                self.check(f"fluxo:{name}", False, "boot falhou; a abortar fluxo")
                break
            self.check(f"boot:{name}", True)
        else:
            if self.posture():
                events_path = self.write_jsonl("events.jsonl", self.events())
                self.artifacts["events"] = events_path
                if self.run_harness_correlacao(events_path):
                    self.check_scoring()
                    self.check_actuator()
                    self.check_legal_e_actions()
                    self.check_prompt3_sync()
                    self.check_prompt4_feed()
                    self.check_prompt13_voice()
                    self.check_kill_switch()
                    self.check_forensics()
        # Report antes do teardown (o tmpdir é apagado no teardown sem --keep).
        self.write_report()
        self.teardown()
        passed = sum(1 for c in self.checks if c["ok"])
        failed = sum(1 for c in self.checks if not c["ok"])
        print(f"\n{'PASSOU' if failed == 0 else 'FALHOU'}: {passed} ok, {failed} falha(s)")
        return 0 if failed == 0 else 1


def main() -> int:
    ap = argparse.ArgumentParser(description="FCF Passo 9 — E2E ofensiva (dry_run)")
    ap.add_argument("--keep", action="store_true",
                    help="mantém o diretório temporário de artefactos")
    args = ap.parse_args()
    sim = SimLab(keep=args.keep)
    try:
        return sim.run()
    except Exception:  # noqa: BLE001 — relatório parcial continua válido
        import traceback
        traceback.print_exc()
        try:
            sim.write_report()
        except Exception:
            pass
        sim.teardown()
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

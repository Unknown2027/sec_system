#!/usr/bin/env python3
"""Prompt 5 — E2E live: Core real + API Go real + agente real (actuators_dry_run=false)
+ forensics HTTP real.

Prova ponta-a-ponta, com binários reais em loopback efémero:

  postura auto_contain (API -> Core) -> POST /actions block_ip (TTL curto)
  -> comando assinado entregue ao agente via heartbeat
  -> regra nft em FCF_CONTAIN (agente dentro de `unshare -rn`: o firewall do
     host nunca é tocado) -> expiração por TTL remove a regra
  -> nova ação -> POST /kill-switch -> ordem rollback_action -> regra removida
  -> capture_forensic_snapshot -> upload HTTP -> evidência selada no store
     (chain.jsonl verificável via `fcf-forensics verify-chain`).

Requisitos: binários compilados (core/agent/forensics em target/debug, API via
`go build`), `unshare` com user namespaces (skip gracioso do trecho nft se
indisponível — o resto continua a provar o caminho gRPC/HTTP/ledger).

Uso:  python3 tests/e2e/prompt5_live_e2e.py [--keep] [--ttl 8]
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
import string
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
CID = "tenant-p5-live"
ATK = "203.0.113.77"          # TEST-NET-3 (RFC 5737 — nunca roteável)
ATK2 = "203.0.113.78"
DECISION_ID = "dec-p5-live-1"
EVENT_ID = "evt-p5-live-1"
AGENT_ID = "agent-p5-live-01"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def jwt_hs256(secret: str, sub: str, role: str, mfa: bool = False) -> str:
    def b64(b: bytes) -> str:
        return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
    now = int(time.time())
    head = b64(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    pay = b64(json.dumps({"sub": sub, "client_id": CID, "role": role, "mfa": mfa,
                          "exp": now + 3600, "iat": now, "iss": "fcf-controlplane"},
                         separators=(",", ":")).encode())
    sig = hmac_mod.new(secret.encode(), f"{head}.{pay}".encode(), hashlib.sha256).digest()
    return f"{head}.{pay}.{b64(sig)}"


def decision_signature(hmac_key_hex: str, decision_id: str, client_id: str, event_id: str) -> str:
    msg = f"decision|{decision_id}|{client_id}|{event_id}".encode()
    return "hmac256:" + hmac_mod.new(bytes.fromhex(hmac_key_hex), msg, hashlib.sha256).hexdigest()


def http(port: int, method: str, path: str, token: str = "", body=None) -> tuple[int, dict]:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}", data=data, method=method,
        headers={"Content-Type": "application/json",
                 **({"Authorization": f"Bearer {token}"} if token else {})})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            raw = r.read().decode()
            return r.status, (json.loads(raw) if raw.strip() else {})
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        try:
            return e.code, json.loads(raw)
        except ValueError:
            return e.code, {"raw": raw}


CORE_YAML_TMPL = """version: "1"
monitoring:
  ueba: {enabled: false, consent_record_ref: null}
  dlp: {enabled: false, consent_record_ref: null}
  network_traffic: {enabled: false, consent_record_ref: null}
behavioral_analysis: {enabled: false, model_version: ""}
threat_scoring: {enabled: false, model_version: ""}
active_response:
  hack_back:
    enabled: false
    require_legal_authorization: true
    scope_allowlist: []
    token_required: true
    human_in_the_loop: true
    revocation_policy: "immediate"
deception: {enabled: false, honeypots: false, canary_tokens: false, tarpit: false}
containment:
  protected_assets: ["dc01.p5live.local"]
audit:
  decision_log_enabled: true
  ledger_reversibility_enabled: true
  log_sink: "$log_sink"
reversibility: {rollback_on_error: true, max_rollback_steps: 5}
"""

AGENT_YAML_TMPL = """agent_id: "$agent_id"
client_id: "$cid"
consent_ref: "null"
core_endpoint: "http://127.0.0.1:$core_port"
poll_interval_secs: 2
watch_paths: []
canary_files: []
tarpit_ports: []
actuators_dry_run: false
isolate_whitelist: []
quarantine_dir: "$quarantine"
spool_dir: "$spool"
ledger_state_path: "$spool/actuator_ledger.json"
forensics_endpoint: "http://127.0.0.1:$forensics_port/ingest"
forensics_provenance: "perimeter"
feature_flags:
  version: "1"
  monitoring:
    ueba: {enabled: false, consent_record_ref: null}
    dlp: {enabled: false, consent_record_ref: null}
    network_traffic: {enabled: false, consent_record_ref: null}
  behavioral_analysis: {enabled: false, model_version: ""}
  threat_scoring: {enabled: false, model_version: ""}
  active_response:
    hack_back:
      enabled: false
      require_legal_authorization: true
      scope_allowlist: []
      token_required: true
      human_in_the_loop: true
      revocation_policy: "immediate"
  deception: {enabled: false, honeypots: false, canary_tokens: false, tarpit: false}
  containment: {protected_assets: []}
  audit: {decision_log_enabled: true, ledger_reversibility_enabled: true, log_sink: "agent/decision_log"}
  reversibility: {rollback_on_error: true, max_rollback_steps: 5}
"""


class LiveP5:
    def __init__(self, keep: bool, ttl: int, inner: bool = False):
        self.inner = inner
        self.keep = keep
        self.ttl = ttl
        self.checks: list[dict] = []
        self.procs: list[subprocess.Popen] = []
        self.tmpdir = tempfile.mkdtemp(prefix="fcf-p5-live-")
        self.hmac_key = secrets.token_hex(32)
        self.jwts = secrets.token_hex(32)
        self.legal_seed = secrets.token_hex(32)
        self.auth_token = secrets.token_hex(32)
        self.forensics_token = secrets.token_hex(16)
        self.core_port = free_port()
        self.api_port = free_port()
        self.forensics_port = free_port()
        self.log_sink = os.path.join(self.tmpdir, "core_audit")
        self.store_dir = os.path.join(self.tmpdir, "forensics_store")
        self.quarantine = os.path.join(self.tmpdir, "quarantine")
        self.spool_dir = os.path.join(self.tmpdir, "spool")
        self.agent_proc = None
        self.agent_log = os.path.join(self.tmpdir, "agent.log")

    # ---------- utilidades ----------
    def check(self, name: str, ok: bool, detail: str = "") -> bool:
        self.checks.append({"check": name, "ok": bool(ok), "detail": str(detail)[:600]})
        print(f"  [{'OK ' if ok else 'FAIL'}] {name}" + (f" — {detail[:180]}" if detail else ""), flush=True)
        return ok

    def read_jsonl(self, path: str) -> list[dict]:
        if not os.path.exists(path):
            return []
        out = []
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    try:
                        out.append(json.loads(line))
                    except ValueError:
                        pass
        return out

    def spawn(self, argv, name, env=None, cwd=None) -> subprocess.Popen:
        log = open(os.path.join(self.tmpdir, f"{name}.log"), "w", encoding="utf-8")
        p = subprocess.Popen(argv, cwd=cwd or ROOT, env={**os.environ, **(env or {})},
                             stdout=log, stderr=subprocess.STDOUT)
        self.procs.append(p)
        return p

    def run_cmd(self, argv, env=None, cwd=None, timeout=300):
        return subprocess.run(argv, cwd=cwd or ROOT, env={**os.environ, **(env or {})},
                              capture_output=True, text=True, timeout=timeout)

    def wait_port(self, port: int, name: str, timeout: float = 30) -> bool:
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
                p.wait(timeout=6)
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass
        if not self.keep:
            shutil.rmtree(self.tmpdir, ignore_errors=True)

    # ---------- boot ----------
    def seed_decision(self) -> None:
        os.makedirs(self.log_sink, exist_ok=True)
        entry = {
            "decision_id": DECISION_ID, "event_id": EVENT_ID, "client_id": CID,
            "approved": True, "reason": "p5 live", "matched_rule_id": "p5-rule",
            "confidence": 0.99, "ttps": [], "attack_stage": "",
            "rationale": "p5 live e2e",
            "decision_signature": decision_signature(self.hmac_key, DECISION_ID, CID, EVENT_ID),
        }
        with open(os.path.join(self.log_sink, "decisions.jsonl"), "w", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")

    def boot_core(self) -> bool:
        binary = os.path.join(ROOT, "core", "target", "debug", "fcf-core")
        if not os.path.exists(binary):
            r = self.run_cmd(["cargo", "build", "-p", "fcf-core"], cwd=os.path.join(ROOT, "core"))
            if r.returncode != 0:
                return self.check("boot:core-build", False, r.stderr[-500:])
        ws = os.path.join(self.tmpdir, "core_ws")
        os.makedirs(os.path.join(ws, "config"), exist_ok=True)
        with open(os.path.join(ws, "config", "feature_flags.yaml"), "w", encoding="utf-8") as fh:
            fh.write(string.Template(CORE_YAML_TMPL).substitute(log_sink=self.log_sink))
        env = {
            "FCF_CORE_BIND_ADDR": f"127.0.0.1:{self.core_port}",
            "FCF_DECISION_HMAC_KEY": self.hmac_key,
            "FCF_AUTH_TOKEN": self.auth_token,
            "RUST_LOG": "info",
        }
        self.spawn([binary], "core", env, cwd=ws)
        return self.wait_port(self.core_port, "core")

    def boot_api(self) -> bool:
        prebuilt = os.environ.get("FCF_P5_API_BIN", "")
        if prebuilt and os.path.exists(prebuilt):
            binary = prebuilt
            return self._spawn_api(binary)
        binary = os.path.join(self.tmpdir, "fcf-api")
        go = shutil.which("go") or os.path.join(os.path.expanduser("~"), ".local", "go", "bin", "go")
        r = self.run_cmd([go, "build", "-o", binary, "./cmd/fcf-api"], cwd=os.path.join(ROOT, "api"))
        if r.returncode != 0:
            return self.check("boot:api-build", False, (r.stdout + r.stderr)[-500:])
        env = {
            "FCF_API_ADDR": f"127.0.0.1:{self.api_port}",
            "CORE_GRPC_ADDR": f"127.0.0.1:{self.core_port}",
            "FCF_JWT_SECRET": self.jwts,
            "FCF_ALLOW_HS256_DEV": "1",
            "FCF_LEGAL_ED25519_SEED": self.legal_seed,
            "FCF_DECISION_HMAC_KEY": self.hmac_key,
            "FCF_AUTH_TOKEN": self.auth_token,
            "FCF_CORE_INSECURE": "1",
            "FCF_FORENSICS_DIR": self.log_sink,
            "FCF_FORENSICS_STORE": self.store_dir,
        }
        return self._spawn_api(binary, env)

    def _spawn_api(self, binary, env=None) -> bool:
        if env is None:
            env = {
                "FCF_API_ADDR": f"127.0.0.1:{self.api_port}",
                "CORE_GRPC_ADDR": f"127.0.0.1:{self.core_port}",
                "FCF_JWT_SECRET": self.jwts,
                "FCF_ALLOW_HS256_DEV": "1",
                "FCF_LEGAL_ED25519_SEED": self.legal_seed,
                "FCF_DECISION_HMAC_KEY": self.hmac_key,
                "FCF_AUTH_TOKEN": self.auth_token,
                "FCF_CORE_INSECURE": "1",
                "FCF_FORENSICS_DIR": self.log_sink,
                "FCF_FORENSICS_STORE": self.store_dir,
            }
        self.spawn([binary], "api", env)
        return self.wait_port(self.api_port, "api")

    def boot_forensics(self) -> bool:
        binary = os.path.join(ROOT, "forensics", "target", "debug", "fcf-forensics")
        if not os.path.exists(binary):
            r = self.run_cmd(["cargo", "build"], cwd=os.path.join(ROOT, "forensics"))
            if r.returncode != 0:
                return self.check("boot:forensics-build", False, r.stderr[-500:])
        env = {
            "FCF_FORENSICS_STORE": self.store_dir,
            "FCF_FORENSICS_ED25519_SEED": secrets.token_hex(32),
            "FCF_FORENSICS_BYOK_KEY": secrets.token_hex(32),
            "FCF_FORENSICS_AUTH_TOKEN": self.forensics_token,
            "FCF_FORENSICS_HTTP_BIND": f"127.0.0.1:{self.forensics_port}",
            "RUST_LOG": "info",
        }
        self.forensics_env = env
        self.forensics_bin = binary
        p = self.spawn([binary, "serve-http", "--store", self.store_dir], "forensics", env)
        time.sleep(1.0)
        return p.poll() is None and self.wait_port(self.forensics_port, "forensics", timeout=10)

    # ---------- agente (netns isolado) ----------
    def boot_agent(self) -> str:
        binary = os.path.join(ROOT, "agent", "target", "debug", "fcf-agent")
        if not os.path.exists(binary):
            r = self.run_cmd(["cargo", "build"], cwd=os.path.join(ROOT, "agent"))
            if r.returncode != 0:
                self.check("boot:agent-build", False, r.stderr[-500:])
                return ""
        cfg_path = os.path.join(self.tmpdir, "agent.yaml")
        with open(cfg_path, "w", encoding="utf-8") as fh:
            fh.write(string.Template(AGENT_YAML_TMPL).substitute(
                agent_id=AGENT_ID, cid=CID, core_port=self.core_port,
                quarantine=self.quarantine, spool=self.spool_dir,
                forensics_port=self.forensics_port))
        env = {
            "FCF_DECISION_HMAC_KEY": self.hmac_key,
            "FCF_AUTH_TOKEN": self.auth_token,
            "FCF_FORENSICS_AUTH_TOKEN": self.forensics_token,
            "RUST_LOG": "info",
        }
        # Modo inner: ja estamos DENTRO do netns unico (loopback partilhado com
        # o Core e nft confinado ao ns). Fora dele, um unshare proprio isolaria
        # tambem o loopback do Core (erro de wiring do 1o run).
        if self.inner:
            p = self.spawn([binary, cfg_path], "agent", env)
            self.agent_proc = p
            time.sleep(3.0)
            if p.poll() is not None:
                tail = ""
                try:
                    tail = open(os.path.join(self.tmpdir, "agent.log"), encoding="utf-8").read()[-800:]
                except OSError:
                    pass
                self.check("boot:agent", False, f"rc={p.poll()} log={tail}")
                return ""
            self.check("boot:agent-netns", True, f"pid={p.pid} (netns unico partilhado)")
            return cfg_path
        # Netns isolado: o nft do agente só existe dentro deste namespace.
        # `unshare -rn` cria user+net ns; loopback precisa de `ip link set lo up`
        # para o gRPC funcionar — feito pelo wrapper sh.
        argv = ["unshare", "-rn", "sh", "-c",
                f"ip link set lo up 2>/dev/null; exec {binary} {cfg_path}"]
        p = self.spawn(argv, "agent", env)
        self.agent_proc = p
        time.sleep(3.0)
        if p.poll() is not None:
            tail = ""
            try:
                tail = open(os.path.join(self.tmpdir, "agent.log"), encoding="utf-8").read()[-800:]
            except OSError:
                pass
            self.check("boot:agent", False, f"rc={p.poll()} log={tail}")
            return ""
        self.check("boot:agent-netns", True, f"pid={p.pid} (unshare -rn)")
        return cfg_path

    def nft_listing(self) -> str:
        if self.inner:
            # Mesmo netns do agente: e aqui que a FCF_CONTAIN verdadeiramente vive.
            r = self.run_cmd(["nft", "-a", "list", "chain", "inet", "fcf", "FCF_CONTAIN"], timeout=60)
            return r.stdout + r.stderr
        r = self.run_cmd(["unshare", "-rn", "sh", "-c",
                          "ip link set lo up; nft -a list chain inet fcf FCF_CONTAIN 2>&1"], timeout=60)
        return r.stdout + r.stderr

    def wait_nft(self, needle: str, present: bool, timeout: float = 30) -> bool:
        t0 = time.time()
        last = ""
        while time.time() - t0 < timeout:
            last = self.nft_listing()
            if (needle in last) == present:
                return True
            time.sleep(1.0)
        print(f"  [debug] nft listing final: {last[:400]}")
        return False

    def proc_state(self, pid: int) -> str:
        try:
            with open(f"/proc/{pid}/status", encoding="utf-8") as fh:
                for line in fh:
                    if line.startswith("State:"):
                        return line.split(":", 1)[1].strip()
        except OSError:
            return "gone"
        return "?"

    def wait_proc_state(self, pid: int, needle: str, timeout: float = 20) -> bool:
        t0 = time.time()
        while time.time() - t0 < timeout:
            if needle in self.proc_state(pid):
                return True
            time.sleep(0.5)
        return False

    def spawn_victim(self) -> subprocess.Popen:
        # Filho do driver (mesmo netns): o agente sinaliza-o com SIGSTOP/CONT.
        p = subprocess.Popen(["sleep", "600"])
        self.procs.append(p)
        return p

    def restart_agent(self, cfg_path: str) -> bool:
        """Reinicia o agente (mesmo netns inner) com o MESMO ledger durável."""
        p = self.agent_proc
        if p is not None and p.poll() is None:
            p.send_signal(signal.SIGTERM)
            try:
                p.wait(timeout=6)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait(timeout=6)
        binary = os.path.join(ROOT, "agent", "target", "debug", "fcf-agent")
        env = {
            "FCF_DECISION_HMAC_KEY": self.hmac_key,
            "FCF_AUTH_TOKEN": self.auth_token,
            "FCF_FORENSICS_AUTH_TOKEN": self.forensics_token,
            "RUST_LOG": "info",
        }
        # Log novo (agent2.log) sem apagar o anterior (auditoria do run 1).
        newp = self.spawn([binary, cfg_path], "agent2", env)
        self.agent_proc = newp
        time.sleep(3.0)
        return newp.poll() is None

    def agent_log_contains(self, name: str, needle: str, timeout: float = 25) -> bool:
        path = os.path.join(self.tmpdir, f"{name}.log")
        t0 = time.time()
        while time.time() - t0 < timeout:
            try:
                with open(path, encoding="utf-8", errors="replace") as fh:
                    if needle in fh.read():
                        return True
            except OSError:
                pass
            time.sleep(1.0)
        return False

    # ---------- fluxo ----------
    def run(self) -> int:
        print(f"== Prompt 5 live E2E (tmp={self.tmpdir} ttl={self.ttl}s) ==")
        self.seed_decision()
        ok = self.boot_core() and self.boot_api() and self.boot_forensics()
        if not ok:
            print("boot falhou; a abortar")
            return 1
        admin = jwt_hs256(self.jwts, "admin1", "admin", mfa=True)
        responder = jwt_hs256(self.jwts, "resp1", "incident_responder", mfa=True)
        # 1) postura auto_contain (API sincroniza para o Core via SyncTenantPolicy)
        st, body = http(self.api_port, "PUT", "/api/v1/posture", admin,
                        {"client_id": CID, "automation_level": "auto_contain"})
        self.check("posture:auto_contain", st < 300 and body.get("automation_level") == "auto_contain",
                   f"status={st} {body}")
        time.sleep(1.0)  # syncPolicyToCore é síncrono no handler; respiro p/ persistência
        # 2) agente real (dry_run=false) em netns
        self.boot_agent()
        time.sleep(2.0)
        # 3) ação real com TTL curto
        st, body = http(self.api_port, "POST", "/api/v1/actions", responder, {
            "client_id": CID, "decision_id": DECISION_ID, "action_type": "block_ip",
            "target": ATK, "ttl_seconds": self.ttl})
        action1 = str(body.get("action_id") or "")
        self.check("action:queued_for_agent", st < 300 and body.get("status") == "queued_for_agent"
                   and body.get("dry_run") is False and int(body.get("ttl_seconds") or 0) == self.ttl,
                   f"status={st} body={body}")
        # 4) efeito no SO (dentro do netns do agente)
        if action1:
            present = self.wait_nft(ATK, True, timeout=30)
            self.check("os:nft-block-ip", present, f"alvo={ATK} presente na FCF_CONTAIN")
        # 5) expiração por TTL remove a regra (timer do agente)
        if action1:
            gone = self.wait_nft(ATK, False, timeout=self.ttl + 35)
            self.check("ttl:rollback-automatico", gone, f"regra removida após TTL {self.ttl}s")
        # 6) nova ação + kill-switch
        st, body = http(self.api_port, "POST", "/api/v1/actions", responder, {
            "client_id": CID, "decision_id": DECISION_ID, "action_type": "block_ip",
            "target": ATK2, "ttl_seconds": 600})
        action2 = str(body.get("action_id") or "")
        self.check("action2:queued_for_agent", st < 300 and body.get("status") == "queued_for_agent",
                   f"status={st} body={body}")
        if action2:
            self.check("os:nft-block-ip-2", self.wait_nft(ATK2, True, timeout=30), f"alvo={ATK2}")
            st, body = http(self.api_port, "POST", "/api/v1/kill-switch", admin, {
                "client_id": CID, "action_id": action2, "reason": "p5 live e2e"})
            self.check("killswitch:core", st < 300 and body.get("status") == "rollback_recorded",
                       f"status={st} body={body}")
            gone2 = self.wait_nft(ATK2, False, timeout=35)
            self.check("killswitch:os-rollback", gone2, "ordem rollback_action removeu a regra")
        # 6b) aliases granulares (fecho P5): block_port + isolate lo
        st, body = http(self.api_port, "POST", "/api/v1/actions", responder, {
            "client_id": CID, "decision_id": DECISION_ID, "action_type": "block_port",
            "target": "18080", "params": {"proto": "tcp"}, "ttl_seconds": 600})
        port_action = str(body.get("action_id") or "")
        self.check("action:block_port-queued", st < 300 and body.get("status") == "queued_for_agent",
                   f"status={st} body={body}")
        if port_action:
            self.check("os:nft-block-port", self.wait_nft("dport 18080", True, timeout=30),
                       "dport 18080 na FCF_CONTAIN")
        st, body = http(self.api_port, "POST", "/api/v1/actions", responder, {
            "client_id": CID, "decision_id": DECISION_ID, "action_type": "isolate_interface",
            "target": "lo", "ttl_seconds": 600})
        iso_action = str(body.get("action_id") or "")
        self.check("action:isolate-queued", st < 300 and body.get("status") == "queued_for_agent",
                   f"status={st} body={body}")
        if iso_action:
            # nft lista iif "lo" ... drop com comentário fcf-isolate.
            self.check("os:nft-isolate-lo", self.wait_nft("fcf-isolate", True, timeout=30),
                       "regra fcf-isolate na FCF_CONTAIN")
        # 6c) suspend/resume de processo real (filho sleep do driver)
        victim = self.spawn_victim()
        self.check("proc:victim-running", self.wait_proc_state(victim.pid, "S (sleeping)", timeout=10),
                   f"pid={victim.pid} state={self.proc_state(victim.pid)}")
        st, body = http(self.api_port, "POST", "/api/v1/actions", responder, {
            "client_id": CID, "decision_id": DECISION_ID, "action_type": "suspend_process",
            "target": str(victim.pid), "params": {"pid": str(victim.pid)}, "ttl_seconds": 600})
        susp_action = str(body.get("action_id") or "")
        self.check("action:suspend-queued", st < 300 and body.get("status") == "queued_for_agent",
                   f"status={st} body={body}")
        if susp_action:
            self.check("os:proc-suspended", self.wait_proc_state(victim.pid, "T (stopped)", timeout=25),
                       f"state={self.proc_state(victim.pid)}")
        # 6d) restart do agente: ledger durável restaura; re-entrega do Core
        #     (restart do Core re-lê commands.jsonl sem delivered) é suprimida.
        cfg_path = os.path.join(self.tmpdir, "agent.yaml")
        ledger_file = os.path.join(self.spool_dir, "actuator_ledger.json")
        ledger_ok = os.path.exists(ledger_file)
        self.check("ledger:persisted", ledger_ok,
                   f"{ledger_file} existe={ledger_ok}")
        if ledger_ok:
            try:
                with open(ledger_file, encoding="utf-8") as fh:
                    led = json.load(fh)
                ids = led.get("executed_ids") or []
                self.check("ledger:executed-ids", bool(susp_action) and susp_action in ids,
                           f"suspend id no executed_ids={ids}")
            except Exception as exc:  # noqa: BLE001
                self.check("ledger:executed-ids", False, f"ledger ilegível: {exc}")
        restarted = self.restart_agent(cfg_path)
        self.check("agent:restarted", restarted, "agente reiniciado com ledger durável")
        if restarted:
            # Com entrega DURÁVEL no Core, o agente2 não recebe duplicados
            # (delivered persistido) — a prova é que o SO fica intocado:
            # processo continua T e regras continuam presentes. A 2.ª camada
            # (dedup do agente) é provada em agent/tests (restart + replay).
            self.check("os:proc-still-suspended", "T (stopped)" in self.proc_state(victim.pid),
                       f"state={self.proc_state(victim.pid)} (sem re-execução)")
            self.check("os:still-isolated-after-restart", "fcf-isolate" in self.nft_listing(),
                       "isolamento persiste sem duplicação de regras")
        # 6e) kill-switch pós-restart: resume a vítima + remove isolamento
        if susp_action:
            st, body = http(self.api_port, "POST", "/api/v1/kill-switch", admin, {
                "client_id": CID, "action_id": susp_action, "reason": "p5 live pos-restart"})
            self.check("killswitch2:core", st < 300 and body.get("status") == "rollback_recorded",
                       f"status={st} body={body}")
            self.check("os:proc-resumed",
                       self.wait_proc_state(victim.pid, "S (sleeping)", timeout=30),
                       f"state={self.proc_state(victim.pid)}")
        if iso_action:
            # Rollback no Core é por ação: kill-switch próprio do isolamento.
            http(self.api_port, "POST", "/api/v1/kill-switch", admin, {
                "client_id": CID, "action_id": iso_action, "reason": "p5 live deisolate"})
            gone_iso = self.wait_nft("fcf-isolate", False, timeout=35)
            self.check("os:deisolated", gone_iso, "regra fcf-isolate removida pelo kill-switch")
        # 7) captura forense -> upload HTTP -> store selado
        st, body = http(self.api_port, "POST", "/api/v1/actions", responder, {
            "client_id": CID, "decision_id": DECISION_ID, "action_type": "capture_forensic_snapshot",
            "target": "WS-P5-LIVE", "ttl_seconds": 600,
            "params": {"src_ip": "198.51.100.23", "src_port": "51234",
                       "timestamp_utc_ms": str(int(time.time() * 1000))}})
        self.check("forensic:queued", st < 300 and body.get("status") == "queued_for_agent",
                   f"status={st} body={body}")
        sealed = False
        t0 = time.time()
        while time.time() - t0 < 90:
            items = self.read_jsonl(os.path.join(self.store_dir, "items.jsonl"))
            if items:
                sealed = True
                break
            time.sleep(1.0)
        self.check("forensic:sealed-store", sealed,
                   "items.jsonl com ≥1 registo" if sealed else "nada selado em 90s (ver agent.log/forensics.log)")
        if sealed:
            r = self.run_cmd([self.forensics_bin, "verify-chain", "--store", self.store_dir,
                              "--client", CID], env=self.forensics_env)
            self.check("forensic:chain-valid", r.returncode == 0 and "true" in (r.stdout + r.stderr),
                       (r.stdout + r.stderr).strip().splitlines()[-1][:200] if (r.stdout + r.stderr).strip() else "")
        # 8) auditoria do Core
        acts = self.read_jsonl(os.path.join(self.log_sink, "actions.jsonl"))
        kinds = {(a.get("action_type"), a.get("status")) for a in acts}
        self.check("core:audit-actions", len(acts) >= 3, f"actions={len(acts)} kinds={sorted(str(k) for k in kinds)[:3]}")
        passed = sum(1 for c in self.checks if c["ok"])
        failed = len(self.checks) - passed
        print(f"\n== {passed} passed, {failed} failed ==")
        return 0 if failed == 0 else 1


def prebuild_all(out_tmp: str) -> str:
    """Compila binarios FORA do netns (la dentro nao ha rede)."""
    for manifest, cwd in [("core/Cargo.toml", "core"), ("agent/Cargo.toml", "agent"),
                          ("forensics/Cargo.toml", "forensics")]:
        r = subprocess.run(["cargo", "build", "--manifest-path", os.path.join(ROOT, manifest)],
                           cwd=os.path.join(ROOT, cwd), capture_output=True, text=True, timeout=600)
        if r.returncode != 0:
            print(r.stdout[-800:] + r.stderr[-2000:])
            raise RuntimeError(f"cargo build {manifest} falhou")
    api_bin = os.path.join(out_tmp, "fcf-api")
    go = shutil.which("go") or os.path.join(os.path.expanduser("~"), ".local", "go", "bin", "go")
    r = subprocess.run([go, "build", "-o", api_bin, "./cmd/fcf-api"],
                       cwd=os.path.join(ROOT, "api"), capture_output=True, text=True, timeout=600)
    if r.returncode != 0:
        print(r.stdout[-800:] + r.stderr[-2000:])
        raise RuntimeError("go build ./cmd/fcf-api falhou")
    return api_bin


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", action="store_true")
    ap.add_argument("--ttl", type=int, default=8)
    ap.add_argument("--inner", action="store_true", help="driver interno (corre DENTRO do netns unico)")
    args = ap.parse_args()
    if args.inner:
        e2e = LiveP5(keep=args.keep, ttl=args.ttl, inner=True)
        try:
            return e2e.run()
        finally:
            e2e.teardown()
            if e2e.keep:
                print(f"Artefactos mantidos em: {e2e.tmpdir}")
    # Exterior: pre-compila e lanca o driver interno dentro de um unico netns
    # descartavel (`unshare -rn`): loopback partilhado Core<->agente, nft
    # confinado ao ns, firewall do host intocado.
    tmp = tempfile.mkdtemp(prefix="fcf-p5-live-outer-")
    try:
        api_bin = prebuild_all(tmp)
    except Exception as e:
        print(f"pre-build falhou: {e}")
        return 2
    inner_cmd = f"ip link set lo up 2>/dev/null; exec {sys.executable} {os.path.abspath(__file__)} --inner --ttl {args.ttl}" + (" --keep" if args.keep else "")
    env = {**os.environ, "FCF_P5_API_BIN": api_bin}
    print(f"== a lancar driver interno em netns unico (api_bin={api_bin}) ==", flush=True)
    try:
        r = subprocess.run(["unshare", "-rn", "sh", "-c", inner_cmd], env=env, timeout=600)
        return r.returncode
    finally:
        if not args.keep:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())

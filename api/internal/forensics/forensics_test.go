package forensics

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// chainLine constrói um registo de chain.jsonl exatamente como o Rust:
// canonical + entry_hash=SHA256(prev||"|"||canonical) + Ed25519(hex(entry_hash)).
func chainLine(t *testing.T, priv ed25519.PrivateKey, seq int64, client, prev, sha256h string) string {
	t.Helper()
	pub := hex.EncodeToString(priv.Public().(ed25519.PublicKey))
	canon := fmt.Sprintf("seq=%d|evidence=evidence:%s|client=%s|decision=d1|incident=inc1|forensic=forensic:x|sha256=%s|sha512=%s|prev=%s|ts=%d|src=ntp",
		seq, client, client, sha256h, strings.Repeat("5", 128), prev, 1789545600000+seq)
	h := sha256.Sum256([]byte(prev + "|" + canon))
	entry := hex.EncodeToString(h[:])
	sig := hex.EncodeToString(ed25519.Sign(priv, []byte(entry)))
	rec := map[string]any{
		"seq": seq, "evidence_id": "evidence:" + client, "client_id": client,
		"decision_id": "d1", "incident_id": "inc1", "forensic_ref": "forensic:x",
		"sha256_hex": sha256h, "sha512_hex": strings.Repeat("5", 128),
		"prev_hash": prev, "entry_hash": entry, "signature_hex": sig,
		"signer_public_key_hex": pub, "ingested_at_utc_ms": 1789545600000 + seq, "time_source": "ntp",
	}
	raw, _ := json.Marshal(rec)
	return string(raw)
}

func rustStore(t *testing.T, tamper bool) string {
	t.Helper()
	dir := t.TempDir()
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 7)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	shaA := strings.Repeat("a", 64)
	l0 := chainLine(t, priv, 0, "tenant-a", genesisPrev, shaA)
	l1 := chainLine(t, priv, 1, "tenant-a", mustEntry(t, l0), strings.Repeat("b", 64))
	if tamper {
		l1 = strings.Replace(l1, strings.Repeat("b", 64), strings.Repeat("c", 64), 1)
	}
	os.WriteFile(filepath.Join(dir, "chain.jsonl"), []byte(l0+"\n"+l1+"\n"), 0o600)
	item := `{"evidence_id":"evidence:a1","client_id":"tenant-a","decision_id":"d1","incident_id":"inc1","forensic_ref":"forensic:x","kind":"log","provenance":"deception","sha256_hex":"` + shaA + `","sha512_hex":"` + strings.Repeat("9", 128) + `","simulation":false,"ingested_at_utc_ms":1789545600000}`
	os.WriteFile(filepath.Join(dir, "items.jsonl"), []byte(item+"\n"), 0o600)
	kase := `{"forensic_ref":"forensic:x","client_id":"tenant-a","decision_id":"d1","incident_id":"inc1","target":"WS-1","golden_trio":{"src_ip":"100.64.12.34","src_port":"54321","timestamp_utc_ms":"1789545600000"},"evidence_hash_sha256":"","simulation":false,"evidence_ids":["evidence:a1"],"opened_at_utc_ms":1789545600000,"closed_at_utc_ms":0}`
	os.WriteFile(filepath.Join(dir, "cases.jsonl"), []byte(kase+"\n"), 0o600)
	return dir
}

func mustEntry(t *testing.T, line string) string {
	t.Helper()
	var rec struct {
		EntryHash string `json:"entry_hash"`
	}
	if err := json.Unmarshal([]byte(line), &rec); err != nil {
		t.Fatal(err)
	}
	return rec.EntryHash
}

func TestRustStoreCasesAndChainVerify(t *testing.T) {
	dir := rustStore(t, false)
	src := Source{StoreDir: dir}

	cases, err := ListCases(src, "tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	if len(cases) != 1 || cases[0].SrcIP != "100.64.12.34" || cases[0].EvidenceHashSHA256 != strings.Repeat("a", 64) ||
		cases[0].Provenance != "deception" || len(cases[0].EvidenceIDs) != 1 {
		t.Fatalf("mapeamento Rust: %+v", cases)
	}
	other, _ := ListCases(src, "tenant-b")
	if len(other) != 0 {
		t.Fatalf("isolamento por tenant quebrado: %+v", other)
	}

	res, err := VerifyChainOfCustody(src, "tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	if !res.Valid || res.Checked != 2 || res.Source != "fcf-forensics" || res.TamperedSeq != nil {
		t.Fatalf("cadeia Rust íntegra esperada: %+v", res)
	}
}

func TestRustStoreTamperAccusedAtExactSeq(t *testing.T) {
	dir := rustStore(t, true)
	res, err := VerifyChainOfCustody(Source{StoreDir: dir}, "tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	if res.Valid || res.TamperedSeq == nil || *res.TamperedSeq != 1 || !strings.Contains(res.Detail, "seq 1") {
		t.Fatalf("adulteração no seq 1 esperada: %+v", res)
	}
}

func TestCoreFallbackAndRustPrecedence(t *testing.T) {
	core := t.TempDir()
	os.WriteFile(filepath.Join(core, "forensic_requests.jsonl"),
		[]byte(`{"forensic_ref":"forensic:core","decision_id":"d0","client_id":"tenant-a","target":"WS-2","src_ip":"1.2.3.4","src_port":"9","timestamp_utc_ms":"1","evidence_hash_sha256":"abc"}`+"\n"), 0o600)

	cases, err := ListCases(Source{CoreDir: core}, "tenant-a")
	if err != nil || len(cases) != 1 || cases[0].ForensicRef != "forensic:core" {
		t.Fatalf("fallback Core: %+v err=%v", cases, err)
	}
	res, _ := VerifyChainOfCustody(Source{CoreDir: core}, "tenant-a")
	if !res.Valid || res.Checked != 1 || res.Source != "core" {
		t.Fatalf("cadeia Core: %+v", res)
	}

	// Com store Rust presente, tem precedência sobre o Core.
	rust := rustStore(t, false)
	cases, _ = ListCases(Source{StoreDir: rust, CoreDir: core}, "tenant-a")
	if len(cases) != 1 || cases[0].ForensicRef != "forensic:x" {
		t.Fatalf("precedência Rust>Core: %+v", cases)
	}
}

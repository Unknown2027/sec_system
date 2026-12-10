// Package forensics: integração com /forensics (Passo 8 — serviço Rust
// `fcf-forensics`) e, por fallback, com os JSONL que o Core já persiste no
// audit sink (forensic_requests.jsonl / actions.jsonl).
//
// Prioridade de leitura (DTOs públicos inalterados — apenas campos novos
// opcionais são adicionados):
//
//  1. Store Rust (FCF_FORENSICS_STORE): `cases.jsonl` + `items.jsonl` são
//     mapeados para o DTO `Case` (golden_trio achatado; hash SHA-256 do
//     item selado mais recente do caso quando o campo do Core está vazio).
//     `VerifyChainOfCustody` verifica `chain.jsonl` byte-a-byte como o
//     Rust: prev_hash encadeado desde o génesis `fcf-forensics:genesis:v1`,
//     entry_hash = SHA256(prev_hash || "|" || canonical) e assinatura
//     Ed25519 sobre os bytes hex do entry_hash. Qualquer divergência é
//     acusada com o `seq` exato.
//  2. JSONL do Core (FCF_FORENSICS_DIR): comportamento histórico intacto
//     (cadeia recomputada sobre as linhas do tenant).
//
// Nenhum dado sai do tenant pedido: todos os filtros são por client_id.
package forensics

import (
	"bufio"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Case é um pedido forense publicado pelo Core — ou, quando lido do store
// Rust do Passo 8, o caso selado mapeado para este mesmo DTO. Os campos
// IncidentID/EvidenceIDs/Provenance/Simulation/Kind/Sha512 só são
// preenchidos a partir do store Rust (`omitempty`: o JSON do Core não os
// emite e o contrato histórico não muda).
type Case struct {
	ForensicRef        string `json:"forensic_ref"`
	DecisionID         string `json:"decision_id"`
	ClientID           string `json:"client_id"`
	Target             string `json:"target"`
	SrcIP              string `json:"src_ip"`
	SrcPort            string `json:"src_port"`
	TimestampUTCms     string `json:"timestamp_utc_ms"`
	EvidenceHashSHA256 string `json:"evidence_hash_sha256"`

	// Campos do store Rust (opcionais; ausentes no fallback do Core).
	IncidentID  string   `json:"incident_id,omitempty"`
	EvidenceIDs []string `json:"evidence_ids,omitempty"`
	Provenance  string   `json:"provenance,omitempty"`
	Simulation  bool     `json:"simulation,omitempty"`
	Kind        string   `json:"kind,omitempty"`
	SHA512Hex   string   `json:"evidence_hash_sha512,omitempty"`
}

// Source resolve a origem dos dados forenses: o store Rust
// (`FCF_FORENSICS_STORE`) tem precedência sobre o audit sink do Core
// (`FCF_FORENSICS_DIR`). Um diretório só conta como store Rust quando
// contém `chain.jsonl` ou `cases.jsonl` (ficheiros que o Core nunca
// escreve) — assim um FCF_FORENSICS_DIR apontado ao store Rust também
// funciona sem configuração extra.
type Source struct {
	StoreDir string // FCF_FORENSICS_STORE (fcf-forensics Rust)
	CoreDir  string // FCF_FORENSICS_DIR (JSONL do Core)
}

// RustDir devolve o diretório do store Rust quando este existe, ou "".
func (s Source) RustDir() string {
	for _, dir := range []string{s.StoreDir, s.CoreDir} {
		if dir == "" {
			continue
		}
		for _, name := range []string{"chain.jsonl", "cases.jsonl"} {
			if st, err := os.Stat(filepath.Join(dir, name)); err == nil && !st.IsDir() {
				return dir
			}
		}
	}
	return ""
}

// CoreDirOr devolve o diretório do Core a usar no fallback.
func (s Source) CoreDirOr() string { return s.CoreDir }

// readJSONLines lê um JSONL opcional (ausente => lista vazia, sem erro).
// Linha malformada (JSON inválido) é erro — nunca ignorada em silêncio
// quando o chamador precisa de atestar integridade.
func readJSONLines(path string, handle func(json.RawMessage) error) error {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if err := handle(json.RawMessage(line)); err != nil {
			return fmt.Errorf("%s:%d: %w", filepath.Base(path), n, err)
		}
	}
	return sc.Err()
}

// --- Store Rust (Passo 8) ---------------------------------------------------

// rustCase espelha `ForensicCase` (forensics/src/model.rs).
type rustCase struct {
	ForensicRef        string   `json:"forensic_ref"`
	ClientID           string   `json:"client_id"`
	DecisionID         string   `json:"decision_id"`
	IncidentID         string   `json:"incident_id"`
	Target             string   `json:"target"`
	EvidenceHashSHA256 string   `json:"evidence_hash_sha256"`
	Simulation         bool     `json:"simulation"`
	EvidenceIDs        []string `json:"evidence_ids"`
	GoldenTrio         struct {
		SrcIP          string `json:"src_ip"`
		SrcPort        string `json:"src_port"`
		TimestampUTCms string `json:"timestamp_utc_ms"`
	} `json:"golden_trio"`
}

// rustItem espelha `EvidenceItem` (forensics/src/model.rs).
type rustItem struct {
	EvidenceID      string `json:"evidence_id"`
	ClientID        string `json:"client_id"`
	Kind            string `json:"kind"`
	Provenance      string `json:"provenance"`
	SHA256Hex       string `json:"sha256_hex"`
	SHA512Hex       string `json:"sha512_hex"`
	Simulation      bool   `json:"simulation"`
	IngestedAtUTCms int64  `json:"ingested_at_utc_ms"`
}

// rustChainRecord espelha `ChainRecord` (forensics/src/chain.rs).
type rustChainRecord struct {
	Seq                int64  `json:"seq"`
	EvidenceID         string `json:"evidence_id"`
	ClientID           string `json:"client_id"`
	DecisionID         string `json:"decision_id"`
	IncidentID         string `json:"incident_id"`
	ForensicRef        string `json:"forensic_ref"`
	SHA256Hex          string `json:"sha256_hex"`
	SHA512Hex          string `json:"sha512_hex"`
	PrevHash           string `json:"prev_hash"`
	EntryHash          string `json:"entry_hash"`
	SignatureHex       string `json:"signature_hex"`
	SignerPublicKeyHex string `json:"signer_public_key_hex"`
	IngestedAtUTCms    int64  `json:"ingested_at_utc_ms"`
	TimeSource         string `json:"time_source"`
}

// canonical reproduz byte-a-byte ChainRecord::canonical() do Rust.
func (r rustChainRecord) canonical() string {
	return fmt.Sprintf("seq=%d|evidence=%s|client=%s|decision=%s|incident=%s|forensic=%s|sha256=%s|sha512=%s|prev=%s|ts=%d|src=%s",
		r.Seq, r.EvidenceID, r.ClientID, r.DecisionID, r.IncidentID, r.ForensicRef,
		r.SHA256Hex, r.SHA512Hex, r.PrevHash, r.IngestedAtUTCms, r.TimeSource)
}

// recomputeHash reproduz ChainRecord::recompute_hash(): SHA256(prev || "|" || canonical).
func (r rustChainRecord) recomputeHash() string {
	h := sha256.Sum256([]byte(r.PrevHash + "|" + r.canonical()))
	return hex.EncodeToString(h[:])
}

// genesisPrev é `GENESIS_PREV` do Rust (prev_hash do registo seq=0).
const genesisPrev = "fcf-forensics:genesis:v1"

// listRustCases lê `cases.jsonl` + `items.jsonl` do store Rust e mapeia
// para o DTO público. A ingestão Rust acrescenta uma linha de caso por
// item selado, pelo que linhas com o mesmo forensic_ref são FUNDIDAS:
// evidence_ids unidos sem duplicados (ordem de aparecimento) e
// hash/tipo/proveniência do item selado mais recente do conjunto
// (por ingested_at_utc_ms; último em caso de empate).
func listRustCases(dir, clientID string) ([]Case, error) {
	itemsByEvidence := map[string]rustItem{}
	err := readJSONLines(filepath.Join(dir, "items.jsonl"), func(raw json.RawMessage) error {
		var it rustItem
		if err := json.Unmarshal(raw, &it); err != nil {
			return err
		}
		if it.ClientID == clientID {
			itemsByEvidence[it.EvidenceID] = it
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("forensics: ler items.jsonl (store Rust): %w", err)
	}

	merged := map[string]*Case{}
	var order []string
	err = readJSONLines(filepath.Join(dir, "cases.jsonl"), func(raw json.RawMessage) error {
		var rc rustCase
		if err := json.Unmarshal(raw, &rc); err != nil {
			return err
		}
		if rc.ClientID != clientID {
			return nil
		}
		c, ok := merged[rc.ForensicRef]
		if !ok {
			c = &Case{
				ForensicRef: rc.ForensicRef, DecisionID: rc.DecisionID, ClientID: rc.ClientID,
				Target: rc.Target, SrcIP: rc.GoldenTrio.SrcIP, SrcPort: rc.GoldenTrio.SrcPort,
				TimestampUTCms: rc.GoldenTrio.TimestampUTCms, EvidenceHashSHA256: rc.EvidenceHashSHA256,
				IncidentID: rc.IncidentID, Simulation: rc.Simulation,
			}
			merged[rc.ForensicRef] = c
			order = append(order, rc.ForensicRef)
		}
		seen := map[string]bool{}
		for _, id := range c.EvidenceIDs {
			seen[id] = true
		}
		for _, id := range rc.EvidenceIDs {
			if !seen[id] {
				c.EvidenceIDs = append(c.EvidenceIDs, id)
				seen[id] = true
			}
		}
		if rc.EvidenceHashSHA256 != "" && c.EvidenceHashSHA256 == "" {
			c.EvidenceHashSHA256 = rc.EvidenceHashSHA256
		}
		if rc.Simulation {
			c.Simulation = true
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("forensics: ler cases.jsonl (store Rust): %w", err)
	}

	out := make([]Case, 0, len(order))
	for _, ref := range order {
		c := merged[ref]
		var latest *rustItem
		for _, eid := range c.EvidenceIDs {
			if it, ok := itemsByEvidence[eid]; ok {
				if latest == nil || it.IngestedAtUTCms >= latest.IngestedAtUTCms {
					cp := it
					latest = &cp
				}
			}
		}
		if latest != nil {
			if c.EvidenceHashSHA256 == "" {
				c.EvidenceHashSHA256 = latest.SHA256Hex
			}
			c.SHA512Hex = latest.SHA512Hex
			c.Kind = latest.Kind
			c.Provenance = latest.Provenance
			if latest.Simulation {
				c.Simulation = true
			}
		}
		out = append(out, *c)
	}
	return out, nil
}

// ListCases lista os casos forenses de UM tenant (filtro estrito por
// client_id). Prefere o store Rust (`FCF_FORENSICS_STORE`); sem ele, usa o
// JSONL do Core (`FCF_FORENSICS_DIR`) — comportamento histórico intacto.
func ListCases(src Source, clientID string) ([]Case, error) {
	if dir := src.RustDir(); dir != "" {
		return listRustCases(dir, clientID)
	}
	out := []Case{}
	err := readJSONLines(filepath.Join(src.CoreDirOr(), "forensic_requests.jsonl"), func(raw json.RawMessage) error {
		var c Case
		if err := json.Unmarshal(raw, &c); err != nil {
			return err
		}
		if c.ClientID == clientID {
			out = append(out, c)
		}
		return nil
	})
	return out, err
}

// VerifyResult é o resultado da verificação da cadeia de custódia.
type VerifyResult struct {
	ClientID string `json:"client_id"`
	Checked  int    `json:"checked"`
	Valid    bool   `json:"valid"`
	Detail   string `json:"detail"`
	// Source: "fcf-forensics" (store Rust) ou "core" (JSONL do Core).
	Source string `json:"source,omitempty"`
	// HeadHash: entry_hash da cabeça verificada (store Rust).
	HeadHash string `json:"head_hash,omitempty"`
	// TamperedSeq: seq exato da primeira adulteração (store Rust).
	TamperedSeq *int64 `json:"tampered_seq,omitempty"`
}

// verifyRustChain verifica `chain.jsonl` do store Rust exatamente como
// `chain::verify_chain` (Rust): encadeamento prev_hash desde o génesis,
// recomputação do entry_hash e assinatura Ed25519 sobre os bytes do
// entry_hash hex. A primeira divergência é acusada com o seq exato.
func verifyRustChain(dir, clientID string) (VerifyResult, error) {
	res := VerifyResult{ClientID: clientID, Valid: true, Source: "fcf-forensics"}
	prev := genesisPrev
	tamper := func(seq int64, format string, args ...any) {
		res.Valid = false
		s := seq
		res.TamperedSeq = &s
		res.Detail = fmt.Sprintf("adulteração no seq %d: %s", seq, fmt.Sprintf(format, args...))
		res.HeadHash = prev
	}
	err := readJSONLines(filepath.Join(dir, "chain.jsonl"), func(raw json.RawMessage) error {
		var rec rustChainRecord
		if err := json.Unmarshal(raw, &rec); err != nil {
			return err
		}
		if rec.ClientID != clientID {
			return nil
		}
		if !res.Valid {
			return nil // como o Rust: checked para na divergência
		}
		res.Checked++
		switch {
		case rec.PrevHash != prev:
			tamper(rec.Seq, "prev_hash diverge do head anterior (%s)", prev)
		case rec.recomputeHash() != rec.EntryHash:
			tamper(rec.Seq, "entry_hash não corresponde ao conteúdo recomputado")
		default:
			pub, err1 := hex.DecodeString(rec.SignerPublicKeyHex)
			sig, err2 := hex.DecodeString(rec.SignatureHex)
			if err1 != nil || len(pub) != ed25519.PublicKeySize || err2 != nil || len(sig) != ed25519.SignatureSize ||
				!ed25519.Verify(ed25519.PublicKey(pub), []byte(rec.EntryHash), sig) {
				tamper(rec.Seq, "assinatura Ed25519 inválida")
				return nil
			}
			prev = rec.EntryHash
			res.HeadHash = prev
		}
		return nil
	})
	if err != nil {
		return res, fmt.Errorf("forensics: ler chain.jsonl (store Rust): %w", err)
	}
	if res.Valid {
		if res.Checked == 0 {
			res.Detail = "sem registos forenses para o tenant"
			res.HeadHash = prev
		} else {
			res.Detail = fmt.Sprintf("cadeia íntegra sobre %d registo(s) (store Rust fcf-forensics, head=%s)", res.Checked, prev)
		}
	}
	return res, nil
}

// VerifyChainOfCustody recompõe a cadeia do tenant. Com store Rust,
// verifica `chain.jsonl` (hash encadeado + Ed25519, seq exato em caso de
// adulteração); sem ele, recomputa hash_i = SHA256(hash_{i-1} || "|" ||
// linha_i) sobre forensic_requests.jsonl + actions.jsonl do Core.
// Sem registos => cadeia vacuamente válida (checked=0).
func VerifyChainOfCustody(src Source, clientID string) (VerifyResult, error) {
	if dir := src.RustDir(); dir != "" {
		return verifyRustChain(dir, clientID)
	}
	res := VerifyResult{ClientID: clientID, Valid: true, Source: "core"}
	prev := ""
	for _, file := range []string{"forensic_requests.jsonl", "actions.jsonl"} {
		err := readJSONLines(filepath.Join(src.CoreDirOr(), file), func(raw json.RawMessage) error {
			var probe struct {
				ClientID string `json:"client_id"`
			}
			if err := json.Unmarshal(raw, &probe); err != nil {
				return err
			}
			if probe.ClientID != clientID {
				return nil
			}
			h := sha256.Sum256([]byte(prev + "|" + string(raw)))
			prev = hex.EncodeToString(h[:])
			res.Checked++
			return nil
		})
		if err != nil {
			return res, fmt.Errorf("forensics: ler %s: %w", file, err)
		}
	}
	if res.Checked > 0 {
		res.Detail = fmt.Sprintf("cadeia recomputada sobre %d registos do tenant %s (head=%s)", res.Checked, clientID, prev)
	} else {
		res.Detail = "sem registos forenses para o tenant"
	}
	return res, nil
}

// EvidenceBundle é o pacote exportável (metadados + casos do tenant).
type EvidenceBundle struct {
	ClientID   string       `json:"client_id"`
	Cases      []Case       `json:"cases"`
	Chain      VerifyResult `json:"chain_of_custody"`
	BundleHash string       `json:"bundle_hash_sha256"`
}

// BuildBundle monta o bundle e sela com SHA-256 sobre o seu conteúdo.
func BuildBundle(src Source, clientID string) (EvidenceBundle, error) {
	cases, err := ListCases(src, clientID)
	if err != nil {
		return EvidenceBundle{}, err
	}
	chain, err := VerifyChainOfCustody(src, clientID)
	if err != nil {
		return EvidenceBundle{}, err
	}
	b := EvidenceBundle{ClientID: clientID, Cases: cases, Chain: chain}
	raw, _ := json.Marshal(struct {
		ClientID string       `json:"client_id"`
		Cases    []Case       `json:"cases"`
		Chain    VerifyResult `json:"chain"`
	}{b.ClientID, b.Cases, b.Chain})
	sum := sha256.Sum256(raw)
	b.BundleHash = hex.EncodeToString(sum[:])
	return b, nil
}

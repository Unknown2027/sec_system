package main

import "testing"

func validEvent() Event {
	return Event{
		EventID:    "evt-001",
		ClientID:   "client-01",
		Kind:       "anomaly",
		Source:     "agent-01",
		Severity:   2,
		Attributes: map[string]string{"host": "ws-01"},
		Payload:    `{"foo":"bar"}`,
	}
}

func TestValidateAcceptsValidPayload(t *testing.T) {
	if err := Validate(validEvent()); err != nil {
		t.Fatalf("payload válido rejeitado: %v", err)
	}
}

func TestValidateAcceptsAllAllowedKinds(t *testing.T) {
	for kind := range AllowedKinds {
		e := validEvent()
		e.Kind = kind
		if err := Validate(e); err != nil {
			t.Errorf("kind permitido %q rejeitado: %v", kind, err)
		}
	}
}

func TestValidateRejectsKindOutsideAllowlist(t *testing.T) {
	for _, kind := range []string{"health-check", "unknown_kind", "ANOMALY", "ueba", "exploit"} {
		e := validEvent()
		e.Kind = kind
		if err := Validate(e); err == nil {
			t.Errorf("kind %q fora da allowlist foi aceite", kind)
		}
	}
}

func TestValidateRejectsInvalidSeverity(t *testing.T) {
	for _, sev := range []int{-1, 3, 99} {
		e := validEvent()
		e.Severity = sev
		if err := Validate(e); err == nil {
			t.Errorf("severity %d aceite (domínio [0,2])", sev)
		}
	}
	for _, sev := range []int{0, 1, 2} {
		e := validEvent()
		e.Severity = sev
		if err := Validate(e); err != nil {
			t.Errorf("severity %d rejeitada: %v", sev, err)
		}
	}
}

func TestValidateRejectsEmptyRequiredFields(t *testing.T) {
	cases := map[string]func(*Event){
		"event_id":   func(e *Event) { e.EventID = "" },
		"client_id":  func(e *Event) { e.ClientID = "" },
		"kind":       func(e *Event) { e.Kind = "" },
		"source":     func(e *Event) { e.Source = "" },
		"payload":    func(e *Event) { e.Payload = "" },
		"attr key":   func(e *Event) { e.Attributes = map[string]string{"": "v"} },
		"attr value": func(e *Event) { e.Attributes = map[string]string{"k": ""} },
	}
	for name, mutate := range cases {
		e := validEvent()
		mutate(&e)
		if err := Validate(e); err == nil {
			t.Errorf("campo %q vazio aceite", name)
		}
	}
}

func TestSeverityLabel(t *testing.T) {
	want := map[int]string{0: "INFO", 1: "WARNING", 2: "CRITICAL", 7: "UNKNOWN"}
	for in, exp := range want {
		if got := SeverityLabel(in); got != exp {
			t.Errorf("SeverityLabel(%d) = %q, want %q", in, got, exp)
		}
	}
}

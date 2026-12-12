// Prompt 12: separação jurídica da Camada 3 por edição.
// standard_b2b (padrão comercial) nunca permite hack_back, mesmo com a
// flag ligada e allowlist válida; só enterprise_defense/authorized_gov.

use fcf_core::config::Config;

#[test]
fn standard_b2b_never_allows_hack_back() {
    let mut cfg = Config::default();
    assert_eq!(cfg.edition, "standard_b2b");
    cfg.active_response.hack_back.enabled = true;
    cfg.active_response.hack_back.scope_allowlist = vec!["203.0.113.9".into()];
    assert!(!cfg.hack_back_allowed_by_edition(), "standard_b2b não autoriza Camada 3");
    assert!(!cfg.hack_back_enabled(), "hack_back deve permanecer desligado na edição B2B");
}

#[test]
fn enterprise_and_gov_allow_hack_back_when_enabled() {
    for edition in ["enterprise_defense", "authorized_gov"] {
        let mut cfg = Config::default();
        cfg.edition = edition.into();
        cfg.active_response.hack_back.enabled = true;
        assert!(cfg.hack_back_allowed_by_edition(), "{edition} deve autorizar Camada 3");
        assert!(cfg.hack_back_enabled(), "{edition} + enabled=true deve permitir");
        cfg.active_response.hack_back.enabled = false;
        assert!(!cfg.hack_back_enabled(), "{edition} + enabled=false deve recusar");
    }
}

#[test]
fn unknown_edition_fails_closed() {
    let mut cfg = Config::default();
    cfg.edition = "desconhecida".into();
    cfg.active_response.hack_back.enabled = true;
    assert!(!cfg.hack_back_enabled(), "edição desconhecida deve falhar fechado");
    assert_eq!(cfg.edition_normalized(), "desconhecida");
}

#[test]
fn edition_normalization_trims_and_lowercases() {
    let mut cfg = Config::default();
    cfg.edition = "  Enterprise_Defense ".into();
    assert_eq!(cfg.edition_normalized(), "enterprise_defense");
    assert!(cfg.hack_back_allowed_by_edition());
}

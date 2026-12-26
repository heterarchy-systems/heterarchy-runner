use super::mcp_token_covers_turn;

#[test]
fn mcp_token_must_cover_the_turn_budget_and_expiry_margin() {
    assert!(mcp_token_covers_turn(1_066, 1_000, Some(5_000)));
    assert!(!mcp_token_covers_turn(1_065, 1_000, Some(5_000)));
    assert!(mcp_token_covers_turn(1_361, 1_000, None));
    assert!(!mcp_token_covers_turn(1_360, 1_000, None));
}

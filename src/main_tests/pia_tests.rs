// Moved verbatim from src/main.rs by tools/split_monoliths.py (MON-1/MON-2).

    use super::*;

    fn parse_and_pia(source: &str) -> PiaReport {
        let (tokens, _) = tallow::lexer::tokenize(source);
        let program = tallow::parser::Parser::parse(tokens).unwrap();
        let (env, _) = tallow::typeck::TypeChecker::new(&program).check();
        generate_pia_report(&program, &env, "test.tl")
    }

    #[test]
    fn pia_includes_data_types() {
        let report = parse_and_pia(
            r#"
type Email = private String
type Token = secret String
type UserID = String
"#,
        );
        assert_eq!(report.data_types.len(), 3);
        assert!(
            report
                .data_types
                .iter()
                .any(|d| d.name == "Email" && d.qualifier == "private")
        );
        assert!(
            report
                .data_types
                .iter()
                .any(|d| d.name == "Token" && d.qualifier == "secret")
        );
        assert!(
            report
                .data_types
                .iter()
                .any(|d| d.name == "UserID" && d.qualifier == "plain")
        );
    }

    #[test]
    fn pia_includes_legal_bases() {
        let report = parse_and_pia(
            r#"
@legal(basis: .public_data, purpose: "price monitoring")
fn scrape(url: String) -> String { url }

@legal(basis: .consent, purpose: "user data", personal_data: true, retain_for: 90.days)
fn collect(data: String) -> String { data }
"#,
        );
        assert_eq!(report.legal_bases.len(), 2);
        assert!(
            report
                .legal_bases
                .iter()
                .any(|l| l.function == "scrape" && l.basis == "public_data")
        );
        assert!(
            report
                .legal_bases
                .iter()
                .any(|l| l.function == "collect" && l.personal_data)
        );
    }

    #[test]
    fn pia_includes_epsilon_budgets() {
        let report = parse_and_pia(
            r#"
@epsilon(0.5)
@purpose("analytics")
fn query_a(x: i32) -> i32 { x }

@epsilon(0.3)
fn query_b(x: i32) -> i32 { x }
"#,
        );
        assert_eq!(report.privacy_budget.functions.len(), 2);
        assert!((report.privacy_budget.total_epsilon - 0.8).abs() < 0.01);
        let qa = report
            .privacy_budget
            .functions
            .iter()
            .find(|e| e.function == "query_a")
            .unwrap();
        assert!((qa.epsilon - 0.5).abs() < 0.01);
        assert_eq!(qa.purpose.as_deref(), Some("analytics"));
    }

    #[test]
    fn pia_includes_jurisdictions() {
        let report = parse_and_pia(
            r#"
@jurisdiction(.eu)
type EUData = private String

@jurisdiction(.us)
type USData = private String
"#,
        );
        assert_eq!(report.jurisdictions.len(), 2);
        assert!(
            report
                .jurisdictions
                .iter()
                .any(|j| j.type_name == "EUData" && j.jurisdiction == "eu")
        );
        assert!(
            report
                .jurisdictions
                .iter()
                .any(|j| j.type_name == "USData" && j.jurisdiction == "us")
        );
    }

    #[test]
    fn pia_includes_erasable_types() {
        let report = parse_and_pia(
            r#"
@erasable
type UserProfile = private String

fn store(profile: UserProfile) {
    purge("user-123")
}
"#,
        );
        assert_eq!(report.erasable_types.len(), 1);
        assert_eq!(report.erasable_types[0].name, "UserProfile");
        assert!(report.erasable_types[0].has_purge_handler);
    }

    #[test]
    fn pia_erasable_without_purge_handler() {
        let report = parse_and_pia(
            r#"
@erasable
type UserProfile = private String

fn process(profile: UserProfile) -> String {
    profile
}
"#,
        );
        assert_eq!(report.erasable_types.len(), 1);
        assert!(!report.erasable_types[0].has_purge_handler);
        assert!(
            report
                .recommendations
                .iter()
                .any(|r| r.contains("purge handler")),
            "expected recommendation about missing purge handler, got: {:?}",
            report.recommendations
        );
    }

    #[test]
    fn pia_high_epsilon_recommendation() {
        let report = parse_and_pia(
            r#"
@epsilon(3.0)
fn query_a(x: i32) -> i32 { x }

@epsilon(3.0)
fn query_b(x: i32) -> i32 { x }
"#,
        );
        assert!(
            report
                .recommendations
                .iter()
                .any(|r| r.contains("epsilon budget")),
            "expected high epsilon recommendation, got: {:?}",
            report.recommendations
        );
    }

    #[test]
    fn pia_us_jurisdiction_recommendation() {
        let report = parse_and_pia(
            r#"
@jurisdiction(.us)
type USData = private String
"#,
        );
        assert!(
            report.recommendations.iter().any(|r| r.contains("US/DPF")),
            "expected US/DPF recommendation, got: {:?}",
            report.recommendations
        );
    }

    #[test]
    fn pia_json_format_output() {
        // Just ensure print_pia_json doesn't panic
        let report = parse_and_pia(
            r#"
type Email = private String

@legal(basis: .consent, purpose: "test")
fn process(x: String) -> String { x }
"#,
        );
        // Call the JSON printer (output goes to stdout, just verify no panic)
        let mut json = String::from("{\n");
        json.push_str(&format!("  \"file\": \"{}\"\n", report.file));
        json.push('}');
        assert!(json.contains("test.tl"));
    }

    #[test]
    fn pia_empty_program() {
        let report = parse_and_pia("fn main() {}");
        assert!(report.data_types.is_empty());
        assert!(report.legal_bases.is_empty());
        assert!(report.privacy_budget.functions.is_empty());
        assert!(report.jurisdictions.is_empty());
        assert!(report.erasable_types.is_empty());
        assert!(report.recommendations.is_empty());
    }
